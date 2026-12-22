//! CVE-Suche (Migration `0016_cve_suche.sql`): Text, Hersteller, Produkt, CVSS,
//! EPSS, KEV, Exploit, CWE und Zeitraum, beliebig kombiniert.
//!
//! [`Speicher::cve_suche_nachziehen`] übernimmt jede NVD-CVE in ihrer aktuellen
//! Version in die Tabelle `cve_suche` (gleiches Verfahren wie bei der
//! NVD-Einstufung). EPSS, KEV und Exploit-Quellen kommen erst bei der Abfrage
//! dazu und sind deshalb immer so aktuell wie ihre Quelle.
//!
//! Textsuche: jedes Wort muss als Teiltext in CVE-ID, Hersteller, Produkt oder
//! Beschreibung vorkommen, ohne Rücksicht auf Groß-/Kleinschreibung.

use serde_json::Value;
use sqlx::{Postgres, QueryBuilder};
use time::OffsetDateTime;

use crate::nvd_wochen::nvd_metrik;
use crate::{Ergebnis, Speicher, like_teiltext};

const QUELLE: &str = "nvd";
pub const KEV_QUELLE: &str = "cisa_kev";
/// Quellen, die einen öffentlichen Exploit, PoC oder eine Prüfvorlage belegen.
pub const EXPLOIT_QUELLEN: [&str; 4] =
    ["exploitdb", "metasploit", "nuclei_templates", "poc_github"];
/// Kleiner als bei der Einstufung: hier kommen auch Produktlisten mit.
const STAPEL: i64 = 500;
/// Muss dem Ausdruck des Index `cve_suche_text_idx` gleichen.
pub const SUCHAUSDRUCK: &str = r"(c.cve || E'\n' || c.produkttext || E'\n' || c.beschreibung)";

/// Zerlegt einen Suchtext in Wörter; `"…"` hält eine Wortfolge zusammen.
pub fn suchwoerter(text: &str) -> Vec<String> {
    let mut woerter: Vec<String> = Vec::new();
    for (i, teil) in text.split('"').enumerate() {
        if i % 2 == 1 {
            woerter.push(teil.trim().to_owned());
        } else {
            woerter.extend(teil.split_whitespace().map(str::to_owned));
        }
    }
    let mut out: Vec<String> = Vec::new();
    for w in woerter {
        if !w.is_empty() && !out.contains(&w) {
            out.push(w);
        }
    }
    out
}

/// Hersteller oder Produkt so, wie es in `cve_suche` steht (klein, ohne
/// Unterstriche); `None` für Platzhalter wie `*` oder `n/a`.
pub fn name_normalisieren(text: &str) -> Option<String> {
    let n = text
        .replace('_', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    (!matches!(
        n.as_str(),
        "" | "*" | "-" | "n/a" | "unknown" | "unspecified"
    ))
    .then_some(n)
}

/// Hersteller und Produkt aus einer CPE-2.3-Zeichenkette (`\:` ist maskiert).
fn cpe_teile(cpe: &str) -> Option<(String, String)> {
    let mut teile = vec![String::new()];
    let mut zeichen = cpe.chars();
    while let Some(c) = zeichen.next() {
        match c {
            '\\' => teile.last_mut()?.extend(zeichen.next()),
            ':' => teile.push(String::new()),
            c => teile.last_mut()?.push(c),
        }
    }
    let mut t = teile.into_iter().skip(3);
    Some((t.next()?, t.next()?))
}

/// Aus einem NVD-Satz abgeleitete Suchfelder.
#[derive(Debug, Default, PartialEq)]
struct Felder {
    beschreibung: String,
    hersteller: Vec<String>,
    produkte: Vec<String>,
    cwe: Vec<String>,
}

fn felder(beschreibungen: &Value, cpes: &Value, betroffen: &Value, schwaechen: &Value) -> Felder {
    let liste = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    let alle = liste(beschreibungen);
    let beschreibung = alle
        .iter()
        .find(|d| text(d, "lang") == "en")
        .or(alle.first())
        .map(|d| text(d, "value"))
        .unwrap_or_default();
    let mut hersteller = Vec::new();
    let mut produkte = Vec::new();
    for cpe in liste(cpes) {
        if let Some((h, p)) = cpe.as_str().and_then(cpe_teile) {
            hersteller.extend(name_normalisieren(&h));
            produkte.extend(name_normalisieren(&p));
        }
    }
    for b in liste(betroffen) {
        hersteller.extend(name_normalisieren(&text(&b, "vendor")));
        produkte.extend(name_normalisieren(&text(&b, "product")));
    }
    let mut cwe: Vec<String> = liste(schwaechen)
        .iter()
        .filter_map(Value::as_str)
        .filter(|w| w.starts_with("CWE-"))
        .map(str::to_owned)
        .collect();
    for l in [&mut hersteller, &mut produkte, &mut cwe] {
        l.sort();
        l.dedup();
    }
    Felder {
        beschreibung,
        hersteller,
        produkte,
        cwe,
    }
}

/// Offene Version einer CVE mit den benötigten Teilen ihres Inhalts.
#[derive(sqlx::FromRow)]
struct Inhaltszeile {
    schluessel: String,
    abgerufen_von: OffsetDateTime,
    quellzeit: Option<OffsetDateTime>,
    geaendert: Option<String>,
    status: Option<String>,
    metrics: Option<Value>,
    beschreibungen: Option<Value>,
    cpes: Value,
    betroffen: Value,
    schwaechen: Value,
}

/// NVD-Zeit; NVD liefert sie ohne Zone (UTC).
fn nvd_zeit(text: &str) -> Option<OffsetDateTime> {
    use time::format_description::well_known::Rfc3339;
    OffsetDateTime::parse(text, &Rfc3339)
        .or_else(|_| OffsetDateTime::parse(&format!("{text}Z"), &Rfc3339))
        .ok()
}

/// Sortierung der Treffer, immer absteigend; Gleichstand nach Veröffentlichung.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CveSortierung {
    Datum,
    /// Zahl der Suchwörter, die in Hersteller oder Produkt vorkommen.
    Relevanz,
    Cvss,
    Epss,
}

/// Filter der CVE-Suche; leere Felder filtern nicht.
#[derive(Debug, Clone, Default)]
pub struct CveFilter {
    /// Wörter aus [`suchwoerter`]; alle müssen vorkommen.
    pub woerter: Vec<String>,
    /// Teiltext eines Herstellers bzw. Produkts, aus [`name_normalisieren`].
    pub hersteller: Option<String>,
    pub produkt: Option<String>,
    pub stufen: Vec<String>,
    pub min_cvss: Option<f64>,
    pub min_epss: Option<f64>,
    pub kev: Option<bool>,
    pub exploit: Option<bool>,
    /// Exploit-Quellen, die zählen und in Treffern erscheinen dürfen.
    pub exploit_quellen: Vec<String>,
    /// `CWE-79`
    pub cwe: Option<String>,
    /// Veröffentlicht ab (einschließlich) und bis (ausschließlich).
    pub von: Option<OffsetDateTime>,
    pub bis: Option<OffsetDateTime>,
    /// Nur diese CVEs.
    pub cves: Option<Vec<String>>,
}

/// Letzte Zeile einer Seite; die nächste beginnt strikt danach.
#[derive(Debug, Clone, PartialEq)]
pub struct CveSuchCursor {
    /// Sortierwert (bei [`CveSortierung::Datum`] ohne Bedeutung).
    pub wert: f64,
    pub veroeffentlicht: OffsetDateTime,
    pub cve: String,
}

/// Ein Treffer der CVE-Suche.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct CveTreffer {
    pub cve: String,
    pub veroeffentlicht: OffsetDateTime,
    pub geaendert: Option<OffsetDateTime>,
    pub beschreibung: String,
    pub hersteller: Vec<String>,
    pub produkte: Vec<String>,
    pub cwe: Vec<String>,
    pub cvss: Option<f64>,
    pub stufe: Option<String>,
    pub cvss_herkunft: Option<String>,
    pub epss: Option<f64>,
    pub perzentil: Option<f64>,
    pub kev: bool,
    /// Exploit-Quellen ([`EXPLOIT_QUELLEN`]) mit einem Satz zu dieser CVE.
    pub exploits: Vec<String>,
    /// Sortierwert für den Cursor.
    pub wert: f64,
}

type Abfrage = QueryBuilder<Postgres>;

/// CVEs mit einem Satz in den Exploit-Quellen: über den Schlüssel selbst oder
/// über die Verknüpfung (Quellen mit eigenen Kennungen).
fn exploit_cves(q: &mut Abfrage, quellen: &[String]) {
    q.push("(SELECT s.schluessel FROM rohsatz_stand s WHERE s.quelle_id = ANY(");
    q.push_bind(quellen.to_vec());
    q.push(
        ") UNION SELECT o.schluessel FROM objekt_quelle oq JOIN objekt o ON o.id = oq.objekt_id
             WHERE o.art = 'cve' AND oq.quelle_id = ANY(",
    );
    q.push_bind(quellen.to_vec());
    q.push("))");
}

fn sortierwert(q: &mut Abfrage, sortierung: CveSortierung, woerter: &[String]) {
    match sortierung {
        CveSortierung::Datum => {
            q.push("0::float8");
        }
        CveSortierung::Cvss => {
            q.push("COALESCE(c.cvss, -1)");
        }
        CveSortierung::Epss => {
            q.push("COALESCE(e.score, -1)");
        }
        CveSortierung::Relevanz => {
            q.push("(0");
            for w in woerter {
                q.push(" + (c.produkttext ILIKE ");
                q.push_bind(like_teiltext(w));
                q.push(")::int");
                // Mehr als alle Wörter zusammen: die gesuchte CVE steht vor
                // denen, die sie nur nennen.
                q.push(" + 100 * (c.cve = ");
                q.push_bind(w.to_uppercase());
                q.push(")::int");
            }
            q.push(")::float8");
        }
    }
}

fn bedingungen(q: &mut Abfrage, f: &CveFilter) {
    q.push(" WHERE NOT c.abgelehnt");
    for w in &f.woerter {
        q.push(format!(" AND {SUCHAUSDRUCK} ILIKE "));
        q.push_bind(like_teiltext(w));
    }
    for (spalte, wert) in [("hersteller", &f.hersteller), ("produkte", &f.produkt)] {
        let Some(n) = wert else { continue };
        let muster = like_teiltext(n);
        // Erste Bedingung nur, damit der Trigramm-Index greift.
        q.push(format!(" AND {SUCHAUSDRUCK} ILIKE "));
        q.push_bind(muster.clone());
        q.push(format!(
            " AND EXISTS (SELECT 1 FROM unnest(c.{spalte}) AS n WHERE n LIKE "
        ));
        q.push_bind(muster);
        q.push(")");
    }
    if !f.stufen.is_empty() {
        q.push(" AND c.stufe = ANY(");
        q.push_bind(f.stufen.clone());
        q.push(")");
    }
    if let Some(w) = f.min_cvss {
        q.push(" AND c.cvss >= ");
        q.push_bind(w);
    }
    if let Some(w) = f.min_epss {
        q.push(" AND e.score >= ");
        q.push_bind(w);
    }
    if let Some(kev) = f.kev {
        q.push(if kev { " AND " } else { " AND NOT " });
        q.push(
            "EXISTS (SELECT 1 FROM rohsatz_stand k WHERE k.schluessel = c.cve AND k.quelle_id = ",
        );
        q.push_bind(KEV_QUELLE);
        q.push(")");
    }
    if let Some(exploit) = f.exploit {
        q.push(if exploit {
            " AND c.cve IN "
        } else {
            " AND c.cve NOT IN "
        });
        exploit_cves(q, &f.exploit_quellen);
    }
    if let Some(cwe) = &f.cwe {
        q.push(" AND ");
        q.push_bind(cwe.clone());
        q.push(" = ANY(c.cwe)");
    }
    if let Some(t) = f.von {
        q.push(" AND c.veroeffentlicht >= ");
        q.push_bind(t);
    }
    if let Some(t) = f.bis {
        q.push(" AND c.veroeffentlicht < ");
        q.push_bind(t);
    }
    if let Some(cves) = &f.cves {
        q.push(" AND c.cve = ANY(");
        q.push_bind(cves.clone());
        q.push(")");
    }
}

const VON: &str = " FROM cve_suche c LEFT JOIN epss_aktuell e ON e.cve = c.cve";

impl Speicher {
    /// Übernimmt alle NVD-CVEs, deren aktuelle Version noch nicht in
    /// `cve_suche` steht. Gibt die Zahl der übernommenen CVEs zurück.
    pub async fn cve_suche_nachziehen(&self) -> Ergebnis<u64> {
        let mut nach = String::new();
        let mut gesamt = 0u64;
        loop {
            let offen: Vec<(String, OffsetDateTime)> = sqlx::query_as(
                "SELECT s.schluessel, s.version_von FROM rohsatz_stand s
                 LEFT JOIN cve_suche c ON c.cve = s.schluessel
                 WHERE s.quelle_id = $1 AND s.schluessel LIKE 'CVE-%' AND s.schluessel > $2
                   AND (c.cve IS NULL OR c.version_von < s.version_von)
                 ORDER BY s.schluessel LIMIT $3",
            )
            .bind(QUELLE)
            .bind(&nach)
            .bind(STAPEL)
            .fetch_all(&self.pool)
            .await?;
            let Some((letzter, _)) = offen.last() else {
                break;
            };
            nach = letzter.clone();
            let (schluessel, versionen): (Vec<String>, Vec<OffsetDateTime>) =
                offen.iter().cloned().unzip();
            let zeilen: Vec<Inhaltszeile> = sqlx::query_as(
                "SELECT r.schluessel, r.abgerufen_von, r.quellzeit,
                        r.inhalt->>'lastModified' AS geaendert,
                        r.inhalt->>'vulnStatus' AS status,
                        r.inhalt->'metrics' AS metrics,
                        r.inhalt->'descriptions' AS beschreibungen,
                        jsonb_path_query_array(r.inhalt,
                            '$.configurations[*].nodes[*].cpeMatch[*] ? (@.vulnerable == true).criteria')
                            AS cpes,
                        jsonb_path_query_array(r.inhalt,
                            '$.affected[*].affectedData[*]') AS betroffen,
                        jsonb_path_query_array(r.inhalt,
                            '$.weaknesses[*].description[*].value') AS schwaechen
                   FROM unnest($2::text[], $3::timestamptz[]) AS k(schluessel, von)
                   JOIN rohsatz r ON r.quelle_id = $1 AND r.schluessel = k.schluessel
                                 AND r.abgerufen_von = k.von",
            )
            .bind(QUELLE)
            .bind(&schluessel)
            .bind(&versionen)
            .fetch_all(&self.pool)
            .await?;
            let mut tx = self.pool.begin().await?;
            for z in zeilen {
                let Some(veroeffentlicht) = z.quellzeit else {
                    tracing::warn!(cve = %z.schluessel, "NVD-Satz ohne Veröffentlichungszeit");
                    continue;
                };
                let f = felder(
                    z.beschreibungen.as_ref().unwrap_or(&Value::Null),
                    &z.cpes,
                    &z.betroffen,
                    &z.schwaechen,
                );
                let metrik = z.metrics.as_ref().and_then(nvd_metrik);
                let produkttext = [f.hersteller.as_slice(), f.produkte.as_slice()]
                    .concat()
                    .join("\n");
                sqlx::query(
                    "INSERT INTO cve_suche
                         (cve, veroeffentlicht, geaendert, abgelehnt, beschreibung, hersteller,
                          produkte, produkttext, cwe, cvss, stufe, cvss_herkunft, version_von)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                     ON CONFLICT (cve) DO UPDATE SET
                         veroeffentlicht = EXCLUDED.veroeffentlicht,
                         geaendert = EXCLUDED.geaendert, abgelehnt = EXCLUDED.abgelehnt,
                         beschreibung = EXCLUDED.beschreibung, hersteller = EXCLUDED.hersteller,
                         produkte = EXCLUDED.produkte, produkttext = EXCLUDED.produkttext,
                         cwe = EXCLUDED.cwe, cvss = EXCLUDED.cvss, stufe = EXCLUDED.stufe,
                         cvss_herkunft = EXCLUDED.cvss_herkunft, version_von = EXCLUDED.version_von
                     WHERE cve_suche.version_von < EXCLUDED.version_von",
                )
                .bind(&z.schluessel)
                .bind(veroeffentlicht)
                .bind(z.geaendert.as_deref().and_then(nvd_zeit))
                .bind(z.status.as_deref() == Some("Rejected"))
                .bind(&f.beschreibung)
                .bind(&f.hersteller)
                .bind(&f.produkte)
                .bind(&produkttext)
                .bind(&f.cwe)
                .bind(
                    metrik
                        .and_then(|m| m.2)
                        .filter(|w| (0.0..=10.0).contains(w)),
                )
                .bind(metrik.map(|m| m.0))
                .bind(metrik.map(|m| m.1))
                .bind(z.abgerufen_von)
                .execute(&mut *tx)
                .await?;
                gesamt += 1;
            }
            tx.commit().await?;
            if (offen.len() as i64) < STAPEL {
                break;
            }
        }
        Ok(gesamt)
    }

    /// Zahl der NVD-CVEs, deren aktuelle Version noch nicht in `cve_suche` steht.
    pub async fn cve_suche_ausstehend(&self) -> Ergebnis<i64> {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM rohsatz_stand s
             LEFT JOIN cve_suche c ON c.cve = s.schluessel
             WHERE s.quelle_id = $1 AND s.schluessel LIKE 'CVE-%'
               AND (c.cve IS NULL OR c.version_von < s.version_von)",
        )
        .bind(QUELLE)
        .fetch_one(&self.pool)
        .await?;
        Ok(n)
    }

    /// Sucht CVEs (ohne abgelehnte), höchstens `limit`, ab `nach`.
    pub async fn cve_suchen(
        &self,
        filter: &CveFilter,
        sortierung: CveSortierung,
        nach: Option<&CveSuchCursor>,
        limit: i64,
    ) -> Ergebnis<Vec<CveTreffer>> {
        // Innen die Seite bestimmen, außen KEV und Exploits nur für sie holen.
        let mut q = Abfrage::new("WITH seite AS (SELECT c.*, e.score AS epss, e.perzentil, ");
        sortierwert(&mut q, sortierung, &filter.woerter);
        q.push(" AS wert");
        q.push(VON);
        bedingungen(&mut q, filter);
        let nur_datum = sortierung == CveSortierung::Datum;
        if let Some(n) = nach {
            q.push(" AND (");
            if !nur_datum {
                sortierwert(&mut q, sortierung, &filter.woerter);
                q.push(", ");
            }
            q.push("c.veroeffentlicht, c.cve) < (");
            if !nur_datum {
                q.push_bind(n.wert);
                q.push(", ");
            }
            q.push_bind(n.veroeffentlicht);
            q.push(", ");
            q.push_bind(n.cve.clone());
            q.push(")");
        }
        let ordnung = if nur_datum {
            "veroeffentlicht DESC, cve DESC"
        } else {
            "wert DESC, veroeffentlicht DESC, cve DESC"
        };
        // Innen mit Tabellenname: `cve` allein wäre mit epss_aktuell mehrdeutig.
        q.push(if nur_datum {
            " ORDER BY c.veroeffentlicht DESC, c.cve DESC LIMIT "
        } else {
            " ORDER BY wert DESC, c.veroeffentlicht DESC, c.cve DESC LIMIT "
        });
        q.push_bind(limit);
        q.push(
            ") SELECT p.cve, p.veroeffentlicht, p.geaendert, p.beschreibung, p.hersteller,
                      p.produkte, p.cwe, p.cvss, p.stufe, p.cvss_herkunft, p.epss, p.perzentil,
                      p.wert,
                      EXISTS (SELECT 1 FROM rohsatz_stand k
                               WHERE k.schluessel = p.cve AND k.quelle_id = ",
        );
        q.push_bind(KEV_QUELLE);
        q.push(
            ") AS kev,
               ARRAY(SELECT s.quelle_id FROM rohsatz_stand s
                      WHERE s.schluessel = p.cve AND s.quelle_id = ANY(",
        );
        q.push_bind(filter.exploit_quellen.clone());
        q.push(
            ") UNION SELECT oq.quelle_id FROM objekt o JOIN objekt_quelle oq ON oq.objekt_id = o.id
                      WHERE o.art = 'cve' AND o.schluessel = p.cve AND oq.quelle_id = ANY(",
        );
        q.push_bind(filter.exploit_quellen.clone());
        q.push(format!(
            ") ORDER BY 1) AS exploits FROM seite p ORDER BY {ordnung}"
        ));
        // Nicht zwischenspeichern: der Plan soll sich nach den Werten richten.
        Ok(q.build_query_as()
            .persistent(false)
            .fetch_all(&self.pool)
            .await?)
    }

    /// Zahl der Treffer, gezählt bis höchstens `hoechstens`.
    pub async fn cve_suche_zaehlen(&self, filter: &CveFilter, hoechstens: i64) -> Ergebnis<i64> {
        let mut q = Abfrage::new("SELECT count(*) FROM (SELECT 1");
        q.push(VON);
        bedingungen(&mut q, filter);
        q.push(" LIMIT ");
        q.push_bind(hoechstens);
        q.push(") t");
        let (n,): (i64,) = q
            .build_query_as()
            .persistent(false)
            .fetch_one(&self.pool)
            .await?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn woerter_und_wortfolgen() {
        assert_eq!(
            suchwoerter(r#" FortiOS "path traversal"  FortiOS 7.4 "#),
            ["FortiOS", "path traversal", "7.4"]
        );
        assert_eq!(suchwoerter(r#"offen "ohne ende"#), ["offen", "ohne ende"]);
        assert!(suchwoerter(r#" "" "#).is_empty());
    }

    #[test]
    fn cpe_mit_maskierten_zeichen() {
        assert_eq!(
            cpe_teile(r"cpe:2.3:a:foo\:bar:web_app\!:1.0:*:*:*:*:*:*:*"),
            Some(("foo:bar".into(), "web_app!".into()))
        );
        assert_eq!(cpe_teile("cpe:2.3:a"), None);
    }

    #[test]
    fn felder_aus_cpe_und_cna() {
        let f = felder(
            &json!([{"lang": "es", "value": "hola"}, {"lang": "en", "value": "A flaw"}]),
            &json!([
                "cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*",
                "cpe:2.3:o:fortinet:fortios:7.4.4:*:*:*:*:*:*:*"
            ]),
            &json!([{"vendor": "Fortinet", "product": "FortiProxy"},
                    {"vendor": "n/a", "product": "n/a"}]),
            &json!(["CWE-22", "NVD-CWE-noinfo", "CWE-22"]),
        );
        assert_eq!(
            f,
            Felder {
                beschreibung: "A flaw".into(),
                hersteller: vec!["fortinet".into()],
                produkte: vec!["fortios".into(), "fortiproxy".into()],
                cwe: vec!["CWE-22".into()],
            }
        );
        assert_eq!(
            felder(&Value::Null, &json!([]), &json!([]), &json!([])),
            Felder::default()
        );
    }

    #[test]
    fn nvd_zeit_ohne_zone_ist_utc() {
        assert_eq!(
            nvd_zeit("2026-12-01T10:00:00.123"),
            nvd_zeit("2026-12-01T10:00:00.123Z")
        );
        assert!(nvd_zeit("2026-12-01T10:00:00").is_some());
        assert!(nvd_zeit("gestern").is_none());
    }
}
