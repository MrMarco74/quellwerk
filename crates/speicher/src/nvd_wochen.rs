//! NVD-Wochenzählung (Migration `0013_nvd_einstufung.sql`).
//!
//! [`Speicher::nvd_einstufung_nachziehen`] stuft jede NVD-CVE in ihrer
//! aktuellen Version (`rohsatz_stand.version_von`) ein und legt das Ergebnis in
//! `nvd_einstufung` ab. Offen ist eine CVE, deren Version neuer ist als die
//! eingestufte; so geht auch ein Satz nicht verloren, dessen Transaktion erst
//! nach einem Lauf festgeschrieben wird. Neue Versionen liegen immer in jungen,
//! unkomprimierten Chunks; nur der allererste Lauf liest den ganzen Bestand.
//!
//! [`Speicher::nvd_wochen`] zählt daraus je ISO-Woche (Montag bis Sonntag, UTC)
//! nach der Regel von `cyberlage/cve_wochen.py`:
//! - abgelehnte CVEs (`vulnStatus = Rejected`) zählen nur als `rejected`;
//! - alle anderen zählen in `total` und entweder in einer Stufe samt Herkunft
//!   oder in `ohne`.
//!
//! Als Vergleich dient die Zahl, die NVD selbst für die Woche nennt (Sätze
//! `zeitraum:<Montag>..<Sonntag>` aus dem Parametersatz `wochen_aktuell`). NVD
//! zählt abgelehnte CVEs mit, verglichen wird also mit `total + rejected`.

use serde_json::Value;
use time::{Date, Duration, OffsetDateTime, Time};

use crate::{Ergebnis, Speicher};

const QUELLE: &str = "nvd";
/// Quelle der CISA-ADP-Bewertungen ("Vulnrichment").
const CISA_ADP: &str = "134c704f-9b21-4f2e-91b3-4a467353bcc0";
const VERSIONEN: [&str; 3] = ["cvssMetricV31", "cvssMetricV30", "cvssMetricV40"];
const STUFEN: [&str; 4] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const STAPEL: i64 = 2000;

/// Prüft `type` und `source` eines Eintrags in `metrics`.
type Passt = fn(Option<&str>, Option<&str>) -> bool;
/// Schlüssel, Version, Veröffentlichung, `metrics`, `vulnStatus`.
type Inhaltszeile = (
    String,
    OffsetDateTime,
    Option<OffsetDateTime>,
    Option<Value>,
    Option<String>,
);

/// Schwere und Herkunft einer CVE aus ihrem NVD-Feld `metrics`.
///
/// Reihenfolge: NVD (`Primary` oder `nvd@nist.gov`), dann CNA (`Secondary`
/// außer CISA-ADP), dann CISA-ADP; je Gruppe CVSS 3.1, 3.0, 4.0. Eine leere
/// Schwere wird übersprungen, `NONE` zählt als `LOW`.
pub fn nvd_einstufen(metrics: &Value) -> Option<(&'static str, &'static str)> {
    nvd_metrik(metrics).map(|(stufe, herkunft, _)| (stufe, herkunft))
}

/// Wie [`nvd_einstufen`], dazu der CVSS-Basiswert desselben Eintrags.
pub(crate) fn nvd_metrik(metrics: &Value) -> Option<(&'static str, &'static str, Option<f64>)> {
    let feld = |m: &Value, k: &str| m.get(k).and_then(Value::as_str).map(str::to_owned);
    let gruppen: [(&'static str, Passt); 3] = [
        ("nvd", |typ, quelle| {
            typ == Some("Primary") || quelle == Some("nvd@nist.gov")
        }),
        ("cna", |typ, quelle| {
            typ == Some("Secondary") && quelle != Some(CISA_ADP)
        }),
        ("adp", |typ, quelle| {
            typ == Some("Secondary") && quelle == Some(CISA_ADP)
        }),
    ];
    for (herkunft, passt) in gruppen {
        for v in VERSIONEN {
            for m in metrics
                .get(v)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let schwere = m
                    .get("cvssData")
                    .and_then(|d| d.get("baseSeverity"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_uppercase();
                if schwere.is_empty()
                    || !passt(feld(m, "type").as_deref(), feld(m, "source").as_deref())
                {
                    continue;
                }
                let schwere = if schwere == "NONE" { "LOW" } else { &schwere };
                // Wie cve_wochen.py: die erste Schwere entscheidet; eine
                // unbekannte zählt als "ohne", es wird nicht weitergesucht.
                return STUFEN.iter().find(|s| **s == schwere).map(|s| {
                    let wert = m.pointer("/cvssData/baseScore").and_then(Value::as_f64);
                    (*s, herkunft, wert)
                });
            }
        }
    }
    None
}

/// Zählung einer ISO-Woche.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvdWoche {
    /// Montag der Woche (UTC).
    pub montag: Date,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub ohne: i64,
    /// Nicht abgelehnte CVEs.
    pub total: i64,
    pub nvd: i64,
    pub cna: i64,
    pub adp: i64,
    pub rejected: i64,
    /// Zahl laut NVD (mit abgelehnten), wenn ein Satz `zeitraum:` vorliegt.
    pub nvd_gesamt: Option<i64>,
    /// Abrufzeit dieser Zahl.
    pub nvd_gesamt_am: Option<OffsetDateTime>,
}

impl NvdWoche {
    fn leer(montag: Date) -> Self {
        Self {
            montag,
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            ohne: 0,
            total: 0,
            nvd: 0,
            cna: 0,
            adp: 0,
            rejected: 0,
            nvd_gesamt: None,
            nvd_gesamt_am: None,
        }
    }
}

/// Montag der ISO-Woche, in der `d` liegt.
pub fn montag(d: Date) -> Date {
    d - Duration::days(i64::from(d.weekday().number_days_from_monday()))
}

impl Speicher {
    /// Stuft alle NVD-CVEs ein, deren aktuelle Version noch nicht eingestuft
    /// ist. Gibt die Zahl der eingestuften CVEs zurück.
    pub async fn nvd_einstufung_nachziehen(&self) -> Ergebnis<u64> {
        let mut nach = String::new();
        let mut gesamt = 0u64;
        loop {
            let offen: Vec<(String, OffsetDateTime)> = sqlx::query_as(
                "SELECT s.schluessel, s.version_von FROM rohsatz_stand s
                 LEFT JOIN nvd_einstufung e ON e.cve = s.schluessel
                 WHERE s.quelle_id = $1 AND s.schluessel LIKE 'CVE-%' AND s.schluessel > $2
                   AND (e.cve IS NULL OR e.version_von < s.version_von)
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
                            r.inhalt->'metrics', r.inhalt->>'vulnStatus'
                     FROM unnest($2::text[], $3::timestamptz[]) AS k(schluessel, von)
                     JOIN rohsatz r ON r.quelle_id = $1 AND r.schluessel = k.schluessel
                                   AND r.abgerufen_von = k.von",
            )
            .bind(QUELLE)
            .bind(&schluessel)
            .bind(&versionen)
            .fetch_all(&self.pool)
            .await?;
            let mut cves = Vec::with_capacity(zeilen.len());
            let mut zeiten = Vec::with_capacity(zeilen.len());
            let mut stufen: Vec<Option<&str>> = Vec::with_capacity(zeilen.len());
            let mut herkuenfte: Vec<Option<&str>> = Vec::with_capacity(zeilen.len());
            let mut abgelehnt = Vec::with_capacity(zeilen.len());
            let mut von = Vec::with_capacity(zeilen.len());
            for (cve, version, quellzeit, metrics, status) in zeilen {
                // Ohne Veröffentlichungszeit lässt sich die CVE keiner Woche
                // zuordnen; NVD liefert sie immer, der Parser verlangt sie.
                let Some(quellzeit) = quellzeit else {
                    tracing::warn!(%cve, "NVD-Satz ohne Veröffentlichungszeit");
                    continue;
                };
                let einstufung = metrics.as_ref().and_then(nvd_einstufen);
                cves.push(cve);
                zeiten.push(quellzeit);
                stufen.push(einstufung.map(|e| e.0));
                herkuenfte.push(einstufung.map(|e| e.1));
                abgelehnt.push(status.as_deref() == Some("Rejected"));
                von.push(version);
            }
            sqlx::query(
                "INSERT INTO nvd_einstufung
                     (cve, veroeffentlicht, stufe, herkunft, abgelehnt, version_von)
                 SELECT * FROM unnest($1::text[], $2::timestamptz[], $3::text[], $4::text[],
                                      $5::bool[], $6::timestamptz[])
                 ON CONFLICT (cve) DO UPDATE SET
                     veroeffentlicht = EXCLUDED.veroeffentlicht, stufe = EXCLUDED.stufe,
                     herkunft = EXCLUDED.herkunft, abgelehnt = EXCLUDED.abgelehnt,
                     version_von = EXCLUDED.version_von
                 WHERE nvd_einstufung.version_von < EXCLUDED.version_von",
            )
            .bind(&cves)
            .bind(&zeiten)
            .bind(&stufen)
            .bind(&herkuenfte)
            .bind(&abgelehnt)
            .bind(&von)
            .execute(&self.pool)
            .await?;
            gesamt += cves.len() as u64;
            if (offen.len() as i64) < STAPEL {
                break;
            }
        }
        Ok(gesamt)
    }

    /// Zahl der NVD-CVEs, deren aktuelle Version noch nicht eingestuft ist.
    pub async fn nvd_nicht_eingestuft(&self) -> Ergebnis<i64> {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM rohsatz_stand s
             LEFT JOIN nvd_einstufung e ON e.cve = s.schluessel
             WHERE s.quelle_id = $1 AND s.schluessel LIKE 'CVE-%'
               AND (e.cve IS NULL OR e.version_von < s.version_von)",
        )
        .bind(QUELLE)
        .fetch_one(&self.pool)
        .await?;
        Ok(n)
    }

    /// Zählung je ISO-Woche für die Wochen von `montag(von)` bis `montag(bis)`.
    /// Wochen ohne eine einzige CVE fehlen nicht, sondern stehen mit Nullen da.
    pub async fn nvd_wochen(&self, von: Date, bis: Date) -> Ergebnis<Vec<NvdWoche>> {
        let (erster, letzter) = (montag(von), montag(bis));
        let beginn = erster.with_time(Time::MIDNIGHT).assume_utc();
        let ende = (letzter + Duration::days(7))
            .with_time(Time::MIDNIGHT)
            .assume_utc();
        #[allow(clippy::type_complexity)]
        let zeilen: Vec<(Date, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64)> = sqlx::query_as(
            "SELECT date_trunc('week', veroeffentlicht AT TIME ZONE 'UTC')::date,
                        count(*) FILTER (WHERE NOT abgelehnt AND stufe = 'CRITICAL'),
                        count(*) FILTER (WHERE NOT abgelehnt AND stufe = 'HIGH'),
                        count(*) FILTER (WHERE NOT abgelehnt AND stufe = 'MEDIUM'),
                        count(*) FILTER (WHERE NOT abgelehnt AND stufe = 'LOW'),
                        count(*) FILTER (WHERE NOT abgelehnt AND stufe IS NULL),
                        count(*) FILTER (WHERE NOT abgelehnt),
                        count(*) FILTER (WHERE NOT abgelehnt AND herkunft = 'nvd'),
                        count(*) FILTER (WHERE NOT abgelehnt AND herkunft = 'cna'),
                        count(*) FILTER (WHERE NOT abgelehnt AND herkunft = 'adp'),
                        count(*) FILTER (WHERE abgelehnt)
                 FROM nvd_einstufung
                 WHERE veroeffentlicht >= $1 AND veroeffentlicht < $2
                 GROUP BY 1",
        )
        .bind(beginn)
        .bind(ende)
        .fetch_all(&self.pool)
        .await?;
        // Vergleichszahlen laut NVD: aktuelle Version der Sätze zeitraum:<Mo>..<So>.
        let mut schluessel = Vec::new();
        let mut d = erster;
        while d <= letzter {
            schluessel.push(format!("zeitraum:{d}..{}", d + Duration::days(6)));
            d += Duration::days(7);
        }
        let vergleich: Vec<(String, Option<i64>, OffsetDateTime)> = sqlx::query_as(
            "SELECT s.schluessel, (r.inhalt->>'totalResults')::int8, s.zuletzt_gesehen
             FROM rohsatz_stand s
             JOIN rohsatz r ON r.quelle_id = s.quelle_id AND r.schluessel = s.schluessel
                           AND r.abgerufen_von = s.version_von
             WHERE s.quelle_id = $1 AND s.schluessel = ANY($2)",
        )
        .bind(QUELLE)
        .bind(&schluessel)
        .fetch_all(&self.pool)
        .await?;

        let mut wochen = Vec::with_capacity(schluessel.len());
        let mut d = erster;
        while d <= letzter {
            let mut w = NvdWoche::leer(d);
            if let Some(z) = zeilen.iter().find(|z| z.0 == d) {
                (w.critical, w.high, w.medium, w.low, w.ohne) = (z.1, z.2, z.3, z.4, z.5);
                (w.total, w.nvd, w.cna, w.adp, w.rejected) = (z.6, z.7, z.8, z.9, z.10);
            }
            let k = format!("zeitraum:{d}..{}", d + Duration::days(6));
            if let Some(v) = vergleich.iter().find(|v| v.0 == k) {
                w.nvd_gesamt = v.1;
                w.nvd_gesamt_am = Some(v.2);
            }
            wochen.push(w);
            d += Duration::days(7);
        }
        Ok(wochen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use time::macros::date;

    fn m(typ: &str, quelle: &str, schwere: &str) -> Value {
        json!({"type": typ, "source": quelle, "cvssData": {"baseSeverity": schwere}})
    }

    #[test]
    fn einstufung_nach_cve_wochen_regel() {
        let cna = "psirt@example.com";
        // NVD vor CNA, auch wenn NVD nur CVSS 4.0 hat und die CNA 3.1.
        let x = json!({
            "cvssMetricV31": [m("Secondary", cna, "HIGH")],
            "cvssMetricV40": [m("Primary", "nvd@nist.gov", "MEDIUM")],
        });
        assert_eq!(nvd_einstufen(&x), Some(("MEDIUM", "nvd")));
        // CNA vor CISA-ADP.
        let x = json!({"cvssMetricV31": [m("Secondary", CISA_ADP, "CRITICAL"), m("Secondary", cna, "LOW")]});
        assert_eq!(nvd_einstufen(&x), Some(("LOW", "cna")));
        // Nur CISA-ADP.
        let x = json!({"cvssMetricV31": [m("Secondary", CISA_ADP, "CRITICAL")]});
        assert_eq!(nvd_einstufen(&x), Some(("CRITICAL", "adp")));
        // Innerhalb einer Gruppe 3.1 vor 3.0 vor 4.0.
        let x = json!({
            "cvssMetricV40": [m("Secondary", cna, "CRITICAL")],
            "cvssMetricV30": [m("Secondary", cna, "HIGH")],
        });
        assert_eq!(nvd_einstufen(&x), Some(("HIGH", "cna")));
        // NONE zählt als LOW, Kleinschreibung egal, leere Schwere übersprungen.
        let x = json!({"cvssMetricV31": [m("Primary", "nvd@nist.gov", ""), m("Secondary", cna, "none")]});
        assert_eq!(nvd_einstufen(&x), Some(("LOW", "cna")));
        // Primary mit fremder Quelle zählt als NVD (Regel: Primary ODER nvd@nist.gov).
        let x = json!({"cvssMetricV31": [m("Primary", cna, "HIGH")]});
        assert_eq!(nvd_einstufen(&x), Some(("HIGH", "nvd")));
        // Nur CVSS 2 oder gar nichts: ohne Einstufung.
        assert_eq!(
            nvd_einstufen(&json!({"cvssMetricV2": [m("Primary", "nvd@nist.gov", "HIGH")]})),
            None
        );
        assert_eq!(nvd_einstufen(&json!({})), None);
        // Unbekannte Schwere beendet die Suche (wie in cve_wochen.py).
        let x = json!({"cvssMetricV31": [m("Primary", "nvd@nist.gov", "UNKNOWN"), m("Secondary", cna, "HIGH")]});
        assert_eq!(nvd_einstufen(&x), None);
    }

    #[test]
    fn montag_der_woche() {
        assert_eq!(montag(date!(2026 - 12 - 20)), date!(2026 - 12 - 14)); // Sonntag
        assert_eq!(montag(date!(2026 - 12 - 14)), date!(2026 - 12 - 14));
        assert_eq!(montag(date!(2027 - 01 - 01)), date!(2026 - 12 - 28));
    }
}
