//! Datenzugang der Oberfläche: Stände, Frische, Rohdateien, Intakes und
//! Schlüssel. Produktiv über [`Speicher`] (Eigentümer-Verbindung), für Tests
//! und die Vorschau über [`Testdaten`] im Speicher.

use std::future::Future;
use std::sync::Mutex;

use modell::Recht;
use speicher::{
    Datenstand, Frische, IntakeZeile, QuelleInfo, RohdateiInfo, SchluesselFehler, SchluesselInfo,
    Speicher, Versiegelt, ZugangStand,
};
use time::OffsetDateTime;

/// Fehler des Datenzugangs (Text, ohne Geheimnisse).
pub type DatenFehler = String;

type E<T> = Result<T, DatenFehler>;

/// Was die Oberfläche aus der Datenbank braucht.
pub trait Daten: Send + Sync + 'static {
    fn quellen(&self) -> impl Future<Output = E<Vec<QuelleInfo>>> + Send;
    fn datenstand(&self) -> impl Future<Output = E<Vec<Datenstand>>> + Send;
    fn frische_alle(&self) -> impl Future<Output = E<Vec<Frische>>> + Send;
    fn rohdateien(
        &self,
        quelle: &str,
        limit: i64,
    ) -> impl Future<Output = E<Vec<RohdateiInfo>>> + Send;
    fn intakes(&self, quelle: &str, limit: i64)
    -> impl Future<Output = E<Vec<IntakeZeile>>> + Send;
    fn intake(&self, id: i64) -> impl Future<Output = E<Option<IntakeZeile>>> + Send;
    fn schluessel_liste(&self) -> impl Future<Output = E<Vec<SchluesselInfo>>> + Send;
    fn schluessel_anlegen(
        &self,
        werkzeug: &str,
        hash: &[u8; 32],
        rechte: &[Recht],
        gueltig_bis: Option<OffsetDateTime>,
    ) -> impl Future<Output = E<Result<i64, SchluesselFehler>>> + Send;
    fn schluessel_rotieren(
        &self,
        werkzeug: &str,
        hash: &[u8; 32],
        uebergang: time::Duration,
    ) -> impl Future<Output = E<Result<(i64, u64), SchluesselFehler>>> + Send;
    fn schluessel_widerrufen(&self, id: i64) -> impl Future<Output = E<bool>> + Send;
    fn zugang_status(&self) -> impl Future<Output = E<Vec<ZugangStand>>> + Send;
    fn zugang_setzen(
        &self,
        quelle: &str,
        wert: &Versiegelt,
        von: Option<&str>,
    ) -> impl Future<Output = E<()>> + Send;
    fn zugang_loeschen(&self, quelle: &str) -> impl Future<Output = E<bool>> + Send;
}

fn t(e: speicher::Fehler) -> DatenFehler {
    e.to_string()
}

impl Daten for Speicher {
    async fn quellen(&self) -> E<Vec<QuelleInfo>> {
        Speicher::quellen(self).await.map_err(t)
    }
    async fn datenstand(&self) -> E<Vec<Datenstand>> {
        Speicher::datenstand(self).await.map_err(t)
    }
    async fn frische_alle(&self) -> E<Vec<Frische>> {
        Speicher::frische_alle(self).await.map_err(t)
    }
    async fn rohdateien(&self, quelle: &str, limit: i64) -> E<Vec<RohdateiInfo>> {
        Speicher::rohdateien(self, quelle, limit).await.map_err(t)
    }
    async fn intakes(&self, quelle: &str, limit: i64) -> E<Vec<IntakeZeile>> {
        Speicher::intakes_der_quelle(self, quelle, limit)
            .await
            .map_err(t)
    }
    async fn intake(&self, id: i64) -> E<Option<IntakeZeile>> {
        Speicher::intake(self, id).await.map_err(t)
    }
    async fn schluessel_liste(&self) -> E<Vec<SchluesselInfo>> {
        Speicher::schluessel_liste(self).await.map_err(t)
    }
    async fn schluessel_anlegen(
        &self,
        werkzeug: &str,
        hash: &[u8; 32],
        rechte: &[Recht],
        gueltig_bis: Option<OffsetDateTime>,
    ) -> E<Result<i64, SchluesselFehler>> {
        Speicher::schluessel_anlegen(self, werkzeug, hash, rechte, gueltig_bis)
            .await
            .map_err(t)
    }
    async fn schluessel_rotieren(
        &self,
        werkzeug: &str,
        hash: &[u8; 32],
        uebergang: time::Duration,
    ) -> E<Result<(i64, u64), SchluesselFehler>> {
        Speicher::schluessel_rotieren(self, werkzeug, hash, uebergang)
            .await
            .map_err(t)
    }
    async fn schluessel_widerrufen(&self, id: i64) -> E<bool> {
        Speicher::schluessel_widerrufen(self, id).await.map_err(t)
    }
    async fn zugang_status(&self) -> E<Vec<ZugangStand>> {
        Speicher::zugang_status(self).await.map_err(t)
    }
    async fn zugang_setzen(&self, quelle: &str, wert: &Versiegelt, von: Option<&str>) -> E<()> {
        Speicher::zugang_setzen(self, quelle, wert, von)
            .await
            .map_err(t)
    }
    async fn zugang_loeschen(&self, quelle: &str) -> E<bool> {
        Speicher::zugang_loeschen(self, quelle).await.map_err(t)
    }
}

/// Daten im Speicher für Tests und die Vorschau (`examples/web_demo.rs`).
/// Schlüsselverwaltung verhält sich wie die Datenbank (ohne Hashprüfung).
#[derive(Debug, Default)]
pub struct Testdaten {
    pub quellen: Vec<QuelleInfo>,
    pub stand: Vec<Datenstand>,
    pub frische: Vec<Frische>,
    pub rohdateien: Vec<RohdateiInfo>,
    pub intakes: Mutex<Vec<IntakeZeile>>,
    pub schluessel: Mutex<Vec<SchluesselInfo>>,
    /// Verschlüsselte Zugänge, wie die Datenbank sie hielte.
    pub zugaenge: Mutex<Vec<(ZugangStand, Versiegelt)>>,
}

impl Testdaten {
    /// Erfundener Bestand für Tests und die Vorschau (`examples/web_demo.rs`):
    /// vier Quellen in den Zuständen ok, nie gelaufen, veraltet und Fehler.
    pub fn beispiel(jetzt: OffsetDateTime) -> Self {
        use serde_json::json;
        use time::Duration as D;
        let quelle = |id: &str, name: &str, stufe: &str| QuelleInfo {
            id: id.into(),
            name: name.into(),
            anbieter: "beispiel".into(),
            stufe: Some(stufe.into()),
            nutzungsbedingungen: "intern".into(),
            nutzung: None,
        };
        let frische = |id: &str, erfolg_vor: D, fehler: i32, text: Option<&str>| Frische {
            quelle_id: id.into(),
            letzter_versuch: Some(jetzt - D::minutes(5)),
            letzter_erfolg: Some(jetzt - erfolg_vor),
            letzter_fehler: text.map(|_| jetzt - D::minutes(5)),
            fehlertext: text.map(Into::into),
            fehler_in_folge: fehler,
        };
        let stand = |id: &str, n: i64, vor: D| Datenstand {
            quelle_id: id.into(),
            saetze: n,
            letzte_aenderung: Some(jetzt - vor),
            datei_bytes: Some(n * 400),
            db_bytes: Some(n * 2_000),
            speicher_gemessen_am: Some(jetzt),
            intake_median_s: None,
            intake_fertig: 0,
            intake_offen: 0,
        };
        let rohdateien = (0..3)
            .map(|i| RohdateiInfo {
                id: i + 1,
                quelle_id: "cisa_kev".into(),
                sha256: vec![0xab, 0xcd, i as u8, 0x12, 0x34, 0x56, 0x78, 0x9a],
                groesse: 1_250_000 + i * 1000,
                herkunft_url: "https://example.org/kev.json".into(),
                parametersatz: json!({}),
                erstmals_abgerufen: jetzt - D::days(i + 1),
                zuletzt_abgerufen: jetzt - D::hours(5 + i),
            })
            .collect();
        let intakes = vec![IntakeZeile {
            id: 41,
            quelle_id: "cisa_kev".into(),
            parametersatz: json!({}),
            ausloeser: "zeitplan".into(),
            status: "fertig".into(),
            fruehestens: None,
            angelegt_am: jetzt - D::hours(5),
            gestartet_am: Some(jetzt - D::hours(5)),
            beendet_am: Some(jetzt - D::hours(5) + D::seconds(12)),
            abgerufen_am: Some(jetzt - D::hours(5)),
            fehler: None,
        }];
        let schluessel = vec![SchluesselInfo {
            id: 1,
            werkzeug: "beispiel-werkzeug".into(),
            rechte: vec!["lesen".into()],
            angelegt_am: jetzt - D::days(10),
            gueltig_bis: Some(jetzt + D::days(80)),
            widerrufen_am: None,
        }];
        Self {
            quellen: vec![
                quelle("cisa_kev", "CISA KEV", "A"),
                quelle("cve_org", "CVE.org", "A"),
                quelle("beispiel_b", "Beispielquelle B", "B"),
                quelle("nvd", "NVD", "A"),
            ],
            stand: vec![
                stand("cisa_kev", 1512, D::hours(5)),
                stand("cve_org", 318_004, D::minutes(30)),
                stand("beispiel_b", 2210, D::hours(14)),
            ],
            frische: vec![
                frische("cisa_kev", D::hours(5), 0, None),
                frische("cve_org", D::minutes(30), 0, None),
                frische(
                    "beispiel_b",
                    D::hours(2),
                    3,
                    Some("HTTP 503 von example.org"),
                ),
            ],
            rohdateien,
            intakes: Mutex::new(intakes),
            schluessel: Mutex::new(schluessel),
            zugaenge: Mutex::new(Vec::new()),
        }
    }

    fn naechste_id(l: &[SchluesselInfo]) -> i64 {
        l.iter().map(|k| k.id).max().unwrap_or(0) + 1
    }
}

impl Daten for Testdaten {
    async fn quellen(&self) -> E<Vec<QuelleInfo>> {
        Ok(self.quellen.clone())
    }
    async fn datenstand(&self) -> E<Vec<Datenstand>> {
        Ok(self.stand.clone())
    }
    async fn frische_alle(&self) -> E<Vec<Frische>> {
        Ok(self.frische.clone())
    }
    async fn rohdateien(&self, quelle: &str, limit: i64) -> E<Vec<RohdateiInfo>> {
        Ok(self
            .rohdateien
            .iter()
            .filter(|r| r.quelle_id == quelle)
            .take(limit as usize)
            .cloned()
            .collect())
    }
    async fn intakes(&self, quelle: &str, limit: i64) -> E<Vec<IntakeZeile>> {
        let l = self.intakes.lock().map_err(|e| e.to_string())?;
        let mut v: Vec<_> = l
            .iter()
            .filter(|z| z.quelle_id == quelle)
            .cloned()
            .collect();
        v.sort_by_key(|z| std::cmp::Reverse((z.angelegt_am, z.id)));
        v.truncate(limit as usize);
        Ok(v)
    }
    async fn intake(&self, id: i64) -> E<Option<IntakeZeile>> {
        let l = self.intakes.lock().map_err(|e| e.to_string())?;
        Ok(l.iter().find(|z| z.id == id).cloned())
    }
    async fn schluessel_liste(&self) -> E<Vec<SchluesselInfo>> {
        Ok(self.schluessel.lock().map_err(|e| e.to_string())?.clone())
    }
    async fn schluessel_anlegen(
        &self,
        werkzeug: &str,
        _hash: &[u8; 32],
        rechte: &[Recht],
        gueltig_bis: Option<OffsetDateTime>,
    ) -> E<Result<i64, SchluesselFehler>> {
        if !modell::werkzeugname_gueltig(werkzeug) {
            return Ok(Err(SchluesselFehler::Name(werkzeug.to_owned())));
        }
        if rechte.is_empty() {
            return Ok(Err(SchluesselFehler::KeineRechte));
        }
        let mut l = self.schluessel.lock().map_err(|e| e.to_string())?;
        let id = Self::naechste_id(&l);
        l.push(SchluesselInfo {
            id,
            werkzeug: werkzeug.into(),
            rechte: rechte.iter().map(|r| r.als_text().to_owned()).collect(),
            angelegt_am: OffsetDateTime::now_utc(),
            gueltig_bis,
            widerrufen_am: None,
        });
        Ok(Ok(id))
    }
    async fn schluessel_rotieren(
        &self,
        werkzeug: &str,
        _hash: &[u8; 32],
        uebergang: time::Duration,
    ) -> E<Result<(i64, u64), SchluesselFehler>> {
        let jetzt = OffsetDateTime::now_utc();
        let mut l = self.schluessel.lock().map_err(|e| e.to_string())?;
        let mut rechte: Vec<String> = Vec::new();
        let mut n = 0;
        for k in l.iter_mut().filter(|k| {
            k.werkzeug == werkzeug
                && k.widerrufen_am.is_none()
                && k.gueltig_bis.is_none_or(|g| g > jetzt)
        }) {
            rechte.extend(k.rechte.iter().cloned());
            let ende = jetzt + uebergang;
            k.gueltig_bis = Some(k.gueltig_bis.map_or(ende, |g| g.min(ende)));
            n += 1;
        }
        if n == 0 {
            return Ok(Err(SchluesselFehler::NichtsZuRotieren(werkzeug.into())));
        }
        rechte.sort();
        rechte.dedup();
        let id = Self::naechste_id(&l);
        l.push(SchluesselInfo {
            id,
            werkzeug: werkzeug.into(),
            rechte,
            angelegt_am: jetzt,
            gueltig_bis: None,
            widerrufen_am: None,
        });
        Ok(Ok((id, n)))
    }
    async fn schluessel_widerrufen(&self, id: i64) -> E<bool> {
        let mut l = self.schluessel.lock().map_err(|e| e.to_string())?;
        match l
            .iter_mut()
            .find(|k| k.id == id && k.widerrufen_am.is_none())
        {
            Some(k) => {
                k.widerrufen_am = Some(OffsetDateTime::now_utc());
                Ok(true)
            }
            None => Ok(false),
        }
    }
    async fn zugang_status(&self) -> E<Vec<ZugangStand>> {
        let l = self.zugaenge.lock().map_err(|e| e.to_string())?;
        let mut v: Vec<_> = l.iter().map(|(s, _)| s.clone()).collect();
        v.sort_by(|a, b| a.quelle.cmp(&b.quelle));
        Ok(v)
    }
    async fn zugang_setzen(&self, quelle: &str, wert: &Versiegelt, von: Option<&str>) -> E<()> {
        let mut l = self.zugaenge.lock().map_err(|e| e.to_string())?;
        l.retain(|(s, _)| s.quelle != quelle);
        l.push((
            ZugangStand {
                quelle: quelle.into(),
                geaendert_am: OffsetDateTime::now_utc(),
                geaendert_von: von.map(Into::into),
            },
            wert.clone(),
        ));
        Ok(())
    }
    async fn zugang_loeschen(&self, quelle: &str) -> E<bool> {
        let mut l = self.zugaenge.lock().map_err(|e| e.to_string())?;
        let vorher = l.len();
        l.retain(|(s, _)| s.quelle != quelle);
        Ok(l.len() < vorher)
    }
}
