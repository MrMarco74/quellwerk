//! Ampel je Quelle (Entwurf §6), als reine Funktion.

use std::time::Duration;

use speicher::Frische;
use time::OffsetDateTime;

/// Zustand einer Quelle in der Übersicht.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Alter ≤ 2 × Soll-Takt, keine Fehler in Folge.
    Ok,
    /// Alter > 2 × Soll-Takt.
    Veraltet,
    /// Fehler in Folge > 0.
    Fehler(i32),
    /// Kein Frische-Eintrag bzw. noch kein Erfolg (neutral, nicht rot: die
    /// Oberfläche sieht nicht, ob der Dienst die Quelle überhaupt plant).
    NieGelaufen,
    /// Quelle steht nicht (oder ohne `takt_s`) in der Konfiguration.
    OhneTakt,
}

impl Status {
    pub fn text(self) -> String {
        match self {
            Status::Ok => "ok".into(),
            Status::Veraltet => "veraltet".into(),
            Status::Fehler(1) => "1 Fehler".into(),
            Status::Fehler(n) => format!("{n} Fehler"),
            Status::NieGelaufen => "nie gelaufen".into(),
            Status::OhneTakt => "nicht konfiguriert".into(),
        }
    }

    /// CSS-Klasse bzw. Kurzzeichen der Ampel.
    pub fn klasse(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Veraltet => "veraltet",
            Status::Fehler(_) => "fehler",
            Status::NieGelaufen | Status::OhneTakt => "neutral",
        }
    }
}

/// Reihenfolge: kein Eintrag → nie gelaufen; Fehler in Folge → Fehler; ohne
/// Soll-Takt → nicht konfiguriert; ohne Erfolg → nie gelaufen; Alter über
/// 2 × Soll → veraltet; sonst ok (genau 2 × Soll ist noch ok).
pub fn berechnen(
    frische: Option<&Frische>,
    takt: Option<Duration>,
    jetzt: OffsetDateTime,
) -> Status {
    let Some(f) = frische else {
        return Status::NieGelaufen;
    };
    if f.fehler_in_folge > 0 {
        return Status::Fehler(f.fehler_in_folge);
    }
    let Some(takt) = takt else {
        return Status::OhneTakt;
    };
    let Some(alter) = f.alter(jetzt) else {
        return Status::NieGelaufen;
    };
    let grenze = time::Duration::try_from(takt.saturating_mul(2)).unwrap_or(time::Duration::MAX);
    if alter > grenze {
        Status::Veraltet
    } else {
        Status::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const JETZT: OffsetDateTime = datetime!(2026-12-15 12:00 UTC);

    fn frische(erfolg_vor: Option<time::Duration>, fehler: i32) -> Frische {
        Frische {
            quelle_id: "q".into(),
            letzter_versuch: Some(JETZT),
            letzter_erfolg: erfolg_vor.map(|d| JETZT - d),
            letzter_fehler: None,
            fehlertext: None,
            fehler_in_folge: fehler,
        }
    }

    const STUNDE: Option<Duration> = Some(Duration::from_secs(3600));

    #[test]
    fn grenzen_ok_und_veraltet() {
        let h = time::Duration::hours;
        assert_eq!(
            berechnen(Some(&frische(Some(h(1)), 0)), STUNDE, JETZT),
            Status::Ok
        );
        // genau 2 × Soll: noch ok
        assert_eq!(
            berechnen(Some(&frische(Some(h(2)), 0)), STUNDE, JETZT),
            Status::Ok
        );
        let knapp = h(2) + time::Duration::seconds(1);
        assert_eq!(
            berechnen(Some(&frische(Some(knapp), 0)), STUNDE, JETZT),
            Status::Veraltet
        );
    }

    #[test]
    fn fehler_vor_alter_und_takt() {
        let h = time::Duration::hours;
        assert_eq!(
            berechnen(Some(&frische(Some(h(1)), 3)), STUNDE, JETZT),
            Status::Fehler(3)
        );
        // auch veraltet und ohne Takt: Fehler zuerst
        assert_eq!(
            berechnen(Some(&frische(Some(h(30)), 1)), None, JETZT),
            Status::Fehler(1)
        );
        assert_eq!(Status::Fehler(1).text(), "1 Fehler");
        assert_eq!(Status::Fehler(3).text(), "3 Fehler");
    }

    #[test]
    fn nie_gelaufen_und_ohne_takt() {
        assert_eq!(berechnen(None, STUNDE, JETZT), Status::NieGelaufen);
        assert_eq!(berechnen(None, None, JETZT), Status::NieGelaufen);
        assert_eq!(
            berechnen(Some(&frische(None, 0)), STUNDE, JETZT),
            Status::NieGelaufen
        );
        assert_eq!(
            berechnen(
                Some(&frische(Some(time::Duration::hours(1)), 0)),
                None,
                JETZT
            ),
            Status::OhneTakt
        );
        assert_eq!(Status::NieGelaufen.klasse(), "neutral");
    }

    #[test]
    fn riesiger_takt_laeuft_nicht_ueber() {
        let f = frische(Some(time::Duration::days(10_000)), 0);
        assert_eq!(
            berechnen(Some(&f), Some(Duration::from_secs(u64::MAX)), JETZT),
            Status::Ok
        );
    }
}
