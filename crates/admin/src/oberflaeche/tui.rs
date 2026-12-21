//! Oberfläche im Terminal (`quellwerk-admin tui`): ein zeilenbasiertes
//! Menü statt ratatui/crossterm (Entwurf §8, Rückfallebene), damit keine
//! neuen Abhängigkeiten nachgezogen werden müssen. Gleiche Funktionen wie
//! das Web über die Logikschicht: Übersicht (alle 30 s neu, solange nichts
//! getippt wird), Detail, Intake mit Verfolgung bis zum Endstatus,
//! Schlüssel anlegen/rotieren/widerrufen. Der eigene Schlüssel
//! (`quellwerk-oberflaeche-tui`) wird bei Ctrl-C, SIGTERM, `q` und
//! Eingabeende widerrufen.

use std::fmt::Write as _;
use std::io::Write as _;
use std::time::Duration;

use modell::Recht;
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, BufReader, Lines, Stdin};

use super::anzeige::{alter, dauer, groesse, hash_kurz, mb, zahl, zeit, zeit_lang};
use super::{
    Daten, Detail, IntakeAnzeige, NeuerSchluessel, Oberflaeche, QuelleZeile, SchluesselZeile,
    rechte_lesen,
};

/// Takt der Übersicht.
const NEU_LADEN: Duration = Duration::from_secs(30);
/// Takt beim Verfolgen eines Intakes.
const INTAKE_TAKT: Duration = Duration::from_secs(2);
/// Längste Verfolgung eines Intakes.
const INTAKE_HOECHSTENS: Duration = Duration::from_secs(600);

const HILFE: &str = "\
Befehle:
  <Nr|Quelle>                     Quelle im Detail
  i <Nr|Quelle> [JSON-Objekt]     Intake starten (Abruf erzwingen), dann verfolgen
  s                               Schlüssel anzeigen
  a <werkzeug> <rechte> [tage]    Schlüssel anlegen, z. B. a sentinel lesen,intake 90
  r <werkzeug> [tage]             Schlüssel rotieren (Übergang Standard 7 Tage)
  w <id>                          Schlüssel widerrufen (mit Rückfrage)
  Enter                           Übersicht neu laden
  ?                               diese Hilfe
  q                               Ende";

/// Ein eingegebener Befehl.
#[derive(Debug, PartialEq)]
pub enum Befehl {
    Uebersicht,
    Detail(String),
    Intake {
        quelle: String,
        parametersatz: String,
    },
    Schluessel,
    Anlegen {
        werkzeug: String,
        rechte: Vec<Recht>,
        tage: Option<u32>,
    },
    Rotieren {
        werkzeug: String,
        tage: u32,
    },
    Widerrufen(i64),
    Hilfe,
    Ende,
}

fn tage(t: &str) -> Result<u32, String> {
    t.parse::<u32>()
        .ok()
        .filter(|n| *n <= 36_500)
        .ok_or_else(|| format!("ungültige Tageszahl {t:?}"))
}

/// Liest eine Eingabezeile.
pub fn befehl_lesen(zeile: &str) -> Result<Befehl, String> {
    let zeile = zeile.trim();
    let (kopf, rest) = zeile
        .split_once(char::is_whitespace)
        .map_or((zeile, ""), |(k, r)| (k, r.trim()));
    let woerter: Vec<&str> = rest.split_whitespace().collect();
    match (kopf, woerter.as_slice()) {
        ("", _) => Ok(Befehl::Uebersicht),
        ("q" | "quit" | "ende", []) => Ok(Befehl::Ende),
        ("?" | "h" | "hilfe", []) => Ok(Befehl::Hilfe),
        ("s", []) => Ok(Befehl::Schluessel),
        ("i", [quelle, ..]) => Ok(Befehl::Intake {
            quelle: (*quelle).into(),
            parametersatz: rest[quelle.len()..].trim().into(),
        }),
        ("a", [werkzeug, rechte, rest @ ..]) if rest.len() <= 1 => Ok(Befehl::Anlegen {
            werkzeug: (*werkzeug).into(),
            rechte: rechte_lesen(rechte)?,
            tage: rest.first().map(|t| tage(t)).transpose()?,
        }),
        ("r", [werkzeug, rest @ ..]) if rest.len() <= 1 => Ok(Befehl::Rotieren {
            werkzeug: (*werkzeug).into(),
            tage: rest.first().map_or(Ok(7), |t| tage(t))?,
        }),
        ("w", [id]) => id
            .parse()
            .map(Befehl::Widerrufen)
            .map_err(|_| format!("Kennung {id:?} ist keine Zahl")),
        (k, []) if !matches!(k, "i" | "a" | "r" | "w") => Ok(Befehl::Detail(k.into())),
        _ => Err("unbekannter Befehl – ? zeigt die Hilfe".into()),
    }
}

/// Spalten links bündig auf die breiteste Zelle (Zeichen, nicht Bytes).
fn tabelle(kopf: &[&str], zeilen: &[Vec<String>]) -> String {
    let mut breite: Vec<usize> = kopf.iter().map(|k| k.chars().count()).collect();
    for z in zeilen {
        for (b, z) in breite.iter_mut().zip(z) {
            *b = (*b).max(z.chars().count());
        }
    }
    let mut t = String::new();
    let mut zeile = |zellen: &mut dyn Iterator<Item = &str>| {
        let mut l = String::new();
        for (z, b) in zellen.zip(&breite) {
            let _ = write!(l, "{z}{}  ", " ".repeat(b - z.chars().count()));
        }
        let _ = writeln!(t, "{}", l.trim_end());
    };
    zeile(&mut kopf.iter().copied());
    for z in zeilen {
        zeile(&mut z.iter().map(String::as_str));
    }
    t
}

/// Übersicht als Text.
pub fn uebersicht_text(zeilen: &[QuelleZeile], jetzt: OffsetDateTime) -> String {
    let daten: Vec<Vec<String>> = zeilen
        .iter()
        .enumerate()
        .map(|(i, z)| {
            let erfolg = z.frische.as_ref().and_then(|f| f.letzter_erfolg);
            vec![
                (i + 1).to_string(),
                z.id.clone(),
                z.stufe.clone().unwrap_or_else(|| "–".into()),
                if z.saetze > 0 {
                    zahl(z.saetze)
                } else {
                    "–".into()
                },
                mb(z.datei_bytes),
                mb(z.db_bytes),
                zeit(z.letzte_aenderung),
                zeit(erfolg),
                alter(erfolg, jetzt),
                z.takt.map(dauer).unwrap_or_else(|| "–".into()),
                z.status.text(),
            ]
        })
        .collect();
    format!(
        "\nquellwerk – Datenquellen (Stand {})\n\n{}",
        zeit_lang(Some(jetzt)),
        tabelle(
            &[
                "Nr",
                "Quelle",
                "Stufe",
                "Datensätze",
                "Platte MB",
                "DB MB",
                "letzte Änderung",
                "letzter Erfolg",
                "Alter",
                "Soll",
                "Status"
            ],
            &daten
        )
    )
}

/// Detail als Text.
pub fn detail_text(d: &Detail) -> String {
    let z = &d.zeile;
    let f = z.frische.as_ref();
    let mut t = format!(
        "\n{} – {} ({})\n  Stufe {} · Datensätze {} · letzte Änderung {}\n  Speicher: Platte {} MB · Datenbank {} MB (gemessen {})\n  Soll-Takt {}\n  \
letzter Versuch {}\n  letzter Erfolg  {}\n  letzter Fehler  {} · Fehler in Folge {}\n",
        z.id,
        z.name,
        z.status.text(),
        z.stufe.as_deref().unwrap_or("keine (Kennzahl)"),
        zahl(z.saetze),
        zeit_lang(z.letzte_aenderung),
        mb(z.datei_bytes),
        mb(z.db_bytes),
        zeit_lang(z.speicher_gemessen_am),
        z.takt
            .map(dauer)
            .unwrap_or_else(|| "nicht konfiguriert".into()),
        zeit_lang(f.and_then(|f| f.letzter_versuch)),
        zeit_lang(f.and_then(|f| f.letzter_erfolg)),
        zeit_lang(f.and_then(|f| f.letzter_fehler)),
        f.map_or(0, |f| f.fehler_in_folge),
    );
    if let Some(text) = f.and_then(|f| f.aktueller_fehlertext()) {
        let _ = writeln!(t, "  Fehlertext: {text}");
    }
    let intakes: Vec<Vec<String>> = d
        .intakes
        .iter()
        .map(|i| {
            vec![
                i.id.to_string(),
                i.status.clone(),
                i.ausloeser.clone(),
                zeit(Some(i.angelegt_am)),
                match (i.gestartet_am, i.beendet_am) {
                    (Some(a), Some(b)) => dauer((b - a).try_into().unwrap_or_default()),
                    _ => "–".into(),
                },
                i.parametersatz.to_string(),
                i.fehler.clone().unwrap_or_default(),
            ]
        })
        .collect();
    let _ = write!(
        t,
        "\nLetzte Intakes\n{}",
        tabelle(
            &[
                "Nr",
                "Status",
                "Auslöser",
                "angelegt",
                "Dauer",
                "Parametersatz",
                "Fehler"
            ],
            &intakes
        )
    );
    let roh: Vec<Vec<String>> = d
        .rohdateien
        .iter()
        .map(|r| {
            vec![
                zeit(Some(r.erstmals_abgerufen)),
                zeit(Some(r.zuletzt_abgerufen)),
                groesse(r.groesse),
                hash_kurz(&r.sha256),
            ]
        })
        .collect();
    let _ = write!(
        t,
        "\nLetzte Rohdateien\n{}",
        tabelle(&["erstmals", "zuletzt", "Größe", "sha256"], &roh)
    );
    t
}

/// Schlüsselliste als Text.
pub fn schluessel_text(liste: &[SchluesselZeile]) -> String {
    let daten: Vec<Vec<String>> = liste
        .iter()
        .map(|z| {
            let k = &z.info;
            vec![
                k.id.to_string(),
                k.werkzeug.clone(),
                k.rechte.join(","),
                zeit(Some(k.angelegt_am)),
                zeit(k.gueltig_bis),
                zeit(k.widerrufen_am),
                if z.eigener {
                    format!("{} (diese Oberfläche)", z.zustand)
                } else if z.gesperrt {
                    format!("{} (Oberfläche)", z.zustand)
                } else {
                    z.zustand.into()
                },
            ]
        })
        .collect();
    format!(
        "\nWerkzeugschlüssel\n{}",
        tabelle(
            &[
                "Nr",
                "Werkzeug",
                "Rechte",
                "angelegt",
                "gültig bis",
                "widerrufen",
                "Zustand"
            ],
            &daten
        )
    )
}

fn neuer_text(n: &NeuerSchluessel) -> String {
    format!(
        "\nSchlüssel {} für {} angelegt ({}).\nNur jetzt sichtbar, gespeichert ist nur der Hash:\n\n  {}\n",
        n.id, n.werkzeug, n.hinweis, n.klartext
    )
}

fn intake_text(a: &IntakeAnzeige) -> String {
    match a.id {
        Some(id) => format!("Intake {id}: {} [{}]", a.text, a.herkunft),
        None => a.text.clone(),
    }
}

/// Entschärft Steuerzeichen (außer Zeilenumbruch): Fehlertexte, Namen und
/// Parametersätze kommen von außen und dürfen keine Terminal-Sequenzen
/// (Bildschirm löschen, Zwischenablage per OSC 52, Zeilen überschreiben)
/// auslösen. Gegenstück zum HTML-Escaping im Web.
pub fn roh(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() && c != '\n' {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

/// Einzige Ausgabestelle der TUI, immer durch [`roh`].
fn ausgeben(text: &str) {
    let mut o = std::io::stdout().lock();
    let _ = write!(o, "{}", roh(text));
    let _ = o.flush();
}

fn eingabeaufforderung() {
    ausgeben("\n> ");
}

type Eingabe = Lines<BufReader<Stdin>>;

/// Ergebnis eines Warteschritts.
enum Ereignis {
    Zeile(String),
    Takt,
    Ende,
}

async fn warten(eingabe: &mut Eingabe, takt: Duration) -> Ereignis {
    tokio::select! {
        z = eingabe.next_line() => match z {
            Ok(Some(z)) => Ereignis::Zeile(z),
            _ => Ereignis::Ende,
        },
        _ = tokio::time::sleep(takt) => Ereignis::Takt,
        _ = super::signal() => Ereignis::Ende,
    }
}

/// Löst `Nr` oder Quellname auf.
async fn quelle_finden<D: Daten>(ui: &Oberflaeche<D>, wahl: &str) -> Result<String, String> {
    let zeilen = ui.uebersicht(OffsetDateTime::now_utc()).await?;
    if let Ok(n) = wahl.parse::<usize>() {
        return zeilen
            .get(n.wrapping_sub(1))
            .map(|z| z.id.clone())
            .ok_or_else(|| format!("keine Quelle Nr. {n}"));
    }
    zeilen
        .iter()
        .find(|z| z.id == wahl)
        .map(|z| z.id.clone())
        .ok_or_else(|| format!("unbekannte Quelle {wahl:?}"))
}

async fn uebersicht_zeigen<D: Daten>(ui: &Oberflaeche<D>) {
    let jetzt = OffsetDateTime::now_utc();
    match ui.uebersicht(jetzt).await {
        Ok(z) => ausgeben(&uebersicht_text(&z, jetzt)),
        Err(e) => ausgeben(&format!("\nDatenbank: {e}\n")),
    }
    if let Some(g) = ui.intake_gesperrt() {
        ausgeben(&format!("\nIntake nicht möglich: {g}\n"));
    }
    ausgeben("\n? Hilfe · q Ende · Enter neu laden\n");
}

/// Verfolgt einen Intake bis zum Endstatus; Enter bricht die Verfolgung ab.
/// `false`: Ende gewünscht (Signal oder Eingabeende).
async fn intake_verfolgen<D: Daten>(
    ui: &Oberflaeche<D>,
    eingabe: &mut Eingabe,
    mut a: IntakeAnzeige,
) -> bool {
    ausgeben(&format!("{}\n", intake_text(&a)));
    let Some(id) = a.id else { return true };
    if !a.ende {
        ausgeben("(verfolge bis zum Endstatus, Enter bricht ab)\n");
    }
    let start = tokio::time::Instant::now();
    while !a.ende && start.elapsed() < INTAKE_HOECHSTENS {
        match warten(eingabe, INTAKE_TAKT).await {
            Ereignis::Zeile(_) => return true,
            Ereignis::Ende => return false,
            Ereignis::Takt => {}
        }
        let neu = ui.intake_stand(id).await;
        if neu.text != a.text {
            ausgeben(&format!("{}\n", intake_text(&neu)));
        }
        a = neu;
    }
    true
}

/// Führt einen Befehl aus; `false`: Ende.
async fn ausfuehren<D: Daten>(ui: &Oberflaeche<D>, eingabe: &mut Eingabe, befehl: Befehl) -> bool {
    let jetzt = OffsetDateTime::now_utc();
    match befehl {
        Befehl::Uebersicht => uebersicht_zeigen(ui).await,
        Befehl::Hilfe => ausgeben(&format!("\n{HILFE}\n")),
        Befehl::Ende => return false,
        Befehl::Detail(wahl) => match quelle_finden(ui, &wahl).await {
            Ok(q) => match ui.detail(&q, jetzt).await {
                Ok(Some(d)) => ausgeben(&detail_text(&d)),
                Ok(None) => ausgeben(&format!("unbekannte Quelle {q:?}\n")),
                Err(e) => ausgeben(&format!("Datenbank: {e}\n")),
            },
            Err(e) => ausgeben(&format!("{e}\n")),
        },
        Befehl::Intake {
            quelle,
            parametersatz,
        } => match quelle_finden(ui, &quelle).await {
            Ok(q) => {
                let a = ui.intake_starten(&q, &parametersatz).await;
                return intake_verfolgen(ui, eingabe, a).await;
            }
            Err(e) => ausgeben(&format!("{e}\n")),
        },
        Befehl::Schluessel => match ui.schluessel(jetzt).await {
            Ok(l) => ausgeben(&schluessel_text(&l)),
            Err(e) => ausgeben(&format!("Datenbank: {e}\n")),
        },
        Befehl::Anlegen {
            werkzeug,
            rechte,
            tage,
        } => match ui.schluessel_anlegen(&werkzeug, &rechte, tage).await {
            Ok(n) => ausgeben(&neuer_text(&n)),
            Err(e) => ausgeben(&format!("nicht angelegt: {e}\n")),
        },
        Befehl::Rotieren { werkzeug, tage } => {
            match ui.schluessel_rotieren(&werkzeug, tage).await {
                Ok(n) => ausgeben(&neuer_text(&n)),
                Err(e) => ausgeben(&format!("nicht rotiert: {e}\n")),
            }
        }
        Befehl::Widerrufen(id) => {
            let liste = ui.schluessel(jetzt).await.unwrap_or_default();
            let Some(k) = liste.iter().find(|k| k.info.id == id) else {
                ausgeben(&format!("Schlüssel {id} unbekannt\n"));
                return true;
            };
            if k.gesperrt {
                ausgeben(
                    "Dieser Schlüssel gehört einer Oberfläche und ist hier nicht widerrufbar.\n",
                );
                return true;
            }
            if k.info.widerrufen_am.is_some() {
                ausgeben(&format!("Schlüssel {id} ist schon widerrufen\n"));
                return true;
            }
            ausgeben(&format!(
                "Schlüssel {id} ({}, {}) widerrufen? [j/N] ",
                k.info.werkzeug,
                k.info.rechte.join(",")
            ));
            match warten(eingabe, Duration::MAX).await {
                Ereignis::Zeile(z) if matches!(z.trim(), "j" | "J" | "ja") => {
                    match ui.schluessel_widerrufen(id).await {
                        Ok(w) => ausgeben(&format!("Schlüssel {id} ({w}) widerrufen\n")),
                        Err(e) => ausgeben(&format!("nicht widerrufen: {e}\n")),
                    }
                }
                Ereignis::Ende => return false,
                _ => ausgeben("abgebrochen\n"),
            }
        }
    }
    true
}

/// Hauptschleife bis `q`, Eingabeende, Ctrl-C oder SIGTERM; widerruft dann
/// den eigenen Schlüssel.
pub async fn laufen<D: Daten>(ui: Oberflaeche<D>) {
    let mut eingabe = BufReader::new(tokio::io::stdin()).lines();
    uebersicht_zeigen(&ui).await;
    eingabeaufforderung();
    // Neu laden nur, solange die Übersicht das Letzte auf dem Schirm ist.
    let mut auf_uebersicht = true;
    loop {
        let takt = if auf_uebersicht {
            NEU_LADEN
        } else {
            Duration::MAX
        };
        match warten(&mut eingabe, takt).await {
            Ereignis::Ende => break,
            Ereignis::Takt => uebersicht_zeigen(&ui).await,
            Ereignis::Zeile(z) => match befehl_lesen(&z) {
                Ok(b) => {
                    auf_uebersicht = b == Befehl::Uebersicht;
                    if !ausfuehren(&ui, &mut eingabe, b).await {
                        break;
                    }
                }
                Err(e) => ausgeben(&format!("{e}\n")),
            },
        }
        eingabeaufforderung();
    }
    ausgeben("\n");
    ui.beenden().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oberflaeche::{KonfigAuszug, Testdaten};

    #[test]
    fn befehle() {
        assert_eq!(befehl_lesen("  ").unwrap(), Befehl::Uebersicht);
        assert_eq!(befehl_lesen("q").unwrap(), Befehl::Ende);
        assert_eq!(befehl_lesen("3").unwrap(), Befehl::Detail("3".into()));
        assert_eq!(
            befehl_lesen("cisa_kev").unwrap(),
            Befehl::Detail("cisa_kev".into())
        );
        assert_eq!(
            befehl_lesen("i 2 { \"cve\": \"CVE-2026-0001\" }").unwrap(),
            Befehl::Intake {
                quelle: "2".into(),
                parametersatz: "{ \"cve\": \"CVE-2026-0001\" }".into()
            }
        );
        assert_eq!(
            befehl_lesen("i nvd").unwrap(),
            Befehl::Intake {
                quelle: "nvd".into(),
                parametersatz: String::new()
            }
        );
        assert_eq!(
            befehl_lesen("a sentinel lesen,intake 90").unwrap(),
            Befehl::Anlegen {
                werkzeug: "sentinel".into(),
                rechte: vec![Recht::Lesen, Recht::Intake],
                tage: Some(90)
            }
        );
        assert_eq!(
            befehl_lesen("r sentinel").unwrap(),
            Befehl::Rotieren {
                werkzeug: "sentinel".into(),
                tage: 7
            }
        );
        assert_eq!(befehl_lesen("w 12").unwrap(), Befehl::Widerrufen(12));
        for falsch in ["i", "a sentinel", "a x lesen,root", "w x", "r x -1", "x y"] {
            assert!(befehl_lesen(falsch).is_err(), "{falsch}");
        }
    }

    #[tokio::test]
    async fn texte_mit_beispieldaten() {
        let jetzt = OffsetDateTime::now_utc();
        let konfig = KonfigAuszug::aus_text("[quelle.cisa_kev]\ntakt_s = 86400\n").unwrap();
        let ui = Oberflaeche::neu(Testdaten::beispiel(jetzt), konfig);
        let u = uebersicht_text(&ui.uebersicht(jetzt).await.unwrap(), jetzt);
        assert!(u.contains("1   cisa_kev") && u.contains("3 Fehler"), "{u}");
        let d = detail_text(&ui.detail("beispiel_b", jetzt).await.unwrap().unwrap());
        assert!(d.contains("Fehlertext: HTTP 503"));
        assert_eq!(quelle_finden(&ui, "4").await.unwrap(), "nvd");
        assert!(quelle_finden(&ui, "0").await.is_err());
        assert!(quelle_finden(&ui, "fremd").await.is_err());
        let s = schluessel_text(&ui.schluessel(jetzt).await.unwrap());
        assert!(s.contains("beispiel-werkzeug"));
    }

    #[tokio::test]
    async fn steuerzeichen_von_aussen_entschaerft() {
        let jetzt = OffsetDateTime::now_utc();
        let mut d = Testdaten::beispiel(jetzt);
        let boese = "\x1b[2J\x1b]52;c;QUJD\x07\rX\u{9b}31m";
        d.frische[2].fehlertext = Some(boese.into());
        d.quellen[2].name = boese.into();
        d.intakes.lock().unwrap()[0].fehler = Some(boese.into());
        d.intakes.lock().unwrap()[0].parametersatz = serde_json::json!({ "x": boese });
        d.schluessel.lock().unwrap()[0].werkzeug = boese.into();
        let ui = Oberflaeche::neu(d, KonfigAuszug::aus_text("").unwrap());
        let texte = [
            detail_text(&ui.detail("beispiel_b", jetzt).await.unwrap().unwrap()),
            detail_text(&ui.detail("cisa_kev", jetzt).await.unwrap().unwrap()),
            schluessel_text(&ui.schluessel(jetzt).await.unwrap()),
            intake_text(&IntakeAnzeige::fehler(boese)),
        ];
        for t in texte {
            let r = roh(&t);
            assert!(!r.chars().any(|c| c.is_control() && c != '\n'), "{r:?}");
            assert!(r.contains('\u{FFFD}'));
        }
        assert_eq!(roh("a\nb"), "a\nb");
    }
}
