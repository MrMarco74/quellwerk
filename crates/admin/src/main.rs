//! Werkzeug `quellwerk-admin`: Migrationen einspielen, Werkzeugschlüssel
//! anlegen, rotieren und widerrufen, Frische anzeigen.
//!
//! Datenbank aus `DATABASE_URL` (Eigentümer der Tabellen). Ein neuer Schlüssel
//! kommt aus `QUELLWERK_NEUER_SCHLUESSEL` (z. B. Erstwert aus LabControl) oder
//! wird erzeugt und genau einmal auf stdout ausgegeben; gespeichert wird nur
//! sein Hash. `import cyberlage` übernimmt den Erstbestand aus den Dateien von
//! Cyberlage (S1-M8, siehe `admin::cyberlage`). `archiv redhat` zerlegt das
//! Red-Hat-Gesamtarchiv ohne Datenbank in Teil-Dateien, `import saetze` spielt
//! sie ein (siehe `admin::redhat_archiv`, `admin::saetze`). `web` und `tui` sind die
//! Oberflächen (siehe `admin::oberflaeche`).

use std::process::ExitCode;

use admin::oberflaeche::sperre;
use modell::Recht;
use speicher::{SCHLUESSEL_PRAEFIX, Speicher, schluessel_hash};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const HILFE: &str = "\
Aufruf: quellwerk-admin <Befehl>

  migrieren                              Migrationen einspielen (Eigentümerrolle)
  schluessel anlegen <werkzeug> --rechte lesen[,bewerten][,intake][,intake_web] [--gueltig-tage N]
  schluessel rotieren <werkzeug> [--uebergang-tage N]   (Standard 7 Tage)
  schluessel widerrufen <id>
  schluessel liste
  frische                                letzter Erfolg und Alter je Quelle
  verweise nachtragen [--quelle <ID>]    CVE-Verweise vorhandener Sätze (GHSA, OSV, EUVD,
                                         USN, RHSA, Cisco, VMSA) verknüpfen; wiederholbar
  import cyberlage --quelle <DIR> [--stand JJJJ-MM-TT] [--ablage <DIR>]
                                         Erstbestand: CVE.org-Daten, NVD-Quartale, kw/
                                         (Standard-Ablage /var/lib/quellwerk/roh)
  archiv redhat --verzeichnis vex|advisories --archiv <DATEI.tar.zst> --ziel <DIR>
      [--saetze-je-teil N]               Red-Hat-Gesamtarchiv in Teil-Dateien zerlegen
                                         (ohne Datenbank; Standard 5000 Sätze je Teil)
  import saetze --quelle <ID> --ordner <DIR> [--stand JJJJ-MM-TT] [--ablage <DIR>]
                                         Teil-Dateien (z. B. aus archiv redhat) einspielen
  web --adresse <IP[:PORT]> --proxy <IP> --hostname <NAME> [--konfig <DATEI>]
      [--dienst-name <NAME>] [--tls-zertifikat <PEM> --tls-schluessel <PEM>]
                                         Web-Oberfläche hinter dem Reverse-Proxy (TLS,
                                         Port 8095, nur Verbindungen von --proxy, Host
                                         --hostname; TLS-Dateien sonst aus [api])
  tui [--konfig <DATEI>] [--dienst-name <NAME>]
                                         Oberfläche im Terminal (Zeilenmenü)

Umgebung: DATABASE_URL; optional QUELLWERK_NEUER_SCHLUESSEL (sonst erzeugt),
QUELLWERK_KONFIG (Standard /etc/quellwerk/quellwerk.toml), QUELLWERK_LOG.";

/// Mindestlänge eines vorgegebenen Schlüssels (ohne Präfix).
const MIN_LAENGE: usize = 32;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args.is_empty() || matches!(args[0], "-h" | "--hilfe" | "--help") {
        println!("quellwerk-admin {}\n\n{HILFE}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    match ausfuehren(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("quellwerk-admin: {e}");
            ExitCode::FAILURE
        }
    }
}

type Fehler = Box<dyn std::error::Error>;

async fn verbinden() -> Result<Speicher, Fehler> {
    let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL fehlt")?;
    Ok(Speicher::verbinden(&url).await?)
}

async fn ausfuehren(args: &[&str]) -> Result<(), Fehler> {
    match args {
        ["migrieren"] => {
            let s = verbinden().await?;
            s.migrieren().await?;
            println!("Migrationen eingespielt");
        }
        ["schluessel", "anlegen", werkzeug, rest @ ..] => {
            sperre::pruefen(werkzeug)?;
            let rechte = rechte_lesen(wert(rest, "--rechte")?.ok_or("--rechte fehlt")?)?;
            let gueltig_bis = match wert(rest, "--gueltig-tage")? {
                Some(t) => Some(OffsetDateTime::now_utc() + time::Duration::days(tage(t)?)),
                None => None,
            };
            let klartext = neuer_schluessel()?;
            let s = verbinden().await?;
            let id = s
                .schluessel_anlegen(werkzeug, &schluessel_hash(&klartext), &rechte, gueltig_bis)
                .await??;
            eprintln!("Schlüssel {id} für {werkzeug} angelegt");
            ausgeben(&klartext);
        }
        ["schluessel", "rotieren", werkzeug, rest @ ..] => {
            sperre::pruefen(werkzeug)?;
            let frist = time::Duration::days(match wert(rest, "--uebergang-tage")? {
                Some(t) => tage(t)?,
                None => 7,
            });
            let klartext = neuer_schluessel()?;
            let s = verbinden().await?;
            let (id, alt) = s
                .schluessel_rotieren(werkzeug, &schluessel_hash(&klartext), frist)
                .await??;
            eprintln!(
                "Schlüssel {id} für {werkzeug} angelegt; {alt} bisherige laufen in {} Tagen ab",
                frist.whole_days()
            );
            ausgeben(&klartext);
        }
        ["schluessel", "widerrufen", id] => {
            let id: i64 = id.parse().map_err(|_| "Kennung ist keine Zahl")?;
            let s = verbinden().await?;
            if !s.schluessel_widerrufen(id).await? {
                return Err(format!("Schlüssel {id} unbekannt oder schon widerrufen").into());
            }
            println!("Schlüssel {id} widerrufen");
        }
        ["schluessel", "liste"] => {
            let s = verbinden().await?;
            let jetzt = OffsetDateTime::now_utc();
            println!("id\twerkzeug\trechte\tangelegt\tgueltig_bis\tstatus");
            for k in s.schluessel_liste().await? {
                let status = if k.widerrufen_am.is_some() {
                    "widerrufen"
                } else if k.gueltig_bis.is_some_and(|g| g <= jetzt) {
                    "abgelaufen"
                } else {
                    "gültig"
                };
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{status}",
                    k.id,
                    k.werkzeug,
                    k.rechte.join(","),
                    zeit(Some(k.angelegt_am)),
                    zeit(k.gueltig_bis),
                );
            }
        }
        ["frische"] => {
            let s = verbinden().await?;
            let jetzt = OffsetDateTime::now_utc();
            println!("quelle\tletzter_erfolg\talter_h\tfehler_in_folge");
            for f in s.frische_alle().await? {
                let alter = f
                    .alter(jetzt)
                    .map(|a| format!("{:.1}", a.as_seconds_f64() / 3600.0))
                    .unwrap_or_else(|| "-".into());
                println!(
                    "{}\t{}\t{alter}\t{}",
                    f.quelle_id,
                    zeit(f.letzter_erfolg),
                    f.fehler_in_folge
                );
            }
        }
        ["verweise", "nachtragen", rest @ ..] => {
            let s = verbinden().await?;
            let quellen: Vec<String> = match wert(rest, "--quelle")? {
                Some(q) => {
                    if !speicher::quellen_mit_verweisen().any(|v| v == q) {
                        return Err(format!("Quelle {q} hat keine CVE-Verweise").into());
                    }
                    vec![q.to_owned()]
                }
                None => speicher::quellen_mit_verweisen()
                    .map(str::to_owned)
                    .collect(),
            };
            for q in quellen {
                let (mut gelesen, mut neu) = (0u64, 0u64);
                let mut nach: Option<String> = None;
                loop {
                    let (g, n, letzter) = s.verweise_nachtragen(&q, nach.as_deref(), 500).await?;
                    gelesen += g;
                    neu += n;
                    match letzter {
                        Some(l) => nach = Some(l),
                        None => break,
                    }
                }
                println!("{q}: {gelesen} Sätze gelesen, {neu} Verknüpfungen neu");
            }
        }
        ["import", "cyberlage", rest @ ..] => {
            let quelle = wert(rest, "--quelle")?.ok_or("--quelle fehlt")?;
            let stand = match wert(rest, "--stand")? {
                Some(t) => Some(admin::cyberlage::stand_lesen(t).map_err(|e| e.to_string())?),
                None => None,
            };
            let ablage = speicher::Rohablage::neu(
                wert(rest, "--ablage")?.unwrap_or("/var/lib/quellwerk/roh"),
            )?;
            let s = verbinden().await?;
            let bericht =
                admin::cyberlage::importieren(&s, &ablage, std::path::Path::new(quelle), stand)
                    .await
                    .map_err(|e| e.to_string())?;
            let abgleich = admin::cyberlage::abgleichen(&s, &bericht)
                .await
                .map_err(|e| e.to_string())?;
            print!("{}", admin::cyberlage::ausgabe(&bericht, &abgleich));
            if abgleich.iter().any(|z| !z.stimmt) {
                return Err("Zählabgleich weicht ab".into());
            }
        }
        ["archiv", "redhat", rest @ ..] => {
            let verzeichnis = wert(rest, "--verzeichnis")?.ok_or("--verzeichnis fehlt")?;
            let verzeichnis = admin::redhat_archiv::Verzeichnis::aus_text(verzeichnis)
                .ok_or("--verzeichnis: vex oder advisories")?;
            let archiv = wert(rest, "--archiv")?.ok_or("--archiv fehlt")?;
            let ziel = wert(rest, "--ziel")?.ok_or("--ziel fehlt")?;
            let je_teil = match wert(rest, "--saetze-je-teil")? {
                Some(t) => t
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or("--saetze-je-teil: Zahl größer 0")?,
                None => admin::redhat_archiv::SAETZE_JE_TEIL,
            };
            let stand = admin::redhat_archiv::archiv_zerlegen(
                std::path::Path::new(archiv),
                verzeichnis,
                std::path::Path::new(ziel),
                je_teil,
            )
            .map_err(|e| e.to_string())?;
            print!("{}", admin::redhat_archiv::ausgabe(&stand));
        }
        ["import", "saetze", rest @ ..] => {
            let quelle = wert(rest, "--quelle")?.ok_or("--quelle fehlt")?;
            let ordner = wert(rest, "--ordner")?.ok_or("--ordner fehlt")?;
            let stand = match wert(rest, "--stand")? {
                Some(t) => Some(admin::cyberlage::stand_lesen(t).map_err(|e| e.to_string())?),
                None => None,
            };
            let ablage = speicher::Rohablage::neu(
                wert(rest, "--ablage")?.unwrap_or("/var/lib/quellwerk/roh"),
            )?;
            let s = verbinden().await?;
            let bericht = admin::saetze::importieren(
                &s,
                &ablage,
                quelle,
                std::path::Path::new(ordner),
                stand,
                |zeile| eprintln!("{zeile}"),
            )
            .await
            .map_err(|e| e.to_string())?;
            print!("{}", admin::saetze::ausgabe(&bericht));
            if !bericht.stimmt() {
                return Err("Zählabgleich weicht ab".into());
            }
        }
        ["web", rest @ ..] => web(rest).await?,
        ["tui", rest @ ..] => tui(rest).await?,
        _ => return Err(format!("unbekannter Aufruf\n\n{HILFE}").into()),
    }
    Ok(())
}

/// `quellwerk-admin web`: erst alles prüfen und binden, dann den eigenen
/// Schlüssel anlegen (Entwurf §9.2), damit Fehlstarts nichts hinterlassen.
async fn web(rest: &[&str]) -> Result<(), Fehler> {
    use admin::oberflaeche::{DienstZiel, KonfigAuszug, Oberflaeche, konfig, protokoll, web};
    protokoll::einrichten(tracing::Level::INFO)?;
    let adresse = web::adresse_lesen(wert(rest, "--adresse")?.ok_or("--adresse fehlt")?)?;
    let proxy = web::proxy_lesen(wert(rest, "--proxy")?.ok_or("--proxy fehlt")?)?;
    let hostname = web::hostname_lesen(wert(rest, "--hostname")?.ok_or("--hostname fehlt")?)?;
    let konfig = KonfigAuszug::laden(&konfig::pfad(wert(rest, "--konfig")?))?;
    let zert = match wert(rest, "--tls-zertifikat")? {
        Some(p) => std::path::PathBuf::from(p),
        None => konfig.api.tls_zertifikat.clone().ok_or(
            "kein TLS-Zertifikat (--tls-zertifikat oder [api].tls_zertifikat); die Web-Oberfläche läuft nur mit TLS",
        )?,
    };
    let schl = match wert(rest, "--tls-schluessel")? {
        Some(p) => std::path::PathBuf::from(p),
        None => konfig
            .api
            .tls_schluessel
            .clone()
            .ok_or("kein TLS-Schlüssel (--tls-schluessel oder [api].tls_schluessel)")?,
    };
    let tls = web::server::tls_laden(&zert, &schl)?;
    let listener = tokio::net::TcpListener::bind(adresse)
        .await
        .map_err(|e| format!("{adresse}: {e}"))?;
    let ziel = DienstZiel::aus_konfig(&konfig, wert(rest, "--dienst-name")?);
    let s = verbinden().await?;
    let mut ui = Oberflaeche::starten(s, konfig, sperre::WERKZEUG_WEB, ziel).await?;
    ui.zugang = admin::oberflaeche::ZugangsEinstellung::aus_umgebung();
    let zustand = web::Zustand::neu(ui, &hostname)?;
    web::laufen(zustand, listener, tls, proxy).await;
    Ok(())
}

/// `quellwerk-admin tui`: Zeilenmenü mit eigenem Schlüssel.
async fn tui(rest: &[&str]) -> Result<(), Fehler> {
    use admin::oberflaeche::{DienstZiel, KonfigAuszug, Oberflaeche, konfig, protokoll, tui};
    protokoll::einrichten(tracing::Level::INFO)?;
    let konfig = KonfigAuszug::laden(&konfig::pfad(wert(rest, "--konfig")?))?;
    let ziel = DienstZiel::aus_konfig(&konfig, wert(rest, "--dienst-name")?);
    let s = verbinden().await?;
    let ui = Oberflaeche::starten(s, konfig, sperre::WERKZEUG_TUI, ziel).await?;
    tui::laufen(ui).await;
    Ok(())
}

/// Wert einer Option `--name wert`.
fn wert<'a>(rest: &[&'a str], name: &str) -> Result<Option<&'a str>, Fehler> {
    match rest.iter().position(|a| *a == name) {
        Some(i) => rest
            .get(i + 1)
            .copied()
            .map(Some)
            .ok_or_else(|| format!("{name} ohne Wert").into()),
        None => Ok(None),
    }
}

fn tage(text: &str) -> Result<i64, Fehler> {
    text.parse::<i64>()
        .ok()
        .filter(|t| *t >= 0)
        .ok_or_else(|| format!("ungültige Tageszahl {text:?}").into())
}

fn rechte_lesen(text: &str) -> Result<Vec<Recht>, Fehler> {
    text.split(',')
        .map(|r| Recht::aus_text(r.trim()).ok_or_else(|| format!("unbekanntes Recht {r:?}").into()))
        .collect()
}

/// Vorgegebener Schlüssel aus der Umgebung oder 32 Zufallsbytes als Hex.
fn neuer_schluessel() -> Result<String, Fehler> {
    if let Ok(v) = std::env::var("QUELLWERK_NEUER_SCHLUESSEL") {
        let rest = v
            .strip_prefix(SCHLUESSEL_PRAEFIX)
            .ok_or("QUELLWERK_NEUER_SCHLUESSEL muss mit qw_ beginnen")?;
        if rest.len() < MIN_LAENGE || !rest.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(format!(
                "QUELLWERK_NEUER_SCHLUESSEL: nach qw_ mindestens {MIN_LAENGE} Zeichen [A-Za-z0-9]"
            )
            .into());
        }
        return Ok(v);
    }
    Ok(admin::oberflaeche::zufallsschluessel()?)
}

/// Gibt den Schlüssel aus; nur wenn er erzeugt wurde (ein vorgegebener ist
/// dem Aufrufer schon bekannt und soll nicht in Ausgaben landen).
fn ausgeben(klartext: &str) {
    if std::env::var_os("QUELLWERK_NEUER_SCHLUESSEL").is_none() {
        println!("{klartext}");
        eprintln!("Der Schlüssel wird nur jetzt angezeigt; gespeichert ist nur sein Hash.");
    }
}

fn zeit(t: Option<OffsetDateTime>) -> String {
    t.and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| "-".into())
}
