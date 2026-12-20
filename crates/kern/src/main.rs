//! Dienst `quellwerk`: Datenhaltung, Scheduler, Intake, API und MCP.
//!
//! Aufruf: `quellwerk [--pruefen | mcp-stdio]`. Konfiguration aus `QUELLWERK_KONFIG`
//! (Standard `/etc/quellwerk/quellwerk.toml`), Datenbank aus `DATABASE_URL`,
//! Zugänge der Quellen aus der Datenbank (verschlüsselt, Hauptschlüssel
//! `QUELLWERK_ZUGANGSSCHLUESSEL`), sonst aus `QUELLWERK_VULNCHECK_TOKEN`,
//! `QUELLWERK_NVD_API_KEY` und `QUELLWERK_CLOUDFLARE_TOKEN`; Protokollstufe aus
//! `QUELLWERK_LOG`.
//! `--pruefen` liest und prüft nur die Konfiguration. `mcp-stdio` startet
//! nur den lesenden MCP-Server auf stdin/stdout (Schlüssel mit Recht `lesen`
//! aus `QUELLWERK_SCHLUESSEL`), ohne Abrufe, Intake und API.
//!
//! Migrationen spielt der Dienst nicht selbst ein (er läuft ohne
//! Eigentümerrechte): `quellwerk-admin migrieren` beim Ausrollen. Fehlen
//! Migrationen, startet der Dienst nicht. Die API (`[api]`) lauscht mit TLS,
//! ohne TLS nur auf Loopback. SIGTERM oder Strg-C beendet geordnet: keine
//! neuen Verbindungen und Abrufe, laufende Anfragen höchstens `auslauf_s`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use abrufer::quellen::CveVorrat;
use abrufer::{Planer, Systemuhr, Uhr};
use kern::api::{ApiZustand, router};
use kern::mcp::McpZustand;
use kern::{
    Bezuege, DbAblage, DbBuch, DbVorrat, Geheimnisse, Konfig, STANDARD_PFAD, abrufer_bauen,
    aufraeumjob, einstufjob, quellen_anlegen, vermessjob,
};
use speicher::{Rohablage, Speicher};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(e) = kern::protokoll::einrichten() {
        eprintln!("quellwerk: {e}");
        return ExitCode::from(2);
    }
    let pfad = std::env::var_os("QUELLWERK_KONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(STANDARD_PFAD));
    let konfig = match Konfig::laden(&pfad) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("quellwerk: {e}");
            return ExitCode::from(2);
        }
    };
    if std::env::args().any(|a| a == "--pruefen") {
        println!(
            "quellwerk {}: Konfiguration ok ({} Anbieter, {} Quellen)",
            env!("CARGO_PKG_VERSION"),
            konfig.anbieter.len(),
            konfig.quelle.len()
        );
        return ExitCode::SUCCESS;
    }
    if std::env::args().nth(1).as_deref() == Some("mcp-stdio") {
        return match mcp_stdio(konfig).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(fehler = %e, "MCP (stdio) gescheitert");
                ExitCode::FAILURE
            }
        };
    }
    match starten(konfig).await {
        Ok(()) => {
            tracing::info!("beendet");
            ExitCode::SUCCESS
        }
        Err(e) => {
            tracing::error!(fehler = %e, "Start oder Lauf gescheitert");
            ExitCode::FAILURE
        }
    }
}

/// Nur lesender MCP-Server über stdio: legt nichts an, beendet keine Intakes.
async fn mcp_stdio(konfig: Konfig) -> Result<(), Box<dyn std::error::Error>> {
    let schluessel =
        std::env::var("QUELLWERK_SCHLUESSEL").map_err(|_| "QUELLWERK_SCHLUESSEL fehlt")?;
    let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL fehlt")?;
    let speicher = Speicher::verbinden(&url).await?;
    let werkzeug = kern::mcp::schluessel_pruefen(&speicher, &schluessel).await?;
    drop(schluessel);
    tracing::info!(%werkzeug, "MCP (stdio) gestartet");
    kern::mcp::stdio(McpZustand {
        speicher: speicher.clone(),
        uhr: Arc::new(Systemuhr),
        freigegeben: konfig.mcp_quellen(),
        durchsuchbar: konfig.suche_quellen(),
    })
    .await?;
    speicher.pool().close().await;
    Ok(())
}

async fn starten(mut konfig: Konfig) -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL fehlt")?;
    let speicher = Speicher::verbinden(&url).await?;
    let fehlend = speicher.ausstehende_migrationen().await?;
    if !fehlend.is_empty() {
        return Err(format!(
            "Migrationen fehlen ({fehlend:?}); zuerst `quellwerk-admin migrieren`"
        )
        .into());
    }
    // TLS und Port vor allem anderen, damit Fehler früh auffallen.
    let tls = match (&konfig.api.tls_zertifikat, &konfig.api.tls_schluessel) {
        (Some(z), Some(s)) => Some(kern::server::tls_laden(z, s)?),
        _ => None,
    };
    let listener = TcpListener::bind(konfig.api.adresse)
        .await
        .map_err(|e| format!("API {}: {e}", konfig.api.adresse))?;
    quellen_anlegen(&speicher, &konfig).await?;
    let rohablage = Arc::new(Rohablage::neu(&konfig.allgemein.rohablage)?);
    let uhr: Arc<dyn Uhr> = Arc::new(Systemuhr);

    // Geheimnisse: Datenbank (verschlüsselt) vor Umgebung; ohne NVD-Schlüssel wird das NVD-Limit
    // herabgesetzt, deshalb vor `konfig.limits()`.
    let vorrat: Arc<dyn CveVorrat> = Arc::new(DbVorrat {
        speicher: speicher.clone(),
        uhr: Arc::clone(&uhr),
        kev: "cisa_kev".into(),
        ziel: "cve_org".into(),
    });
    let buch = Arc::new(DbBuch {
        speicher: speicher.clone(),
    });
    let abrufer = abrufer_bauen(
        &mut konfig,
        Geheimnisse::laden(&speicher).await,
        Arc::clone(&uhr),
        Bezuege {
            vorrat: Some(vorrat),
            buch: Some(buch.clone()),
        },
    )?;
    let eintraege = konfig.planeintraege(&abrufer)?;

    let ablage = Arc::new(DbAblage {
        speicher: speicher.clone(),
        rohablage: Arc::clone(&rohablage),
    });
    // Offene Intakes vom letzten Lauf sind verwaist (Zusammenlegung im Speicher).
    let verwaist = speicher.intakes_nach_neustart_beenden(uhr.jetzt()).await?;
    if verwaist > 0 {
        tracing::warn!(verwaist, "offene Intakes nach Neustart beendet");
    }
    // Intake auf Anforderung: Planer::anfordern/warten/stand (API ab S1-M6).
    let planer = Planer::neu(
        Arc::new(konfig.limits()),
        ablage,
        buch.clone(),
        Arc::clone(&uhr),
        konfig.planer_konfig(),
    );
    let (stopp_tx, stopp) = watch::channel(false);
    for a in konfig.auf_anforderung(&abrufer) {
        tracing::info!(quelle = a.quelle_id(), "nur auf Anforderung (Intake)");
        planer.anmelden(a);
    }
    let mut laeufe = planer.starten(eintraege, stopp.clone());
    laeufe.spawn(aufraeumjob(
        speicher.clone(),
        Arc::clone(&rohablage),
        Arc::clone(&uhr),
        Duration::from_secs(konfig.allgemein.aufraeumen_takt_s),
        konfig.aufbewahrung(),
        stopp.clone(),
    ));
    laeufe.spawn(vermessjob(
        speicher.clone(),
        Arc::clone(&rohablage),
        Arc::clone(&uhr),
        Duration::from_secs(konfig.allgemein.vermessen_takt_s),
        stopp.clone(),
    ));
    laeufe.spawn(einstufjob(speicher.clone(), stopp.clone()));
    // MCP als eigener Router ohne Schreibpfade am selben Listener.
    let mcp = kern::mcp::router(Arc::new(McpZustand {
        speicher: speicher.clone(),
        uhr: Arc::clone(&uhr),
        freigegeben: konfig.mcp_quellen(),
        durchsuchbar: konfig.suche_quellen(),
    }));
    let api = router(Arc::new(ApiZustand {
        speicher: speicher.clone(),
        rohablage,
        planer,
        buch,
        uhr,
        max_warten: Duration::from_secs(konfig.api.max_warten_s),
        durchsuchbar: konfig.suche_quellen(),
    }))
    .merge(mcp);
    tracing::info!(
        adresse = %konfig.api.adresse,
        tls = tls.is_some(),
        version = env!("CARGO_PKG_VERSION"),
        "gestartet"
    );
    let auslauf = Duration::from_secs(konfig.api.auslauf_s);
    laeufe.spawn(kern::server::bedienen(
        listener,
        api,
        tls,
        kern::server::Grenzen::aus(&konfig.api),
        auslauf,
        stopp,
    ));

    let stoppsignal = signal();
    tokio::pin!(stoppsignal);
    let mut fehler = None;
    loop {
        tokio::select! {
            _ = &mut stoppsignal => {
                tracing::info!("Stoppsignal, beende geordnet");
                break;
            }
            Some(r) = laeufe.join_next() => {
                // Ein Absturz (Panik) beendet den Dienst, damit systemd neu startet.
                if let Err(e) = r {
                    tracing::error!(fehler = %e, "Lauf abgestürzt, beende");
                    fehler = Some(e);
                    break;
                }
            }
        }
    }
    let _ = stopp_tx.send(true);
    // Abrufe und Aufräumen beenden sich beim Stopp; Frist etwas über dem Auslauf.
    let frist = auslauf + Duration::from_secs(5);
    let warten = async { while laeufe.join_next().await.is_some() {} };
    if tokio::time::timeout(frist, warten).await.is_err() {
        tracing::warn!("Läufe nicht rechtzeitig beendet, abgebrochen");
        laeufe.abort_all();
    }
    speicher.pool().close().await;
    match fehler {
        Some(e) => Err(e.into()),
        None => Ok(()),
    }
}

/// Wartet auf SIGTERM oder Strg-C.
async fn signal() {
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(fehler = %e, "SIGTERM nicht abfangbar");
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
