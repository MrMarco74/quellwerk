//! Vorschau der Web-Oberfläche mit erfundenen Daten (ohne Datenbank und
//! ohne Dienst), z. B. für Screenshots:
//!
//! ```text
//! cargo run -p admin --example web_demo -- <zert.pem> <schluessel.pem> [PORT]
//! ```
//!
//! Lauscht auf 127.0.0.1, nimmt nur Verbindungen von 127.0.0.1 an und
//! erwartet `Host: localhost`.

use admin::oberflaeche::{DienstZugang, KonfigAuszug, Oberflaeche, Testdaten, web};
use time::OffsetDateTime;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [zert, schluessel, rest @ ..] = args.as_slice() else {
        return Err("Aufruf: web_demo <zert.pem> <schluessel.pem> [PORT]".into());
    };
    let port: u16 = rest
        .first()
        .map_or(Ok(8095), |p| p.parse())
        .map_err(|_| "PORT")?;
    // Einordnung der Nutzung wie in deploy/quellwerk.toml; nvd bleibt hier
    // absichtlich ohne Angabe ("unbekannt").
    let text = [
        ("cisa_kev", 86400, "offen", "US-Behördendaten, gemeinfrei"),
        (
            "cve_org",
            3600,
            "offen",
            "CVE-Nutzungsbedingungen erlauben Nutzung",
        ),
        (
            "beispiel_b",
            21600,
            "grauzone",
            "Bedingungen nicht gefunden",
        ),
        (
            "vulncheck_kev",
            86400,
            "kommerziell",
            "Lizenzierte Quelle mit Konto",
        ),
    ]
    .iter()
    .map(|(id, t, n, h)| {
        format!("[quelle.{id}]\ntakt_s = {t}\nnutzung = \"{n}\"\nnutzung_hinweis = \"{h}\"\n")
    })
    .collect::<String>()
        + "[quelle.nvd]\ntakt_s = 7200\n";
    let konfig = KonfigAuszug::aus_text(&text)?;
    let mut daten = Testdaten::beispiel(OffsetDateTime::now_utc());
    daten.quellen.push(speicher::QuelleInfo {
        id: "vulncheck_kev".into(),
        name: "VulnCheck KEV/XDB".into(),
        anbieter: "beispiel".into(),
        stufe: Some("B".into()),
        nutzungsbedingungen: "intern".into(),
        nutzung: None,
    });
    let mut ui = Oberflaeche::neu(daten, konfig);
    ui.dienst = DienstZugang::Nicht("Vorschau ohne Dienst".into());
    let tls = web::server::tls_laden(zert.as_ref(), schluessel.as_ref())?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let zustand = web::Zustand::neu(ui, "localhost")?;
    eprintln!("Vorschau: https://localhost:{port}/");
    web::laufen(zustand, listener, tls, "127.0.0.1".parse().unwrap()).await;
    Ok(())
}
