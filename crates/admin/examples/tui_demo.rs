//! Vorschau der TUI mit erfundenen Daten (ohne Datenbank und Dienst):
//! `cargo run -p admin --example tui_demo`.

use admin::oberflaeche::{DienstZugang, KonfigAuszug, Oberflaeche, Testdaten, tui};
use time::OffsetDateTime;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), String> {
    let konfig = KonfigAuszug::aus_text(
        "[quelle.cisa_kev]\ntakt_s = 86400\n[quelle.cve_org]\ntakt_s = 3600\n\
         [quelle.beispiel_b]\ntakt_s = 21600\n[quelle.nvd]\ntakt_s = 7200\n",
    )?;
    let mut ui = Oberflaeche::neu(Testdaten::beispiel(OffsetDateTime::now_utc()), konfig);
    ui.dienst = DienstZugang::Nicht("Vorschau ohne Dienst".into());
    tui::laufen(ui).await;
    Ok(())
}
