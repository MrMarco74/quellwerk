//! Die CLI lehnt reservierte Werkzeugnamen ab, bevor sie die Datenbank
//! anfasst (Entwurf §9.8); läuft daher ohne `DATABASE_URL`.

use std::process::Command;

fn admin(args: &[&str]) -> (bool, String) {
    let aus = Command::new(env!("CARGO_BIN_EXE_quellwerk-admin"))
        .args(args)
        .env_remove("DATABASE_URL")
        .env_remove("QUELLWERK_NEUER_SCHLUESSEL")
        .output()
        .unwrap();
    (
        aus.status.success(),
        String::from_utf8_lossy(&aus.stderr).into_owned(),
    )
}

#[test]
fn reservierte_namen_in_der_cli_gesperrt() {
    for name in [
        "quellwerk-oberflaeche-web",
        "quellwerk-oberflaeche-tui",
        "quellwerk-oberflaeche",
    ] {
        let (ok, err) = admin(&["schluessel", "anlegen", name, "--rechte", "lesen"]);
        assert!(!ok && err.contains("reserviert"), "anlegen {name}: {err}");
        let (ok, err) = admin(&["schluessel", "rotieren", name]);
        assert!(!ok && err.contains("reserviert"), "rotieren {name}: {err}");
    }
    // ein freier Name scheitert erst an der fehlenden Datenbank
    let (ok, err) = admin(&["schluessel", "anlegen", "sentinel", "--rechte", "lesen"]);
    assert!(!ok && err.contains("DATABASE_URL"), "{err}");
}
