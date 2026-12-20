//! Speichermessung mit der echten Gesamtdatei (nur von Hand):
//! `QW_DEBIAN_DATEI=/pfad/json[.gz] QW_DEBIAN_TEILE=8 cargo test -p parser --release --test debian_speicher -- --ignored --nocapture`

fn hwm_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|r| r.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap()
}

#[test]
#[ignore = "braucht die echte Datei in QW_DEBIAN_DATEI"]
fn spitzenspeicher_echte_datei() {
    // Ohne Datei überspringen: `--include-ignored` (DB-Tests, CI) soll nicht scheitern.
    let Ok(pfad) = std::env::var("QW_DEBIAN_DATEI") else {
        eprintln!("QW_DEBIAN_DATEI nicht gesetzt, Messung übersprungen");
        return;
    };
    let start = hwm_kb();
    let roh = std::fs::read(pfad).unwrap();
    let nach_lesen = hwm_kb();
    let teile: u32 = std::env::var("QW_DEBIAN_TEILE")
        .ok()
        .and_then(|t| t.parse().ok())
        .unwrap_or(8);
    let z = parser::debian::zerlegen(&roh, 1, teile).unwrap();
    let nach_zerlegen = hwm_kb();
    println!(
        "Teil 1/{teile}: roh {} MB, Sätze {}, Warnungen {}, HWM start {} MB, nach Lesen {} MB, nach Zerlegen {} MB",
        roh.len() / 1_000_000,
        z.saetze.len(),
        z.warnungen.len(),
        start / 1000,
        nach_lesen / 1000,
        nach_zerlegen / 1000
    );
}
