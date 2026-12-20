//! Parser-Tests der Katalog-Quellen mit echten, gekürzten Dateien vom 20.12.2026:
//! - `ssvc_register.json`: `data/json/ssvc_object_registry.json` aus dem
//!   SSVC-Repository, gekürzt auf die Entscheidungstabellen CISA Coordinator
//!   2.0.3, CISA BOD 26-04 1.0.0 und Utility 1.0.0 (andere Objekttypen
//!   entfernt).
//! - `ssvc_cisa_*.csv`: die CSV-Dateien derselben Tabellen aus `data/csv/cisa/`
//!   (unverändert); der Satz muss Kopf und Zeilen genau so liefern.
//! - `cwe_katalog.xml.zip`: `cwec_latest.xml.zip` (CWE 5.1), gekürzt auf die
//!   Schwächen 79, 1004, 1187 (veraltet) und die Ansicht 1000; Namen von
//!   Einreichern entfernt.
//! - `attack_enterprise.json`, `attack_ics.json`: STIX-Bundles aus
//!   `attack-stix-data` (Version 20.1), gekürzt auf wenige Objekte je Typ,
//!   Fremdverweise und Mitwirkende entfernt. Enthalten sind eine zurückgezogene
//!   Technik (T1174) samt einer alten Maßnahme mit derselben T-Kennung und im
//!   ICS-Bundle eine Software mit eigener Quellangabe (S0017).

use parser::{cwe, mitre_attack, ssvc};
use serde_json::{Value, json};
use time::macros::datetime;

const SSVC: &[u8] = include_bytes!("fixtures/ssvc_register.json");
const SSVC_CO: &str = include_str!("fixtures/ssvc_cisa_coordinator_2_0_3.csv");
const SSVC_BOD: &str = include_str!("fixtures/ssvc_cisa_bod_26_04_1_0_0.csv");
const CWE: &[u8] = include_bytes!("fixtures/cwe_katalog.xml.zip");
const ATT_ENT: &[u8] = include_bytes!("fixtures/attack_enterprise.json");
const ATT_ICS: &[u8] = include_bytes!("fixtures/attack_ics.json");

fn schluessel(z: &parser::Zerlegung) -> Vec<&str> {
    z.saetze.iter().map(|s| s.schluessel.as_str()).collect()
}

fn satz<'a>(z: &'a parser::Zerlegung, k: &str) -> &'a Value {
    &z.saetze
        .iter()
        .find(|s| s.schluessel == k)
        .unwrap_or_else(|| panic!("{k} fehlt"))
        .inhalt
}

// ---------------------------------------------------------------- SSVC

/// Rekonstruiert die CSV aus `kopf` und `zeilen` (wie im SSVC-Repository:
/// erste Spalte laufende Nummer, Werte ohne Anführungszeichen).
fn als_csv(i: &Value) -> String {
    let mut s = String::new();
    let kopf: Vec<&str> = i["kopf"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    s.push_str(&format!("row,{}\n", kopf.join(",")));
    for (n, z) in i["zeilen"].as_array().unwrap().iter().enumerate() {
        let w: Vec<&str> = z
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        s.push_str(&format!("{n},{}\n", w.join(",")));
    }
    s
}

fn csv_normal(t: &str) -> String {
    t.lines()
        .map(|l| l.trim_end_matches('\r').replace('"', ""))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

#[test]
fn ssvc_ein_satz_je_tabelle() {
    let z = ssvc::zerlegen(SSVC).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    assert_eq!(
        schluessel(&z),
        [
            "cisa:DT_BOD2604:1.0.0",
            "cisa:DT_CO:2.0.3",
            "ssvc:DT_U:1.0.0"
        ]
    );
    assert!(z.saetze.iter().all(|s| s.quellzeit.is_none()));

    let co = satz(&z, "cisa:DT_CO:2.0.3");
    assert_eq!(co["name"], "CISA Coordinator");
    assert_eq!(co["datei"], "cisa_coordinator_2_0_3");
    assert_eq!(co["ergebnis"], "cisa:CISA:1.1.0");
    assert_eq!(
        co["spalten"],
        json!([
            "ssvc:E:1.1.0",
            "ssvc:A:2.0.0",
            "ssvc:TI:1.0.0",
            "ssvc:MWI:1.0.0",
            "cisa:CISA:1.1.0"
        ])
    );
    // Der Report-Builder erwartet genau 36 Zeilen.
    assert_eq!(co["zeilen"].as_array().unwrap().len(), 36);
    assert_eq!(co["zuordnung"].as_array().unwrap().len(), 36);
    assert_eq!(
        co["zeilen"][35],
        json!(["active", "yes", "total", "high", "act"])
    );
    assert_eq!(co["zuordnung"][0]["ssvc:E:1.1.0"], "N");
    let e = &co["entscheidungspunkte"][0];
    assert_eq!(e["id"], "ssvc:E:1.1.0");
    assert_eq!(e["name"], "Exploitation");
    assert_eq!(e["werte"][2]["key"], "A");
    assert_eq!(e["werte"][2]["name"], "Active");
    assert!(e["werte"][2]["definition"].as_str().unwrap().len() > 10);
    assert_eq!(co["entscheidungspunkte"].as_array().unwrap().len(), 5);
}

#[test]
fn ssvc_gleich_der_csv_im_repository() {
    let z = ssvc::zerlegen(SSVC).unwrap();
    for (k, csv) in [
        ("cisa:DT_CO:2.0.3", SSVC_CO),
        ("cisa:DT_BOD2604:1.0.0", SSVC_BOD),
    ] {
        assert_eq!(als_csv(satz(&z, k)), csv_normal(csv), "{k}");
    }
    // Die BOD-Tabelle hat eine andere Spaltenfolge als ihre Punkteliste.
    let bod = satz(&z, "cisa:DT_BOD2604:1.0.0");
    assert_eq!(bod["spalten"][0], "cisa:KEV:1.0.0");
    assert_eq!(bod["kopf"][0], "In KEV v1.0.0 (cisa)");
}

/// Ersetzt im Register-Text das erste `alt` nach `anker`. Über `Value` geht
/// es nicht: ohne `preserve_order` ginge die Spaltenfolge der Zeilen verloren.
fn ersetzt(text: &str, anker: &str, alt: &str, neu: &str) -> String {
    let a = text.find(anker).unwrap_or_else(|| panic!("{anker} fehlt"));
    let b = a + text[a..].find(alt).unwrap_or_else(|| panic!("{alt} fehlt"));
    format!("{}{neu}{}", &text[..b], &text[b + alt.len()..])
}

fn register() -> String {
    String::from_utf8(SSVC.to_vec()).unwrap()
}

#[test]
fn ssvc_kaputte_tabelle_wird_uebersprungen() {
    let t = ersetzt(
        &register(),
        r#""outcome": "cisa:CISA:1.1.0""#,
        r#""ssvc:E:1.1.0": "N""#,
        r#""ssvc:E:1.1.0": "X""#,
    );
    let t = ersetzt(&t, r#""name": "Utility","#, "Utility", " ");
    let z = ssvc::zerlegen(t.as_bytes()).unwrap();
    assert_eq!(schluessel(&z), ["cisa:DT_BOD2604:1.0.0"]);
    assert_eq!(z.warnungen.len(), 2, "{:?}", z.warnungen);
    assert!(
        z.warnungen[0].contains("cisa:DT_CO:2.0.3: Zeile 0: Wert X unbekannt"),
        "{:?}",
        z.warnungen
    );
    assert!(z.warnungen[1].contains("ssvc:DT_U:1.0.0: ohne Name"));
}

#[test]
fn ssvc_doppelte_spalte_ist_fehler_der_tabelle() {
    // Doppelte Schlüssel in einer Zeile: serde_json würde den letzten nehmen,
    // der Parser lehnt die Datei ab.
    let text = register().replacen(
        "\"ssvc:E:1.1.0\": \"N\",",
        "\"ssvc:E:1.1.0\": \"N\", \"ssvc:E:1.1.0\": \"P\",",
        1,
    );
    assert_ne!(text.as_bytes(), SSVC);
    assert!(ssvc::zerlegen(text.as_bytes()).is_err());
}

#[test]
fn ssvc_ohne_tabellen_ist_fehler() {
    let leer = register().replace("\"DecisionTable\"", "\"Anderes\"");
    assert!(ssvc::zerlegen(leer.as_bytes()).is_err());
    let t = ersetzt(
        &register(),
        "",
        r#""outcome": "cisa:BOD2604:1.0.0""#,
        r#""outcome": null"#,
    );
    let t = ersetzt(&t, "", r#""name": "CISA Coordinator","#, r#""name": "","#);
    let t = ersetzt(&t, "", r#""name": "Utility","#, r#""name": "","#);
    assert!(ssvc::zerlegen(t.as_bytes()).is_err());
    assert!(ssvc::zerlegen(b"[]").is_err());
}

// ---------------------------------------------------------------- CWE

#[test]
fn cwe_ein_satz_je_eintrag() {
    let z = cwe::zerlegen_zip(CWE).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    assert_eq!(
        schluessel(&z),
        ["_katalog", "CWE-79", "CWE-1000", "CWE-1004", "CWE-1187"]
    );
    assert_eq!(
        z.saetze[0].inhalt,
        json!({"name": "CWE", "version": "5.1", "datum": "2026-12-16"})
    );

    let s = z.saetze.iter().find(|s| s.schluessel == "CWE-79").unwrap();
    assert_eq!(s.quellzeit, Some(datetime!(2026-12-16 0:00 UTC)));
    let i = &s.inhalt;
    assert_eq!(i["id"], "CWE-79");
    assert_eq!(i["nummer"], 79);
    assert_eq!(i["art"], "schwaeche");
    assert_eq!(
        i["name"],
        "Improper Neutralization of Input During Web Page Generation"
    );
    assert_eq!(i["abstraktion"], "Base");
    assert_eq!(i["struktur"], "Simple");
    assert_eq!(i["status"], "Stable");
    assert_eq!(i["zuordnung"], "Allowed");
    assert_eq!(i["eltern"], json!(["CWE-74"]));
    assert!(
        i["beschreibung"]
            .as_str()
            .unwrap()
            .starts_with("The product does not neutralize")
    );
    assert_eq!(
        i["beziehungen"][0],
        json!({"art": "ChildOf", "cwe": "CWE-74", "ansicht": "1000", "ordinal": "Primary"})
    );
    let cves = i["beispiel_cves"].as_array().unwrap();
    assert_eq!(cves.len(), 20);
    assert!(cves.contains(&json!("CVE-2021-25926")));
    assert_eq!(i["geaendert"], "2026-12-16");
}

#[test]
fn cwe_veraltet_und_ansicht() {
    let z = cwe::zerlegen_zip(CWE).unwrap();
    let alt = satz(&z, "CWE-1187");
    assert_eq!(alt["status"], "Deprecated");
    assert_eq!(alt["zuordnung"], "Prohibited");
    assert_eq!(alt["eltern"], json!([]));

    let v = satz(&z, "CWE-1000");
    assert_eq!(v["art"], "ansicht");
    assert_eq!(v["typ"], "Graph");
    assert_eq!(v["mitglieder"].as_array().unwrap().len(), 10);
    assert_eq!(v["mitglieder"][0], "CWE-284");
    assert!(v.get("abstraktion").is_none());

    assert_eq!(satz(&z, "CWE-1004")["eltern"], json!(["CWE-732"]));
}

const KOPF: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8" Name="CWE" Version="5.1" Date="2026-12-16">"#;

fn katalog(innen: &str) -> String {
    format!("{KOPF}<Weaknesses>{innen}</Weaknesses></Weakness_Catalog>")
}

#[test]
fn cwe_eintraege_ohne_id_name_oder_doppelt_warnen() {
    let x = katalog(
        r#"<Weakness ID="20" Name="Improper Input Validation" Abstraction="Class" Structure="Simple" Status="Stable">
             <Description>Eins &amp; zwei <![CDATA[<drei>]]></Description>
             <Related_Weaknesses>
               <Related_Weakness Nature="ChildOf" CWE_ID="707" View_ID="1003"/>
               <Related_Weakness Nature="ChildOf" CWE_ID="1" View_ID="1000"/>
               <Related_Weakness Nature="ChildOf" CWE_ID="2" View_ID="1000" Ordinal="Primary"/>
             </Related_Weaknesses>
           </Weakness>
           <Weakness ID="x" Name="Kaputt"/>
           <Weakness ID="21"/>
           <Weakness ID="20" Name="Doppelt"/>"#,
    );
    let z = cwe::zerlegen_xml(&x).unwrap();
    assert_eq!(schluessel(&z), ["_katalog", "CWE-20"]);
    assert_eq!(z.warnungen.len(), 3, "{:?}", z.warnungen);
    let i = satz(&z, "CWE-20");
    assert_eq!(i["name"], "Improper Input Validation");
    assert_eq!(i["beschreibung"], "Eins & zwei <drei>");
    // Eltern nur aus Ansicht 1000, „Primary“ zuerst.
    assert_eq!(i["eltern"], json!(["CWE-2", "CWE-1"]));
    assert_eq!(i["geaendert"], Value::Null);
}

#[test]
fn cwe_kaputte_dateien_sind_fehler() {
    for x in [
        String::new(),
        "<Andere/>".to_string(),
        format!("{KOPF}</Weakness_Catalog>"),
        katalog("<Weakness ID=\"1\" Name=\"a\">"),
        katalog("<Weakness ID=\"1\" Name=\"a\"></Description></Weakness>"),
        format!("{KOPF}<Weaknesses><Weakness ID=\"1\" Name=\"a\"/></Weaknesses>"),
        katalog("<Weakness ID=\"1\" Name=\"a\" <"),
    ] {
        assert!(cwe::zerlegen_xml(&x).is_err(), "{x}");
    }
    assert!(cwe::zerlegen_zip(b"kein zip").is_err());
}

// ---------------------------------------------------------------- ATT&CK

#[test]
fn attack_ein_satz_je_objekt() {
    let z = mitre_attack::zerlegen(ATT_ENT).unwrap();
    assert_eq!(
        schluessel(&z),
        [
            "_sammlung:Enterprise ATT&CK",
            "C0024",
            "G0016",
            "M1036",
            "S0002",
            "T1059",
            "T1059.001",
            "T1174",
            "T1556.002",
            "TA0002",
            "TA0006",
        ]
    );
    // T1556.002 nennt zwei Taktiken, die im gekürzten Bundle fehlen.
    assert_eq!(z.warnungen.len(), 2, "{:?}", z.warnungen);
    assert!(z.warnungen.iter().all(|w| w.contains("T1556.002")));

    let meta = satz(&z, "_sammlung:Enterprise ATT&CK");
    assert_eq!(meta["version"], "20.1");

    let s = z
        .saetze
        .iter()
        .find(|s| s.schluessel == "T1059.001")
        .unwrap();
    assert_eq!(s.quellzeit, Some(datetime!(2026-09-18 13:23:14.419 UTC)));
    let t = &s.inhalt;
    assert_eq!(t["typ"], "technik");
    assert_eq!(t["name"], "PowerShell");
    assert_eq!(t["subtechnik"], true);
    assert_eq!(t["eltern"], "T1059");
    assert_eq!(
        t["taktiken"],
        json!([{"id": "TA0002", "name": "Execution", "kurzname": "execution"}])
    );
    assert_eq!(t["plattformen"], json!(["Windows", "Linux", "macOS"]));
    assert_eq!(t["domaenen"], json!(["enterprise-attack"]));
    assert_eq!(t["url"], "https://attack.mitre.org/techniques/T1059/001");
    assert_eq!(t["deprecated"], false);
    assert_eq!(t["revoked"], false);
    let b = t["beschreibung"].as_str().unwrap();
    assert!(!b.contains("(Citation:"), "{b}");
    assert!(b.chars().count() <= mitre_attack::MAX_BESCHREIBUNG);

    assert_eq!(satz(&z, "T1059")["eltern"], Value::Null);
    assert_eq!(satz(&z, "TA0006")["kurzname"], "credential-access");
    assert_eq!(satz(&z, "G0016")["typ"], "gruppe");
    assert_eq!(satz(&z, "G0016")["aliase"][0], "APT29");
    assert_eq!(satz(&z, "S0002")["art"], "tool");
    assert_eq!(satz(&z, "M1036")["typ"], "massnahme");
    assert_eq!(satz(&z, "C0024")["typ"], "kampagne");
}

#[test]
fn attack_zurueckgezogen_und_alte_massnahme() {
    let z = mitre_attack::zerlegen(ATT_ENT).unwrap();
    // Die alte Maßnahme mit Kennung T1174 verdrängt die Technik nicht.
    let t = satz(&z, "T1174");
    assert_eq!(t["typ"], "technik");
    assert_eq!(t["name"], "Password Filter DLL");
    assert_eq!(t["revoked"], true);
    assert_eq!(t["ersetzt_durch"], "T1556.002");
    assert!(!z.warnungen.iter().any(|w| w.contains("doppelt")));
}

#[test]
fn attack_ics_mit_vorsilbe_fuer_eigene_quelle() {
    let z = mitre_attack::zerlegen(ATT_ICS).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    assert_eq!(
        schluessel(&z),
        ["_sammlung:ICS ATT&CK", "T0817", "TA0108", "ics:S0017"]
    );
    let s = satz(&z, "ics:S0017");
    assert_eq!(s["name"], "EKANS");
    assert_eq!(s["deprecated"], true);
    assert_eq!(satz(&z, "T0817")["taktiken"][0]["id"], "TA0108");
}

#[test]
fn attack_doppelte_kennung_bestes_objekt_gewinnt() {
    let mut v: Value = serde_json::from_slice(ATT_ENT).unwrap();
    let objekte = v["objects"].as_array_mut().unwrap();
    let mut kopie = objekte
        .iter()
        .find(|o| o["name"] == "Mimikatz")
        .unwrap()
        .clone();
    kopie["id"] = json!("tool--00000000-0000-4000-8000-000000000000");
    kopie["name"] = json!("Alt");
    kopie["x_mitre_deprecated"] = json!(true);
    objekte.insert(0, kopie);
    let z = mitre_attack::zerlegen(&serde_json::to_vec(&v).unwrap()).unwrap();
    assert_eq!(satz(&z, "S0002")["name"], "Mimikatz");
    assert!(z.warnungen.iter().any(|w| w.contains("S0002 doppelt")));
}

#[test]
fn attack_kein_bundle_ist_fehler() {
    for roh in [
        &b"{}"[..],
        br#"{"type": "bundle"}"#,
        br#"{"type": "x", "objects": []}"#,
        br#"{"type": "bundle", "objects": []}"#,
        br#"{"type": "bundle", "objects": [{"type": "identity"}]}"#,
        b"[]",
        br#"{"type": "bundle", "objects": [}"#,
    ] {
        assert!(
            mitre_attack::zerlegen(roh).is_err(),
            "{}",
            String::from_utf8_lossy(roh)
        );
    }
}

#[test]
fn attack_kennungen_und_kurzbeschreibung() {
    assert!(mitre_attack::kennung_passt("T1059.001", "T"));
    assert!(mitre_attack::kennung_passt("TA0002", "TA"));
    assert!(!mitre_attack::kennung_passt("T1174", "M"));
    assert!(!mitre_attack::kennung_passt("TA0002", "T"));
    assert_eq!(
        mitre_attack::kurzbeschreibung("Erster Satz.(Citation: X Y) Weiter.\n\nZweiter Absatz."),
        "Erster Satz. Weiter."
    );
    assert_eq!(mitre_attack::DOMAENEN, ["enterprise", "ics", "mobile"]);
}
