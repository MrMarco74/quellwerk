//! Erstbestand Red Hat aus dem Gesamtarchiv: `archiv redhat` (ohne Datenbank)
//! und `import saetze` gegen PostgreSQL 16 mit TimescaleDB.
//!
//! Braucht `DATABASE_URL` (Superuser, z. B. der Test-Container), deshalb
//! `#[ignore]`. Das Archiv ist ein kleines synthetisches `tar.zst` aus der
//! VEX-Vorlage der Parser-Tests.

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use abrufer::Abrufer;
use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::redhat_csaf::{self as rh, RedHatCsaf};
use admin::redhat_archiv::{self, Verzeichnis};
use admin::saetze;
use serde_json::json;
use speicher::{IMPORT_MARKE, NeuerRohsatz, Rohablage, Speicher};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, ConnectOptions, Connection};
use time::{Month, OffsetDateTime};

const OHNE_DB: &str = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)";
const VEX: &str = include_str!("../../parser/tests/fixtures/redhat_vex.json");
const CVE_VORLAGE: &str = "CVE-2026-33818";
const QUELLE: &str = "rhel_vex";
static ZAEHLER: AtomicU32 = AtomicU32::new(0);
static MIGRATION_SPERRE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn eindeutig() -> String {
    format!(
        "{}_{}_{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos() / 1000,
        ZAEHLER.fetch_add(1, Ordering::Relaxed)
    )
}

struct Umgebung {
    speicher: Speicher,
    name: String,
    basis: PgConnectOptions,
    verzeichnis: PathBuf,
    ablage: Rohablage,
}

impl Umgebung {
    async fn neu() -> Self {
        let url = std::env::var("DATABASE_URL").expect(OHNE_DB);
        let basis = PgConnectOptions::from_str(&url).expect("DATABASE_URL ungültig");
        let name = format!("qw_saetze_{}", eindeutig());
        let mut verbindung = basis.connect().await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut verbindung)
            .await
            .unwrap();
        verbindung.close().await.unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(basis.clone().database(&name))
            .await
            .unwrap();
        let speicher = Speicher::aus_pool(pool);
        {
            let _sperre = MIGRATION_SPERRE.lock().await;
            speicher.migrieren().await.unwrap();
        }
        let verzeichnis = std::env::temp_dir().join(format!("qw_saetze_{}", eindeutig()));
        std::fs::create_dir_all(&verzeichnis).unwrap();
        let ablage = Rohablage::neu(verzeichnis.join("roh")).unwrap();
        Self {
            speicher,
            name,
            basis,
            verzeichnis,
            ablage,
        }
    }

    async fn zahl(&self, sql: &str) -> i64 {
        let (n,): (i64,) = sqlx::query_as(AssertSqlSafe(sql.to_owned()))
            .fetch_one(self.speicher.pool())
            .await
            .unwrap();
        n
    }

    async fn importieren(&self, stand: Option<OffsetDateTime>) -> saetze::Bericht {
        saetze::importieren(
            &self.speicher,
            &self.ablage,
            QUELLE,
            &self.verzeichnis.join("teile"),
            stand,
            |_| {},
        )
        .await
        .unwrap()
    }

    async fn aufraeumen(self) {
        self.speicher.pool().close().await;
        let mut v = self.basis.connect().await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.name
        )))
        .execute(&mut v)
        .await
        .unwrap();
        let _ = std::fs::remove_dir_all(&self.verzeichnis);
    }
}

fn vex(cve: &str) -> Vec<u8> {
    VEX.replace(CVE_VORLAGE, cve).into_bytes()
}

/// tar-Eintrag mit gültigem ustar-Kopf und Auffüllung.
fn eintrag(tar: &mut Vec<u8>, name: &str, daten: &[u8]) {
    let mut k = [0u8; 512];
    k[..name.len()].copy_from_slice(name.as_bytes());
    k[100..107].copy_from_slice(b"0000644");
    k[124..135].copy_from_slice(format!("{:011o}", daten.len()).as_bytes());
    k[136..147].copy_from_slice(b"15123456701");
    k[156] = b'0';
    k[257..263].copy_from_slice(b"ustar\0");
    k[263..265].copy_from_slice(b"00");
    k[148..156].copy_from_slice(b"        ");
    let summe: u32 = k.iter().map(|b| *b as u32).sum();
    k[148..155].copy_from_slice(format!("{summe:06o}\0").as_bytes());
    tar.extend_from_slice(&k);
    tar.extend_from_slice(daten);
    tar.resize(tar.len().div_ceil(512) * 512, 0);
}

/// Archiv mit drei VEX-Dokumenten, als Datei `csaf_vex_2026-12-13.tar.zst`.
fn archiv(verzeichnis: &std::path::Path) -> PathBuf {
    let mut tar = Vec::new();
    for cve in ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"] {
        let nummer = cve.rsplit('-').next().unwrap();
        eintrag(&mut tar, &format!("2026/cve-2026-{nummer}.json"), &vex(cve));
    }
    tar.resize(tar.len() + 1024, 0);
    let pfad = verzeichnis.join("csaf_vex_2026-12-13.tar.zst");
    std::fs::write(&pfad, zstd::stream::encode_all(tar.as_slice(), 3).unwrap()).unwrap();
    pfad
}

/// Was der Takt für ein Dokument speichern würde.
fn takt(cve: &str) -> abrufer::Datensatz {
    let a = RedHatCsaf::neu(
        QUELLE,
        "redhat",
        rh::URL,
        rh::Verzeichnis::Vex,
        Arc::new(abrufer::Systemuhr),
        Http::neu(&HttpKonfig::default()).unwrap(),
    );
    let mut d = a
        .zerlegen(&abrufer::Lieferung {
            url: format!("{}/vex/2026/{}.json", rh::URL, cve.to_lowercase()),
            parametersatz: json!({"art": "geaendert"}),
            inhalt: vex(cve),
        })
        .unwrap();
    assert_eq!(d.len(), 1);
    d.remove(0)
}

fn tag(t: u8) -> OffsetDateTime {
    time::Date::from_calendar_date(2026, Month::December, t)
        .unwrap()
        .midnight()
        .assume_utc()
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn archiv_zerlegen_und_importieren() {
    let u = Umgebung::neu().await;
    let teile = u.verzeichnis.join("teile");
    let stand =
        redhat_archiv::archiv_zerlegen(&archiv(&u.verzeichnis), Verzeichnis::Vex, &teile, 2)
            .unwrap();
    assert_eq!(stand.saetze, 3);
    assert_eq!(stand.teile.len(), 2);
    assert_eq!(stand.archivdatum.as_deref(), Some("2026-12-13"));

    // CVE-2026-0002 hat schon einen echten Abruf (ohne Marke).
    u.speicher.quelle_sicherstellen(QUELLE).await.unwrap();
    let echt = takt("CVE-2026-0002");
    u.speicher
        .rohsaetze_schreiben(
            tag(10),
            &[NeuerRohsatz {
                quelle_id: QUELLE.into(),
                schluessel: echt.schluessel.clone(),
                quellzeit: echt.quellzeit,
                inhalt: echt.inhalt.clone(),
                rohdatei_id: None,
            }],
        )
        .await
        .unwrap();

    let b = u.importieren(None).await;
    assert_eq!(b.stand, "2026-12-13");
    assert_eq!((b.teile, b.saetze), (2, 3));
    assert_eq!(b.ergebnis.neu, 2);
    assert_eq!(b.ergebnis.echter_abruf, 1);
    assert_eq!(b.abgleich.import_aktuell, 2);
    assert_eq!(b.abgleich.echt_aktuell, 1);
    assert_eq!(b.abgleich.fehlt, 0);
    assert!(b.stimmt());
    assert!(saetze::ausgabe(&b).contains("stimmt"));

    // Importierter Satz: Marke wie cyberlage, sonst genau der Takt-Satz.
    let r = u
        .speicher
        .aktuell(QUELLE, "CVE-2026-0001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.abgerufen_von, tag(13));
    assert!(r.rohdatei_id.is_some());
    let mut inhalt = r.inhalt.clone();
    let marke = inhalt
        .as_object_mut()
        .unwrap()
        .remove(IMPORT_MARKE)
        .unwrap();
    assert_eq!(
        marke,
        json!({"werkzeug": redhat_archiv::WERKZEUG, "stand": "2026-12-13"})
    );
    let soll = takt("CVE-2026-0001");
    assert_eq!(inhalt, soll.inhalt);
    assert_eq!(r.quellzeit, soll.quellzeit);
    assert_eq!(r.schluessel, soll.schluessel);

    // Der echte Abruf bleibt unangetastet.
    let r2 = u
        .speicher
        .aktuell(QUELLE, "CVE-2026-0002")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r2.abgerufen_von, tag(10));
    assert!(r2.inhalt.get(IMPORT_MARKE).is_none());

    // Je Teil eine Rohdatei mit eigener Herkunft.
    assert_eq!(
        u.zahl("SELECT count(*) FROM rohdatei WHERE herkunft_url LIKE 'import:redhat_archiv/csaf_vex_2026-12-13.tar.zst/teil-%'")
            .await,
        2
    );

    // Zweiter Lauf: nichts doppelt.
    let b2 = u.importieren(None).await;
    assert_eq!(b2.ergebnis.neu, 0);
    assert_eq!(b2.ergebnis.unveraendert, 2);
    assert_eq!(b2.ergebnis.echter_abruf, 1);
    assert!(b2.stimmt());
    assert_eq!(
        u.zahl("SELECT count(*) FROM rohsatz WHERE quelle_id = 'rhel_vex'")
            .await,
        3
    );
    assert_eq!(u.zahl("SELECT count(*) FROM rohdatei").await, 2);

    // Ein älterer Stand überschreibt den jüngeren Import nicht.
    let b3 = u.importieren(Some(tag(6))).await;
    assert_eq!(b3.ergebnis.neu, 0);
    assert_eq!(b3.ergebnis.juengerer_import, 2);

    // Falsche Quelle wird abgelehnt.
    let falsch = saetze::importieren(&u.speicher, &u.ablage, "rhel_csaf", &teile, None, |_| {})
        .await
        .unwrap_err();
    assert!(falsch.to_string().contains("rhel_vex"), "{falsch}");

    // Ohne stand.json kein Import.
    std::fs::remove_file(teile.join(redhat_archiv::STAND_DATEI)).unwrap();
    assert!(
        saetze::importieren(&u.speicher, &u.ablage, QUELLE, &teile, None, |_| {})
            .await
            .is_err()
    );
    u.aufraeumen().await;
}
