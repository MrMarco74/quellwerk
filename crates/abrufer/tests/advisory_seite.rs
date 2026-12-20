//! Tests der Quelle `advisory_seite` gegen einen lokalen Mock: Abruf, PDF,
//! Grenzen und vor allem der SSRF-Schutz (Weiterleitungen, Rebinding,
//! interne Ziele). Namen löst eine feste Test-Auflösung auf, nie DNS.

mod mock;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use abrufer::quellen::{AdvisoryKonfig, AdvisorySeite};
use abrufer::zielpruefung::{Namensaufloesung, Zielregeln};
use abrufer::{AbrufFehler, Abrufer, Auftrag, Lieferung, Seitenanfrage, Zukunft};
use mock::{Antwort, Mock};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const NAME: &str = "advisory.test";
const HTML: &str = "<html><head><title>Hinweis</title><script>x()</script></head>\
    <body><nav>Menü</nav><h1>Fix für CVE-2026-1111</h1><footer>f</footer></body></html>";

fn lo() -> IpAddr {
    "127.0.0.1".parse().unwrap()
}

/// Test-Auflösung: Antwort je Name und Aufrufnummer (ab 0, je Name).
type Antworten = dyn Fn(&str, usize) -> Vec<IpAddr> + Send + Sync;

struct FesteAufloesung {
    antworten: Box<Antworten>,
    aufrufe: AtomicUsize,
}

impl FesteAufloesung {
    fn neu(f: impl Fn(&str, usize) -> Vec<IpAddr> + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            antworten: Box::new(f),
            aufrufe: AtomicUsize::new(0),
        })
    }
}

impl Namensaufloesung for FesteAufloesung {
    fn aufloesen<'a>(&'a self, name: &'a str) -> Zukunft<'a, Result<Vec<IpAddr>, String>> {
        let n = self.aufrufe.fetch_add(1, Ordering::SeqCst);
        let a = (self.antworten)(name, n);
        Box::pin(async move {
            if a.is_empty() {
                Err("unbekannt".into())
            } else {
                Ok(a)
            }
        })
    }
}

fn port(basis: &str) -> u16 {
    basis.rsplit(':').next().unwrap().parse().unwrap()
}

/// Konfiguration für den Mock auf Loopback: nur 127.0.0.1 als Ausnahme,
/// nur der Port des Mocks erlaubt.
fn konfig(p: u16, aufloesung: Arc<dyn Namensaufloesung>) -> AdvisoryKonfig {
    AdvisoryKonfig {
        regeln: Zielregeln {
            ports: vec![p],
            ausnahmen: vec![lo()],
            ..Zielregeln::default()
        },
        max_bytes: 64 * 1024,
        zeitlimit: Duration::from_secs(5),
        verbindungszeit: Duration::from_secs(2),
        hoechstalter: time::Duration::hours(24),
        max_offen_je_werkzeug: 5,
        aufloesung,
    }
}

fn nur_lokal() -> Arc<FesteAufloesung> {
    FesteAufloesung::neu(|name, _| if name == NAME { vec![lo()] } else { vec![] })
}

fn quelle(k: AdvisoryKonfig) -> AdvisorySeite {
    AdvisorySeite::neu("advisory_seite", "advisory", k).unwrap()
}

/// Ganzer Abruf wie im Dienst: Parametersatz prüfen, Seiten, holen, zerlegen.
async fn abruf(q: &AdvisorySeite, url: &str) -> Result<Value, AbrufFehler> {
    let ps = q.parametersatz_pruefen(&json!({ "url": url }))?;
    let auftrag = Auftrag { parametersatz: ps };
    let seiten = q.seiten(&auftrag).await?;
    assert_eq!(seiten.len(), 1);
    let seite = q.seite_holen(&seiten[0]).await?;
    let saetze = q.zerlegen(&Lieferung {
        url: seiten[0].url.clone(),
        parametersatz: auftrag.parametersatz.clone(),
        inhalt: seite.inhalt,
    })?;
    assert_eq!(saetze.len(), 1);
    let mut inhalt = saetze[0].inhalt.clone();
    inhalt["_schluessel"] = json!(saetze[0].schluessel);
    Ok(inhalt)
}

/// Holt nur (ohne Parametersatz-Prüfung), für Startadressen, die schon die
/// Parameterprüfung ablehnt: zeigt, dass auch der Abruf selbst prüft.
async fn nur_holen(q: &AdvisorySeite, url: &str) -> Result<Vec<u8>, AbrufFehler> {
    q.seite_holen(&Seitenanfrage {
        url: url.into(),
        daten: Value::Null,
    })
    .await
    .map(|s| s.inhalt)
}

fn fehlertext(r: Result<impl std::fmt::Debug, AbrufFehler>) -> String {
    match r {
        Ok(v) => panic!("Fehler erwartet, bekam {v:?}"),
        Err(e) => e.to_string(),
    }
}

/// Ablehnung: nach außen nur "Ziel nicht erlaubt", ohne Grund und ohne Pfad
/// oder Abfrage der URL.
fn abgelehnt(r: Result<impl std::fmt::Debug, AbrufFehler>) -> String {
    let t = fehlertext(r);
    assert!(t.ends_with("Ziel nicht erlaubt"), "{t}");
    for verraeterisch in [
        "privat",
        "Loopback",
        "auflösbar",
        "interne ",
        "Port",
        "IPv6",
        "Metadaten",
    ] {
        assert!(!t.contains(verraeterisch), "Grund nach außen: {t}");
    }
    t
}

// ---------------------------------------------------------------- Abruf

#[tokio::test]
async fn html_wird_text() {
    let m =
        Mock::starten(|_| Antwort::ok(HTML).mit_kopf("Content-Type", "text/html; charset=utf-8"))
            .await;
    let q = quelle(konfig(port(&m.basis), nur_lokal()));
    let url = format!("http://{NAME}:{}/a/b?x=1#frag", port(&m.basis));
    let s = abruf(&q, &url).await.unwrap();
    let norm = format!("http://{NAME}:{}/a/b?x=1", port(&m.basis));
    assert_eq!(s["_schluessel"], norm);
    assert_eq!(s["url"], norm);
    assert_eq!(s["status"], "ok");
    assert_eq!(s["text"], "Hinweis Fix für CVE-2026-1111");
    assert_eq!(s["cves"], json!(["CVE-2026-1111"]));
    assert_eq!(s["weiterleitungen"], 0);
    let a = m.anfragen();
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].pfad, "/a/b");
    assert!(a[0].kopf["user-agent"].starts_with("quellwerk/"));
}

#[tokio::test]
async fn ohne_inhaltstyp_wird_gelesen() {
    let m = Mock::starten(|_| Antwort::ok(HTML)).await;
    let q = quelle(konfig(port(&m.basis), nur_lokal()));
    let s = abruf(&q, &format!("http://{NAME}:{}/", port(&m.basis)))
        .await
        .unwrap();
    assert_eq!(s["status"], "ok");
}

#[tokio::test]
async fn pdf_nach_typ_wird_uebersprungen() {
    let m =
        Mock::starten(|_| Antwort::ok("%PDF-1.7 ...").mit_kopf("Content-Type", "application/pdf"))
            .await;
    let q = quelle(konfig(port(&m.basis), nur_lokal()));
    let s = abruf(&q, &format!("http://{NAME}:{}/x.pdf", port(&m.basis)))
        .await
        .unwrap();
    assert_eq!(s["status"], "pdf_uebersprungen");
    assert_eq!(s["hinweis"], "PDF, nicht ausgewertet");
    assert_eq!(s["text"], "");
}

#[tokio::test]
async fn pdf_am_inhalt_wird_uebersprungen() {
    let m = Mock::starten(|_| Antwort::ok("%PDF-1.4 binär").mit_kopf("Content-Type", "text/html"))
        .await;
    let q = quelle(konfig(port(&m.basis), nur_lokal()));
    let s = abruf(&q, &format!("http://{NAME}:{}/", port(&m.basis)))
        .await
        .unwrap();
    assert_eq!(s["status"], "pdf_uebersprungen");
    assert_eq!(s["text"], "");
}

#[tokio::test]
async fn fremder_inhaltstyp_abgelehnt() {
    for typ in ["application/octet-stream", "image/png", "application/json"] {
        let m = Mock::starten(move |_| Antwort::ok("x").mit_kopf("Content-Type", typ)).await;
        let q = quelle(konfig(port(&m.basis), nur_lokal()));
        let t = fehlertext(abruf(&q, &format!("http://{NAME}:{}/", port(&m.basis))).await);
        assert!(t.contains("nicht unterstützt"), "{typ}: {t}");
    }
}

#[tokio::test]
async fn http_fehler_scheitert() {
    let m = Mock::starten(|_| Antwort::status(404)).await;
    let q = quelle(konfig(port(&m.basis), nur_lokal()));
    let t = fehlertext(abruf(&q, &format!("http://{NAME}:{}/", port(&m.basis))).await);
    assert!(t.contains("HTTP 404"), "{t}");
}

// ---------------------------------------------------------------- Parametersatz

#[tokio::test]
async fn parametersatz_wird_geprueft_und_normalisiert() {
    let q = quelle(AdvisoryKonfig::default());
    assert_eq!(
        q.parametersatz_pruefen(&json!({"url": "  HTTPS://Example.ORG:443/a?b#c "}))
            .unwrap(),
        json!({"url": "https://example.org/a?b"})
    );
    for falsch in [
        json!("https://example.org/"),
        json!({}),
        json!({"url": 5}),
        json!({"url": "https://example.org/", "x": 1}),
        json!({"url": "ftp://example.org/"}),
        json!({"url": "https://127.0.0.1/"}),
        json!({"url": format!("https://example.org/{}", "a".repeat(3000))}),
    ] {
        let e = q.parametersatz_pruefen(&falsch).unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{falsch}: {e}");
    }
    assert!(q.nur_auf_anforderung());
    assert_eq!(q.standard_hoechstalter(), Some(time::Duration::hours(24)));
}

// ---------------------------------------------------------------- Startadresse

#[tokio::test]
async fn startadresse_intern_abgelehnt_ohne_verbindung() {
    let m = Mock::starten(|_| Antwort::ok(HTML)).await;
    let p = port(&m.basis);
    let aufl = FesteAufloesung::neu(move |name, _| match name {
        "intern.test" => vec!["192.0.2.10".parse().unwrap()],
        "gemischt.test" => vec![lo(), "192.0.2.20".parse().unwrap()],
        "meta.test" => vec!["169.254.169.254".parse().unwrap()],
        "lo2.test" => vec!["127.0.0.2".parse().unwrap()],
        _ => vec![],
    });
    let q = quelle(konfig(p, aufl));
    for url in [
        format!("http://intern.test:{p}/"),
        format!("http://gemischt.test:{p}/"),
        format!("http://meta.test:{p}/"),
        format!("http://lo2.test:{p}/"),
        format!("http://unbekannt.test:{p}/"),
        format!("http://192.0.2.20:{p}/"),
        format!("http://169.254.169.254:{p}/latest/meta-data/"),
        format!("http://[::1]:{p}/"),
        format!("http://[::ffff:127.0.0.2]:{p}/"),
        format!("http://user:pw@{NAME}:{p}/"),
        format!("http://{NAME}:22/"),
        "file:///etc/passwd".to_owned(),
        format!("gopher://{NAME}:{p}/"),
    ] {
        abgelehnt(nur_holen(&q, &url).await);
        // Namen prüft erst die Auflösung beim Abruf; alles andere lehnt schon
        // die Parameterprüfung vor dem Intake ab.
        let nur_beim_abruf = ["intern", "gemischt", "meta", "lo2", "unbekannt"]
            .iter()
            .any(|n| url == format!("http://{n}.test:{p}/"));
        assert_eq!(
            q.parametersatz_pruefen(&json!({ "url": url })).is_err(),
            !nur_beim_abruf,
            "{url}"
        );
    }
    assert!(
        m.anfragen().is_empty(),
        "keine Anfrage darf den Mock erreichen"
    );
}

// ---------------------------------------------------------------- Weiterleitungen

/// Mock: `/start` leitet nach `ziel` weiter (`PORT` = Port des Mocks, aus
/// dem Host-Kopf), alles andere liefert HTML.
async fn umleiter(ziel: String) -> Mock {
    Mock::starten(move |a| {
        if a.pfad == "/start" {
            let port = a.kopf["host"].rsplit(':').next().unwrap_or("").to_owned();
            Antwort::status(302).mit_kopf("Location", &ziel.replace("PORT", &port))
        } else {
            Antwort::ok(HTML).mit_kopf("Content-Type", "text/html")
        }
    })
    .await
}

#[tokio::test]
async fn weiterleitung_relativ_wird_gefolgt() {
    let m = umleiter("/ziel?q=1".into()).await;
    let p = port(&m.basis);
    let q = quelle(konfig(p, nur_lokal()));
    let s = abruf(&q, &format!("http://{NAME}:{p}/start"))
        .await
        .unwrap();
    assert_eq!(s["weiterleitungen"], 1);
    assert_eq!(s["endadresse"], format!("http://{NAME}:{p}/ziel?q=1"));
    assert_eq!(s["_schluessel"], format!("http://{NAME}:{p}/start"));
    assert_eq!(s["text"], "Hinweis Fix für CVE-2026-1111");
}

#[tokio::test]
async fn weiterleitung_auf_intern_abgelehnt() {
    // Platzhalter PORT wird durch den Mock-Port ersetzt.
    let ziele = [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254:PORT/latest/meta-data/",
        "http://192.0.2.20:PORT/",
        "http://192.0.2.10:PORT/",
        "http://127.0.0.2:PORT/",
        "http://0.0.0.0:PORT/",
        "http://[::1]:PORT/",
        "http://[fd00::1]:PORT/",
        "http://[::ffff:192.0.2.20]:PORT/",
        "http://2130706434:PORT/", // 127.0.0.2
        "http://0x7f.0.0.2:PORT/",
        "http://intern.test:PORT/",
        "http://localhost:PORT/",
        "http://dienst.internal:PORT/",
        "file:///etc/passwd",
        "gopher://advisory.test:PORT/",
        "http://advisory.test:22/",
        "http://user:pw@advisory.test:PORT/",
    ];
    for ziel in ziele {
        let m = umleiter(ziel.into()).await;
        let p = port(&m.basis);
        // Der Mock darf außer /start nichts sehen.
        let aufl = FesteAufloesung::neu(|name, _| match name {
            NAME => vec![lo()],
            "intern.test" => vec!["192.0.2.10".parse().unwrap()],
            _ => vec![],
        });
        let q = quelle(konfig(p, aufl));
        abgelehnt(abruf(&q, &format!("http://{NAME}:{p}/start")).await);
        let pfade: Vec<String> = m.anfragen().into_iter().map(|a| a.pfad).collect();
        assert!(pfade.iter().all(|p| p == "/start"), "{ziel}: {pfade:?}");
    }
}

#[tokio::test]
async fn hoechstens_fuenf_weiterleitungen() {
    let m = Mock::starten(|a| {
        let n: u32 = a.pfad.trim_start_matches("/w").parse().unwrap_or(0);
        Antwort::status(301).mit_kopf("Location", &format!("/w{}", n + 1))
    })
    .await;
    let p = port(&m.basis);
    let q = quelle(konfig(p, nur_lokal()));
    let t = fehlertext(abruf(&q, &format!("http://{NAME}:{p}/w0")).await);
    assert!(t.contains("mehr als 5 Weiterleitungen"), "{t}");
    assert_eq!(m.anfragen().len(), 6);

    // Genau fünf gehen.
    let m = Mock::starten(|a| {
        let n: u32 = a.pfad.trim_start_matches("/w").parse().unwrap_or(0);
        if n < 5 {
            Antwort::status(307).mit_kopf("Location", &format!("/w{}", n + 1))
        } else {
            Antwort::ok(HTML).mit_kopf("Content-Type", "text/html")
        }
    })
    .await;
    let p = port(&m.basis);
    let q = quelle(konfig(p, nur_lokal()));
    let s = abruf(&q, &format!("http://{NAME}:{p}/w0")).await.unwrap();
    assert_eq!(s["weiterleitungen"], 5);
}

#[tokio::test]
async fn weiterleitung_ohne_location_scheitert() {
    let m = Mock::starten(|_| Antwort::status(302)).await;
    let p = port(&m.basis);
    let q = quelle(konfig(p, nur_lokal()));
    let t = fehlertext(abruf(&q, &format!("http://{NAME}:{p}/")).await);
    assert!(t.contains("ohne Location"), "{t}");
}

// ---------------------------------------------------------------- Rebinding

#[tokio::test]
async fn rebinding_zweite_aufloesung_intern_abgelehnt() {
    // Erste Auflösung: erlaubte Adresse (Mock). Jede weitere: intern.
    // Weiterleitung auf denselben Namen erzwingt eine neue Verbindung; die
    // muss neu geprüft werden und scheitern.
    let m = umleiter("/zweite".into()).await;
    let p = port(&m.basis);
    let aufl = FesteAufloesung::neu(|name, n| {
        if name != NAME {
            vec![]
        } else if n == 0 {
            vec![lo()]
        } else {
            vec!["127.0.0.2".parse().unwrap()]
        }
    });
    let q = quelle(konfig(p, aufl.clone()));
    abgelehnt(abruf(&q, &format!("http://{NAME}:{p}/start")).await);
    assert_eq!(
        aufl.aufrufe.load(Ordering::SeqCst),
        2,
        "je Verbindung neu aufgelöst"
    );
    let pfade: Vec<String> = m.anfragen().into_iter().map(|a| a.pfad).collect();
    assert_eq!(pfade, ["/start"]);
}

#[tokio::test]
async fn verbindung_nur_zu_gepruefter_adresse() {
    // Die Auflösung liefert eine erlaubte und eine gesperrte Adresse: ganz
    // abgelehnt, nicht "die erlaubte nehmen".
    let m = Mock::starten(|_| Antwort::ok(HTML)).await;
    let p = port(&m.basis);
    let aufl = FesteAufloesung::neu(|_, _| vec![lo(), "169.254.169.254".parse().unwrap()]);
    let q = quelle(konfig(p, aufl));
    abgelehnt(abruf(&q, &format!("http://{NAME}:{p}/")).await);
    assert!(m.anfragen().is_empty());
}

// ---------------------------------------------------------------- Grenzen

#[tokio::test]
async fn content_length_zu_gross() {
    let m =
        Mock::starten(|_| Antwort::ok(vec![b'a'; 70_000]).mit_kopf("Content-Type", "text/html"))
            .await;
    let p = port(&m.basis);
    let q = quelle(konfig(p, nur_lokal()));
    let t = fehlertext(abruf(&q, &format!("http://{NAME}:{p}/")).await);
    assert!(t.contains("größer als 65536 Bytes"), "{t}");
}

/// Server ohne Content-Length, der endlos sendet: der Abruf muss beim
/// Größenlimit abbrechen (nicht erst beim Zeitlimit).
#[tokio::test]
async fn endloser_rumpf_wird_beim_limit_abgebrochen() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = listener.local_addr().unwrap().port();
    let gesendet = Arc::new(AtomicUsize::new(0));
    let g = Arc::clone(&gesendet);
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut puffer = [0u8; 4096];
        let _ = sock.read(&mut puffer).await;
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n")
            .await;
        let stueck = vec![b'a'; 16 * 1024];
        while sock.write_all(&stueck).await.is_ok() {
            g.fetch_add(stueck.len(), Ordering::SeqCst);
        }
    });
    let mut k = konfig(p, nur_lokal());
    k.zeitlimit = Duration::from_secs(30);
    let q = quelle(k);
    let r = tokio::time::timeout(
        Duration::from_secs(10),
        abruf(&q, &format!("http://{NAME}:{p}/")),
    )
    .await
    .expect("Abruf muss vor dem Zeitlimit abbrechen");
    let t = fehlertext(r);
    assert!(t.contains("größer als 65536 Bytes"), "{t}");
}

#[tokio::test]
async fn langsamer_server_zeitlimit() {
    let m = Mock::starten(|_| Antwort::ok(HTML).verzoegert(Duration::from_secs(3))).await;
    let p = port(&m.basis);
    let mut k = konfig(p, nur_lokal());
    k.zeitlimit = Duration::from_millis(500);
    let q = quelle(k);
    let t = fehlertext(abruf(&q, &format!("http://{NAME}:{p}/")).await);
    assert!(t.contains("Zeitlimit"), "{t}");
}

#[tokio::test]
async fn zeitlimit_gilt_fuer_alle_weiterleitungen_zusammen() {
    // Jede Antwort für sich ist schnell genug, alle zusammen nicht.
    let m = Mock::starten(|a| {
        let n: u32 = a.pfad.trim_start_matches("/w").parse().unwrap_or(0);
        if n < 4 {
            Antwort::status(302)
                .mit_kopf("Location", &format!("/w{}", n + 1))
                .verzoegert(Duration::from_millis(400))
        } else {
            Antwort::ok(HTML)
        }
    })
    .await;
    let p = port(&m.basis);
    let mut k = konfig(p, nur_lokal());
    k.zeitlimit = Duration::from_millis(1000);
    let q = quelle(k);
    let t = fehlertext(abruf(&q, &format!("http://{NAME}:{p}/w0")).await);
    assert!(t.contains("Zeitlimit"), "{t}");
}

// ------------------------------------------------- Nachbesserung Review

#[tokio::test]
async fn gesperrtes_netz_gilt_auch_nach_weiterleitung() {
    // 127.0.0.2 wäre per Ausnahme erlaubt, steht aber in gesperrte_netze
    // (wie die eigene WAN-Adresse). Ohne Sperre käme "Verbindung fehlgeschlagen"
    // (der Mock lauscht nur auf 127.0.0.1), nie ein Zugriff ins Netz.
    let m = umleiter("http://eigen.test:PORT/".into()).await;
    let p = port(&m.basis);
    let zwei: IpAddr = "127.0.0.2".parse().unwrap();
    let mut k = konfig(
        p,
        FesteAufloesung::neu(move |name, _| match name {
            NAME => vec![lo()],
            "eigen.test" => vec![zwei],
            _ => vec![],
        }),
    );
    k.regeln.ausnahmen.push(zwei);
    k.regeln.gesperrte_netze = vec!["127.0.0.2/32".parse().unwrap()];
    let q = quelle(k);
    abgelehnt(nur_holen(&q, &format!("http://{NAME}:{p}/start")).await);
    // Auch als Literal und als Startadresse.
    abgelehnt(nur_holen(&q, &format!("http://127.0.0.2:{p}/")).await);
    abgelehnt(nur_holen(&q, &format!("http://eigen.test:{p}/")).await);
}

#[tokio::test]
async fn nur_ipv6_aufloesbar_wird_abgelehnt() {
    let m = Mock::starten(|_| Antwort::ok(HTML).mit_kopf("Content-Type", "text/html")).await;
    let p = port(&m.basis);
    let q = quelle(konfig(
        p,
        FesteAufloesung::neu(|_, _| vec!["2606:4700:4700::1111".parse().unwrap()]),
    ));
    abgelehnt(nur_holen(&q, &format!("http://{NAME}:{p}/")).await);
    abgelehnt(abruf(&q, &format!("http://[2606:4700:4700::1111]:{p}/")).await);
}

#[tokio::test]
async fn nicht_aufloesbar_sieht_aus_wie_intern() {
    let m = Mock::starten(|_| Antwort::ok(HTML)).await;
    let p = port(&m.basis);
    let q = quelle(konfig(p, nur_lokal()));
    let a = abgelehnt(nur_holen(&q, &format!("http://gibtsnicht.test:{p}/")).await);
    let b = abgelehnt(nur_holen(&q, &format!("http://192.0.2.20:{p}/")).await);
    // Bis auf den Host gleich.
    assert_eq!(
        a.replace("gibtsnicht.test", "H"),
        b.replace("192.0.2.20", "H")
    );
}

#[tokio::test]
async fn fehlertexte_ohne_pfad_und_abfrage() {
    let m = Mock::starten(|a| {
        if a.pfad.starts_with("/weiter") {
            Antwort::status(302).mit_kopf("Location", "http://192.0.2.20/intern?token=geheim2")
        } else {
            Antwort::status(404)
        }
    })
    .await;
    let p = port(&m.basis);
    let q = quelle(konfig(p, nur_lokal()));
    let t = fehlertext(abruf(&q, &format!("http://{NAME}:{p}/pfad/x?token=geheim1")).await);
    assert!(t.contains("HTTP 404"), "{t}");
    let t2 = abgelehnt(nur_holen(&q, &format!("http://{NAME}:{p}/weiter?token=geheim1")).await);
    let t3 = fehlertext(nur_holen(&q, &format!("http://{NAME}:1/pfad?token=geheim1")).await);
    let t4 = fehlertext(abruf(&q, "http://192.0.2.20/pfad?token=geheim1").await);
    for t in [&t, &t2, &t3, &t4] {
        assert!(
            !t.contains("geheim") && !t.contains("pfad") && !t.contains("intern"),
            "{t}"
        );
    }
}

#[test]
fn protokoll_parametersatz_ohne_abfrage() {
    let q = quelle(konfig(80, nur_lokal()));
    let ps = json!({ "url": "https://example.org/a/b?token=geheim" });
    assert_eq!(
        q.parametersatz_fuer_protokoll(&ps, false),
        json!({ "url": "https://example.org/a/b?…" })
    );
    assert_eq!(
        q.parametersatz_fuer_protokoll(&json!({ "url": "http://u:p@192.0.2.20/x?t=1" }), true),
        json!({ "url": "http://192.0.2.20" })
    );
    assert_eq!(
        q.parametersatz_fuer_protokoll(&json!({ "andere": "x" }), true),
        json!({})
    );
    assert!(q.braucht_web_recht());
    assert_eq!(q.max_offen_je_werkzeug(), Some(5));
}
