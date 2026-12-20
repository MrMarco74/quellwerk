use super::*;
use crate::oberflaeche::{KonfigAuszug, Testdaten, sperre};
use speicher::Zugangsschluessel;
use tower::ServiceExt;

const HOST: &str = "quellwerk.example.internal";

fn zustand_mit(daten: Testdaten) -> Arc<Zustand<Testdaten>> {
    let konfig = KonfigAuszug::aus_text(
        "[quelle.cisa_kev]\ntakt_s = 86400\n[quelle.beispiel_b]\ntakt_s = 21600\n",
    )
    .unwrap();
    Arc::new(Zustand::neu(Oberflaeche::neu(daten, konfig), HOST).unwrap())
}

fn zustand() -> Arc<Zustand<Testdaten>> {
    zustand_mit(Testdaten::beispiel(OffsetDateTime::now_utc()))
}

struct Antwort {
    status: StatusCode,
    kopf: HeaderMap,
    text: String,
}

async fn senden(z: &Arc<Zustand<Testdaten>>, req: axum::http::Request<Body>) -> Antwort {
    let a = router(Arc::clone(z)).oneshot(req).await.unwrap();
    let status = a.status();
    let kopf = a.headers().clone();
    let text =
        String::from_utf8_lossy(&to_bytes(a.into_body(), usize::MAX).await.unwrap()).into_owned();
    Antwort { status, kopf, text }
}

fn get(pfad: &str) -> axum::http::Request<Body> {
    axum::http::Request::get(pfad)
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap()
}

fn post(z: &Zustand<Testdaten>, pfad: &str) -> axum::http::request::Builder {
    axum::http::Request::post(pfad)
        .header(header::HOST, HOST)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("andere=1; {CSRF_COOKIE}={}", z.csrf),
        )
}

fn formular(z: &Zustand<Testdaten>, felder: &str) -> String {
    format!("csrf={}&{felder}", z.csrf)
}

#[test]
fn host_pruefung() {
    let h = HOST;
    assert!(host_passt(Some(h), h));
    assert!(host_passt(Some("Quellwerk.Example.Internal:443"), h));
    assert!(host_passt(Some("quellwerk.example.internal:8095"), h));
    assert!(!host_passt(None, h));
    assert!(!host_passt(Some(""), h));
    assert!(!host_passt(Some("192.0.2.5"), h));
    assert!(!host_passt(
        Some("quellwerk.example.internal.boese.example"),
        h
    ));
    assert!(!host_passt(
        Some("boese.example:quellwerk.example.internal"),
        h
    ));
    assert!(!host_passt(Some("quellwerk.example.internal:x"), h));
    assert!(!host_passt(Some("[::1]:8095"), h));
}

#[test]
fn csrf_pruefung() {
    let t = "a1b2";
    let ok = |form: &str, cookie: Option<&str>, origin: Option<&str>| {
        csrf_passt(form.as_bytes(), cookie, origin, t, HOST)
    };
    assert!(ok("csrf=a1b2&x=1", Some(t), None));
    assert!(ok(
        "x=1&csrf=a1b2",
        Some(t),
        Some("https://quellwerk.example.internal")
    ));
    assert!(!ok("x=1", Some(t), None), "ohne Feld");
    assert!(!ok("csrf=a1b2", None, None), "ohne Cookie");
    assert!(!ok("csrf=a1b3", Some(t), None), "falsches Feld");
    assert!(!ok("csrf=a1b2", Some("a1b3"), None), "falsches Cookie");
    assert!(
        !ok("csrf=a1b", Some("a1b"), None),
        "beide gleich, aber nicht das Token"
    );
    assert!(!ok("csrf=", Some(""), None));
    assert!(
        !ok("csrf=a1b2", Some(t), Some("https://boese.example")),
        "fremder Origin"
    );
    assert!(!ok("csrf=a1b2", Some(t), Some("null")));
    assert!(ok(
        "csrf=a1b2",
        Some(t),
        Some("https://quellwerk.example.internal:8443")
    ));
    assert!(!ok(
        "csrf=a1b2",
        Some(t),
        Some("http://quellwerk.example.internal")
    ));
    assert!(!ok(
        "csrf=a1b2",
        Some(t),
        Some("https://quellwerk.example.internal/x")
    ));
    assert!(gleich(b"abc", b"abc") && !gleich(b"abc", b"abd") && !gleich(b"ab", b"abc"));
}

#[tokio::test]
async fn sicherheitskoepfe_und_cookie() {
    let z = zustand();
    let a = senden(&z, get("/")).await;
    assert_eq!(a.status, StatusCode::OK);
    assert_eq!(a.kopf[header::CONTENT_SECURITY_POLICY], CSP);
    assert!(CSP.contains("frame-ancestors 'none'") && !CSP.contains("unsafe"));
    assert_eq!(a.kopf[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(a.kopf[header::CACHE_CONTROL], "no-store");
    let c = a.kopf[header::SET_COOKIE].to_str().unwrap();
    assert!(c.starts_with(&format!("{CSRF_COOKIE}={};", z.csrf)));
    assert!(c.contains("SameSite=Strict") && c.contains("Secure") && c.contains("HttpOnly"));
    assert!(a.text.contains("http-equiv=\"refresh\" content=\"30\""));
    assert!(a.text.contains("cisa_kev") && a.text.contains("3 Fehler"));
}

#[tokio::test]
async fn falscher_oder_fehlender_host_abgewiesen() {
    let z = zustand();
    for host in [Some("192.0.2.5:8095"), Some("boese.example"), None] {
        let mut r = axum::http::Request::get("/");
        if let Some(h) = host {
            r = r.header(header::HOST, h);
        }
        let a = senden(&z, r.body(Body::empty()).unwrap()).await;
        assert_eq!(a.status, StatusCode::MISDIRECTED_REQUEST, "{host:?}");
        assert!(!a.text.contains("cisa_kev"));
        // Köpfe auch auf der Ablehnung
        assert_eq!(a.kopf[header::X_FRAME_OPTIONS], "DENY");
    }
}

#[tokio::test]
async fn post_ohne_gueltiges_csrf_abgewiesen() {
    let z = zustand();
    let felder = "werkzeug=neu&lesen=on";
    // ohne Token im Formular
    let a = senden(
        &z,
        post(&z, "/schluessel/anlegen")
            .body(Body::from(felder))
            .unwrap(),
    )
    .await;
    assert_eq!(a.status, StatusCode::FORBIDDEN);
    // falsches Token in Formular und Cookie
    let r = axum::http::Request::post("/schluessel/anlegen")
        .header(header::HOST, HOST)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, format!("{CSRF_COOKIE}=00"))
        .body(Body::from(format!("csrf=00&{felder}")))
        .unwrap();
    assert_eq!(senden(&z, r).await.status, StatusCode::FORBIDDEN);
    // richtiges Formular, aber kein Cookie (fremde Seite, SameSite)
    let r = axum::http::Request::post("/schluessel/anlegen")
        .header(header::HOST, HOST)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(formular(&z, felder)))
        .unwrap();
    assert_eq!(senden(&z, r).await.status, StatusCode::FORBIDDEN);
    // fremder Origin
    let r = post(&z, "/schluessel/anlegen")
        .header(header::ORIGIN, "https://boese.example")
        .body(Body::from(formular(&z, felder)))
        .unwrap();
    assert_eq!(senden(&z, r).await.status, StatusCode::FORBIDDEN);
    // kein Formular (JSON)
    let r = axum::http::Request::post("/schluessel/anlegen")
        .header(header::HOST, HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, format!("{CSRF_COOKIE}={}", z.csrf))
        .body(Body::from(format!("{{\"csrf\":\"{}\"}}", z.csrf)))
        .unwrap();
    assert_eq!(
        senden(&z, r).await.status,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    // Widerruf und Intake ebenso
    for pfad in [
        "/schluessel/1/widerrufen",
        "/quelle/cisa_kev/intake",
        "/schluessel/rotieren",
    ] {
        let r = post(&z, pfad).body(Body::from("werkzeug=x")).unwrap();
        assert_eq!(senden(&z, r).await.status, StatusCode::FORBIDDEN, "{pfad}");
    }
    assert_eq!(
        z.ui.daten.schluessel.lock().unwrap().len(),
        1,
        "nichts angelegt"
    );
    assert!(
        z.ui.daten.schluessel.lock().unwrap()[0]
            .widerrufen_am
            .is_none()
    );
}

/// Das Recht intake_web lässt sich in der Oberfläche vergeben (Kästchen);
/// ohne Kästchen bekommt der Schlüssel es nicht.
#[tokio::test]
async fn intake_web_ankreuzbar() {
    let z = zustand();
    let seite = senden(&z, get("/schluessel")).await;
    assert!(seite.text.contains("name=\"intake_web\""));
    for (name, felder, erwartet) in [
        (
            "web-werkzeug",
            "lesen=on&intake=on&intake_web=on",
            &["lesen", "intake", "intake_web"][..],
        ),
        ("ohne-web", "lesen=on&intake=on", &["lesen", "intake"][..]),
    ] {
        let r = post(&z, "/schluessel/anlegen")
            .body(Body::from(formular(
                &z,
                &format!("werkzeug={name}&{felder}"),
            )))
            .unwrap();
        let a = senden(&z, r).await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.text);
        let l = z.ui.daten.schluessel.lock().unwrap().clone();
        let k = l.iter().find(|k| k.werkzeug == name).unwrap();
        assert_eq!(k.rechte, erwartet);
    }
}

#[tokio::test]
async fn neuer_schluessel_genau_einmal() {
    let z = zustand();
    let felder = "werkzeug=neues-werkzeug&lesen=on&intake=on&gueltig_tage=30";
    let r = post(&z, "/schluessel/anlegen")
        .header(header::ORIGIN, "https://quellwerk.example.internal")
        .body(Body::from(formular(&z, felder)))
        .unwrap();
    let a = senden(&z, r).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    assert_eq!(a.kopf[header::CACHE_CONTROL], "no-store");
    assert!(!a.text.contains("http-equiv=\"refresh\""));
    let start = a.text.find("value=\"qw_").expect("Klartext auf der Seite") + 7;
    let klartext = &a.text[start..start + 67];
    assert!(klartext.starts_with("qw_"));
    let l = z.ui.daten.schluessel.lock().unwrap().clone();
    let neu = l.iter().find(|k| k.werkzeug == "neues-werkzeug").unwrap();
    assert_eq!(neu.rechte, ["lesen", "intake"]);
    assert!(neu.gueltig_bis.is_some());
    // danach nirgends mehr
    for pfad in [
        "/schluessel",
        "/",
        &format!("/schluessel/{}/widerrufen", neu.id),
    ] {
        let b = senden(&z, get(pfad)).await;
        assert!(!b.text.contains(klartext), "{pfad}");
        assert!(!b.text.contains("value=\"qw_"), "{pfad}");
    }
    // Rotieren zeigt ebenfalls einmal einen neuen
    let felder = "werkzeug=neues-werkzeug&uebergang_tage=";
    let r = post(&z, "/schluessel/rotieren")
        .body(Body::from(formular(&z, felder)))
        .unwrap();
    let a = senden(&z, r).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    assert!(a.text.contains("value=\"qw_") && !a.text.contains(klartext));
    assert!(a.text.contains("in 7 Tagen"));
}

#[tokio::test]
async fn reservierte_namen_und_eigener_schluessel_gesperrt() {
    let z = zustand();
    for name in [sperre::WERKZEUG_WEB, "Quellwerk-Oberflaeche-x"] {
        let felder = format!("werkzeug={name}&lesen=on");
        let r = post(&z, "/schluessel/anlegen")
            .body(Body::from(formular(&z, &felder)))
            .unwrap();
        let a = senden(&z, r).await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST);
        assert!(a.text.contains("reserviert") && !a.text.contains("value=\"qw_"));
    }
    let id =
        z.ui.daten
            .schluessel_anlegen(sperre::WERKZEUG_TUI, &[0; 32], &[Recht::Lesen], None)
            .await
            .unwrap()
            .unwrap();
    let pfad = format!("/schluessel/{id}/widerrufen");
    assert_eq!(senden(&z, get(&pfad)).await.status, StatusCode::FORBIDDEN);
    let r = post(&z, &pfad).body(Body::from(formular(&z, ""))).unwrap();
    assert_eq!(senden(&z, r).await.status, StatusCode::BAD_REQUEST);
    let liste = senden(&z, get("/schluessel")).await.text;
    assert!(!liste.contains(&format!("href=\"{pfad}\"")));
    assert!(liste.contains("href=\"/schluessel/1/widerrufen\""));
}

#[tokio::test]
async fn widerruf_mit_rueckfrage() {
    let z = zustand();
    let frage = senden(&z, get("/schluessel/1/widerrufen")).await;
    assert_eq!(frage.status, StatusCode::OK);
    assert!(frage.text.contains("method=\"post\"") && frage.text.contains(&z.csrf));
    assert!(
        z.ui.daten.schluessel.lock().unwrap()[0]
            .widerrufen_am
            .is_none(),
        "GET ändert nichts"
    );
    let r = post(&z, "/schluessel/1/widerrufen")
        .body(Body::from(formular(&z, "")))
        .unwrap();
    let a = senden(&z, r).await;
    assert_eq!(a.status, StatusCode::OK);
    assert!(
        z.ui.daten.schluessel.lock().unwrap()[0]
            .widerrufen_am
            .is_some()
    );
}

#[tokio::test]
async fn nutzung_als_markierung_mit_text() {
    let konfig = KonfigAuszug::aus_text(
        "[quelle.cisa_kev]\ntakt_s = 86400\nnutzung = \"offen\"\n\
         nutzung_hinweis = \"gemeinfrei <b>\\\"x\\\"</b>\"\n\
         [quelle.beispiel_b]\ntakt_s = 21600\nnutzung = \"grauzone\"\n\
         [quelle.nvd]\ntakt_s = 7200\nnutzung = \"kommerziell\"\n",
    )
    .unwrap();
    let ui = Oberflaeche::neu(Testdaten::beispiel(OffsetDateTime::now_utc()), konfig);
    let z = Arc::new(Zustand::neu(ui, HOST).unwrap());
    let a = senden(&z, get("/")).await;
    assert_eq!(a.status, StatusCode::OK);
    assert!(a.text.contains("<th>Nutzung</th>"));
    assert!(a.text.contains(
        "<span class=\"nutzung offen\" title=\"gemeinfrei &lt;b&gt;&quot;x&quot;&lt;/b&gt;\">offen</span>"
    ));
    assert!(
        a.text
            .contains("<span class=\"nutzung grauzone\">grauzone</span>")
    );
    assert!(
        a.text
            .contains("<span class=\"nutzung kommerziell\">kommerziell</span>")
    );
    // cve_org fehlt in der toml
    assert!(
        a.text
            .contains("<span class=\"nutzung unbekannt\">unbekannt</span>")
    );
    assert!(!a.text.contains("<b>\"x"));
    let d = senden(&z, get("/quelle/cisa_kev")).await;
    assert!(
        d.text
            .contains("<dt>Nutzung</dt><dd><span class=\"nutzung offen\"")
    );
    assert!(
        d.text
            .contains("<span class=\"klein\">gemeinfrei &lt;b&gt;")
    );
}

#[tokio::test]
async fn fremde_texte_werden_escapt() {
    let jetzt = OffsetDateTime::now_utc();
    let mut d = Testdaten::beispiel(jetzt);
    let boese = "<script>alert(\"x\")</script>";
    d.quellen[0].name = boese.into();
    d.frische[2].fehlertext = Some(format!("\"><img src=x onerror=1>{boese}"));
    // Auch eine Angreifer-URL als Parametersatz (advisory_seite).
    d.intakes.lock().unwrap()[0].parametersatz = serde_json::json!({
        "cve": boese,
        "url": format!("https://x.example/\"><img src=x onerror=1>{boese}"),
    });
    d.intakes.lock().unwrap()[0].fehler = Some(boese.into());
    d.schluessel.lock().unwrap()[0].werkzeug = boese.into();
    let z = zustand_mit(d);
    for pfad in [
        "/",
        "/quelle/cisa_kev",
        "/quelle/beispiel_b",
        "/schluessel",
        "/schluessel/1/widerrufen",
    ] {
        let a = senden(&z, get(pfad)).await;
        assert_eq!(a.status, StatusCode::OK, "{pfad}");
        assert!(!a.text.contains("<script>alert"), "{pfad}");
        assert!(!a.text.contains("<img src=x"), "{pfad}");
        assert!(a.text.contains("&lt;script&gt;"), "{pfad}");
    }
    // auch eine unbekannte Quelle im Pfad
    let a = senden(&z, get("/quelle/%3Cscript%3E")).await;
    assert_eq!(a.status, StatusCode::NOT_FOUND);
    assert!(!a.text.contains("<script>"));
}

#[tokio::test]
async fn intake_ohne_dienst_wird_klar_gemeldet() {
    let z = zustand();
    let d = senden(&z, get("/quelle/cisa_kev")).await;
    assert!(
        d.text
            .contains("Intake nicht möglich: Dienst nicht eingerichtet")
    );
    assert!(d.text.contains(" disabled>"));
    let felder = "parametersatz=";
    let r = post(&z, "/quelle/cisa_kev/intake")
        .body(Body::from(formular(&z, felder)))
        .unwrap();
    let a = senden(&z, r).await;
    assert_eq!(a.status, StatusCode::OK);
    assert!(a.text.contains("Intake nicht möglich"));
    // Stand aus der Datenbank, wenn der Dienst fehlt
    let a = senden(&z, get("/intake/41")).await;
    assert!(a.text.contains("Datenbank") && !a.text.contains("http-equiv"));
}

#[tokio::test]
async fn statische_dateien_und_unbekanntes() {
    let z = zustand();
    let a = senden(&z, get("/static/stil.css")).await;
    assert_eq!(a.kopf[header::CONTENT_TYPE], "text/css; charset=utf-8");
    assert_eq!(a.kopf[header::CACHE_CONTROL], "max-age=300");
    let a = senden(&z, get("/static/app.js")).await;
    assert!(a.text.contains("data-kopieren") || a.text.contains("dataset.kopieren"));
    for pfad in ["/static/logo.png", "/static/favicon.png"] {
        let a = senden(&z, get(pfad)).await;
        assert_eq!(a.status, StatusCode::OK, "{pfad}");
        assert_eq!(a.kopf[header::CONTENT_TYPE], "image/png", "{pfad}");
    }
    let start = senden(&z, get("/")).await;
    assert!(start.text.contains("/static/logo.png") && start.text.contains("/static/favicon.png"));
    assert_eq!(
        senden(&z, get("/nichts")).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn intake_ueber_den_dienst_leitet_auf_den_stand_um() {
    let (dienst, gesehen) = crate::oberflaeche::dienst::tests::fake().await;
    let konfig = KonfigAuszug::aus_text("").unwrap();
    let mut ui = Oberflaeche::neu(Testdaten::beispiel(OffsetDateTime::now_utc()), konfig);
    ui.dienst = crate::oberflaeche::DienstZugang::Bereit(dienst);
    let z = Arc::new(Zustand::neu(ui, HOST).unwrap());
    let felder = "parametersatz=%7B%22cve%22%3A%22CVE-2026-0001%22%7D";
    let r = post(&z, "/quelle/cisa_kev/intake")
        .body(Body::from(formular(&z, felder)))
        .unwrap();
    let a = senden(&z, r).await;
    assert_eq!(a.status, StatusCode::SEE_OTHER);
    assert_eq!(a.kopf[header::LOCATION], "/intake/42");
    let body = gesehen.lock().unwrap()[0].1.clone();
    assert!(
        body.contains("CVE-2026-0001") && !body.contains("csrf"),
        "{body}"
    );
    let a = senden(&z, get("/intake/42")).await;
    assert!(a.text.contains("fertig") && !a.text.contains("http-equiv"));
    // ungültiger Parametersatz: Meldung statt Umleitung
    let r = post(&z, "/quelle/cisa_kev/intake")
        .body(Body::from(formular(&z, "parametersatz=%5B1%5D")))
        .unwrap();
    let a = senden(&z, r).await;
    assert_eq!(a.status, StatusCode::OK);
    assert!(a.text.contains("JSON-Objekt"));
}

#[test]
fn startparameter() {
    assert_eq!(
        adresse_lesen("192.0.2.20").unwrap().to_string(),
        "192.0.2.20:8095"
    );
    assert_eq!(adresse_lesen("192.0.2.20:9000").unwrap().port(), 9000);
    assert!(adresse_lesen("irgendwo").is_err());
    assert!(proxy_lesen("192.0.2.1").is_ok());
    assert!(proxy_lesen("0.0.0.0").is_err() && proxy_lesen("::").is_err());
    assert!(proxy_lesen("192.0.2.0/24").is_err());
    assert_eq!(
        hostname_lesen(" Quellwerk.Example.Internal ").unwrap(),
        HOST
    );
    for falsch in ["", "https://x", "x:443", "x/y"] {
        assert!(hostname_lesen(falsch).is_err(), "{falsch}");
    }
}

// --- Zugänge der Quellen ---------------------------------------------------

const ZUGANGSHEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const GEHEIM: &str = "SUPER-geheimer-Wert-4711";

fn zustand_zugang(mit_schluessel: bool, umgebung: fn(&str) -> bool) -> Arc<Zustand<Testdaten>> {
    let konfig = KonfigAuszug::aus_text("[quelle.cisa_kev]\ntakt_s = 86400\n").unwrap();
    let mut ui = Oberflaeche::neu(Testdaten::beispiel(OffsetDateTime::now_utc()), konfig);
    ui.zugang = crate::oberflaeche::ZugangsEinstellung {
        schluessel: mit_schluessel.then(|| Zugangsschluessel::aus_hex(ZUGANGSHEX).unwrap()),
        umgebung_gesetzt: umgebung,
    };
    Arc::new(Zustand::neu(ui, HOST).unwrap())
}

fn keine_umgebung(_: &str) -> bool {
    false
}

fn gespeichert(z: &Zustand<Testdaten>) -> Vec<String> {
    z.ui.daten
        .zugaenge
        .lock()
        .unwrap()
        .iter()
        .map(|(s, _)| s.quelle.clone())
        .collect()
}

#[tokio::test]
async fn zugaenge_setzen_ersetzen_loeschen_ohne_klartext() {
    let z = zustand_zugang(true, keine_umgebung);
    let a = senden(&z, get("/zugaenge")).await;
    assert_eq!(a.status, StatusCode::OK);
    assert!(a.text.contains("VulnCheck KEV") && a.text.contains("nicht in Datenbank"));
    assert!(a.text.contains("GitHub Security Advisories") && a.text.contains("value=\"ghsa\""));
    assert!(a.text.contains("Neustart des Dienstes"));
    assert!(a.text.contains("type=\"password\"") && a.text.contains("autocomplete=\"off\""));
    assert!(!a.text.contains(" disabled"));
    assert!(a.text.contains("href=\"/zugaenge\""), "Navigation");
    // strikte CSP: keine Inline-Skripte oder -Stile
    assert!(!a.text.contains(" style=") && !a.text.contains("<script>"));

    let r = post(&z, "/zugaenge/setzen")
        .body(Body::from(formular(
            &z,
            &format!("quelle=nvd&wert={GEHEIM}"),
        )))
        .unwrap();
    let a = senden(&z, r).await;
    assert_eq!(a.status, StatusCode::OK);
    assert!(a.text.contains("Neustart") && !a.text.contains(GEHEIM));
    assert_eq!(gespeichert(&z), ["nvd"]);
    // Verschlüsselt abgelegt, mit dem Hauptschlüssel wieder lesbar.
    {
        let l = z.ui.daten.zugaenge.lock().unwrap();
        let v = &l[0].1;
        assert!(
            !v.chiffrat
                .windows(GEHEIM.len())
                .any(|w| w == GEHEIM.as_bytes())
        );
        let k = Zugangsschluessel::aus_hex(ZUGANGSHEX).unwrap();
        assert_eq!(k.oeffnen("nvd", v).unwrap().offenlegen(), GEHEIM);
    }
    let a = senden(&z, get("/zugaenge")).await;
    assert!(a.text.contains("in Datenbank gesetzt") && !a.text.contains(GEHEIM));
    assert!(a.text.contains("action=\"/zugaenge/loeschen\""));

    // Ersetzen: weiter genau eine Zeile.
    let r = post(&z, "/zugaenge/setzen")
        .body(Body::from(formular(&z, "quelle=nvd&wert=anderer-wert")))
        .unwrap();
    assert_eq!(senden(&z, r).await.status, StatusCode::OK);
    assert_eq!(gespeichert(&z), ["nvd"]);

    // Löschen, dann nochmal (war nicht mehr gesetzt).
    let r = post(&z, "/zugaenge/loeschen")
        .body(Body::from(formular(&z, "quelle=nvd")))
        .unwrap();
    let a = senden(&z, r).await;
    assert_eq!(a.status, StatusCode::OK);
    assert!(a.text.contains("gelöscht") && gespeichert(&z).is_empty());
    let r = post(&z, "/zugaenge/loeschen")
        .body(Body::from(formular(&z, "quelle=nvd")))
        .unwrap();
    assert!(senden(&z, r).await.text.contains("kein Zugang"));
}

#[tokio::test]
async fn zugaenge_ohne_hauptschluessel_gesperrt() {
    let z = zustand_zugang(false, keine_umgebung);
    let a = senden(&z, get("/zugaenge")).await;
    assert_eq!(a.status, StatusCode::OK);
    assert!(a.text.contains("gesperrt") && a.text.contains("QUELLWERK_ZUGANGSSCHLUESSEL"));
    assert!(a.text.contains(" disabled"));
    for (pfad, felder) in [
        ("/zugaenge/setzen", format!("quelle=nvd&wert={GEHEIM}")),
        ("/zugaenge/loeschen", "quelle=nvd".to_owned()),
    ] {
        let r = post(&z, pfad)
            .body(Body::from(formular(&z, &felder)))
            .unwrap();
        let a = senden(&z, r).await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{pfad}");
        assert!(!a.text.contains(GEHEIM));
    }
    assert!(gespeichert(&z).is_empty());
}

#[tokio::test]
async fn zugaenge_post_braucht_csrf() {
    let z = zustand_zugang(true, keine_umgebung);
    for pfad in ["/zugaenge/setzen", "/zugaenge/loeschen"] {
        let r = post(&z, pfad)
            .body(Body::from(format!("quelle=nvd&wert={GEHEIM}")))
            .unwrap();
        assert_eq!(senden(&z, r).await.status, StatusCode::FORBIDDEN, "{pfad}");
    }
    assert!(gespeichert(&z).is_empty());
}

#[tokio::test]
async fn zugaenge_fehler_nennen_den_wert_nie() {
    let z = zustand_zugang(true, keine_umgebung);
    // unbekannte Quelle, leerer Wert, Steuerzeichen im Wert
    for felder in [
        format!("quelle=cisa_kev&wert={GEHEIM}"),
        format!("quelle=gibtsnicht&wert={GEHEIM}"),
        "quelle=nvd&wert=+++".to_owned(),
        "quelle=nvd&wert=GEHEIMER%07TEIL".to_owned(),
        "quelle=nvd".to_owned(),
    ] {
        let r = post(&z, "/zugaenge/setzen")
            .body(Body::from(formular(&z, &felder)))
            .unwrap();
        let a = senden(&z, r).await;
        assert!(a.status.is_client_error(), "{felder}");
        assert!(
            !a.text.contains(GEHEIM) && !a.text.contains("GEHEIMER"),
            "{felder}"
        );
    }
    assert!(gespeichert(&z).is_empty());
}

#[tokio::test]
async fn zugaenge_zeigt_nur_umgebung() {
    fn nur_nvd(name: &str) -> bool {
        name == "QUELLWERK_NVD_API_KEY"
    }
    let z = zustand_zugang(true, nur_nvd);
    let a = senden(&z, get("/zugaenge")).await;
    assert!(a.text.contains("nur Umgebung"));
    assert_eq!(
        a.text.matches("nur Umgebung").count(),
        2,
        "Zeile und Fußnote"
    );
    // In der Datenbank gesetzt schlägt "nur Umgebung".
    let r = post(&z, "/zugaenge/setzen")
        .body(Body::from(formular(&z, "quelle=nvd&wert=x")))
        .unwrap();
    senden(&z, r).await;
    let a = senden(&z, get("/zugaenge")).await;
    assert_eq!(a.text.matches("in Datenbank gesetzt").count(), 1);
    assert_eq!(
        a.text.matches("nur Umgebung").count(),
        1,
        "nur noch die Fußnote"
    );
}
