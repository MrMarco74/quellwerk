//! Kleiner HTTP/1.1-Server für Abrufer-Tests (kein Netz nach außen).
//!
//! GET, dazu Anfragen mit Rumpf über `Content-Length` (POST); je Verbindung
//! eine Anfrage (`Connection: close`). Die
//! Antwort berechnet ein Handler aus der Anfrage; alle Anfragen werden mit
//! Zeitpunkt protokolliert, dazu die höchste Zahl gleichzeitig offener Anfragen.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
pub struct Anfrage {
    pub methode: String,
    pub pfad: String,
    pub abfrage: BTreeMap<String, String>,
    /// Kopfzeilen, Namen klein geschrieben.
    pub kopf: BTreeMap<String, String>,
    pub rumpf: Vec<u8>,
    pub zeit: Instant,
}

impl Anfrage {
    /// Rumpf als JSON (POST-Abfragen).
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.rumpf).unwrap()
    }

    pub fn param(&self, name: &str) -> Option<&str> {
        self.abfrage.get(name).map(String::as_str)
    }
}

#[derive(Debug, Clone)]
pub struct Antwort {
    pub status: u16,
    pub kopf: Vec<(String, String)>,
    pub rumpf: Vec<u8>,
    pub verzoegerung: Duration,
    /// Ohne `Content-Length` senden (Ende durch Verbindungsabbau).
    pub ohne_laenge: bool,
}

impl Antwort {
    pub fn ok(rumpf: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            kopf: Vec::new(),
            rumpf: rumpf.into(),
            verzoegerung: Duration::ZERO,
            ohne_laenge: false,
        }
    }

    pub fn status(status: u16) -> Self {
        Self {
            status,
            kopf: Vec::new(),
            rumpf: Vec::new(),
            verzoegerung: Duration::ZERO,
            ohne_laenge: false,
        }
    }

    pub fn mit_kopf(mut self, name: &str, wert: &str) -> Self {
        self.kopf.push((name.into(), wert.into()));
        self
    }

    pub fn ohne_laenge(mut self) -> Self {
        self.ohne_laenge = true;
        self
    }

    pub fn verzoegert(mut self, d: Duration) -> Self {
        self.verzoegerung = d;
        self
    }
}

type Handler = dyn Fn(&Anfrage) -> Antwort + Send + Sync;

pub struct Mock {
    pub basis: String,
    anfragen: Arc<Mutex<Vec<Anfrage>>>,
    spitze: Arc<AtomicUsize>,
}

impl Mock {
    pub async fn starten(handler: impl Fn(&Anfrage) -> Antwort + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let basis = format!("http://{}", listener.local_addr().unwrap());
        let anfragen = Arc::new(Mutex::new(Vec::new()));
        let spitze = Arc::new(AtomicUsize::new(0));
        let laufend = Arc::new(AtomicUsize::new(0));
        let handler: Arc<Handler> = Arc::new(handler);
        let (a, s) = (Arc::clone(&anfragen), Arc::clone(&spitze));
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let (a, s, l, h) = (
                    Arc::clone(&a),
                    Arc::clone(&s),
                    Arc::clone(&laufend),
                    Arc::clone(&handler),
                );
                tokio::spawn(async move {
                    let mut puffer = Vec::new();
                    let mut stueck = [0u8; 4096];
                    while !puffer.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut stueck).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => puffer.extend_from_slice(&stueck[..n]),
                        }
                    }
                    let ende = puffer.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    let mut anfrage = zerlegen(&puffer[..ende]);
                    let laenge: usize = anfrage
                        .kopf
                        .get("content-length")
                        .and_then(|l| l.parse().ok())
                        .unwrap_or(0);
                    let mut rumpf = puffer[ende..].to_vec();
                    while rumpf.len() < laenge {
                        match sock.read(&mut stueck).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => rumpf.extend_from_slice(&stueck[..n]),
                        }
                    }
                    anfrage.rumpf = rumpf;
                    let jetzt = l.fetch_add(1, Ordering::SeqCst) + 1;
                    s.fetch_max(jetzt, Ordering::SeqCst);
                    a.lock().unwrap().push(anfrage.clone());
                    let antwort = h(&anfrage);
                    tokio::time::sleep(antwort.verzoegerung).await;
                    let mut text = format!("HTTP/1.1 {} X\r\n", antwort.status);
                    if !antwort.ohne_laenge {
                        text.push_str(&format!("Content-Length: {}\r\n", antwort.rumpf.len()));
                    }
                    text.push_str("Connection: close\r\n");
                    for (k, v) in &antwort.kopf {
                        text.push_str(&format!("{k}: {v}\r\n"));
                    }
                    text.push_str("\r\n");
                    let _ = sock.write_all(text.as_bytes()).await;
                    let _ = sock.write_all(&antwort.rumpf).await;
                    let _ = sock.shutdown().await;
                    l.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            basis,
            anfragen,
            spitze,
        }
    }

    pub fn anfragen(&self) -> Vec<Anfrage> {
        self.anfragen.lock().unwrap().clone()
    }

    /// Höchste Zahl gleichzeitig bearbeiteter Anfragen.
    pub fn spitze(&self) -> usize {
        self.spitze.load(Ordering::SeqCst)
    }

    /// Höchste Zahl Anfragen in einem gleitenden Fenster der Länge `fenster`.
    pub fn max_im_fenster(&self, fenster: Duration) -> usize {
        let mut zeiten: Vec<Instant> = self.anfragen().iter().map(|a| a.zeit).collect();
        zeiten.sort();
        (0..zeiten.len())
            .map(|i| {
                zeiten[i..]
                    .iter()
                    .take_while(|t| **t - zeiten[i] < fenster)
                    .count()
            })
            .max()
            .unwrap_or(0)
    }
}

fn dekodieren(s: &str) -> String {
    let b = s.as_bytes();
    let mut aus = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => aus.push(b' '),
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(h, 16) {
                    Ok(v) => {
                        aus.push(v);
                        i += 2;
                    }
                    Err(_) => aus.push(b'%'),
                }
            }
            c => aus.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&aus).into_owned()
}

fn zerlegen(roh: &[u8]) -> Anfrage {
    let text = String::from_utf8_lossy(roh);
    let mut zeilen = text.split("\r\n");
    let erste = zeilen.next().unwrap_or_default();
    let methode = erste.split(' ').next().unwrap_or_default().to_owned();
    let ziel = erste.split(' ').nth(1).unwrap_or("/");
    let (pfad, abfrage) = ziel.split_once('?').unwrap_or((ziel, ""));
    let abfrage = abfrage
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (dekodieren(k), dekodieren(v))
        })
        .collect();
    let kopf = zeilen
        .take_while(|z| !z.is_empty())
        .filter_map(|z| z.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    Anfrage {
        methode,
        pfad: pfad.to_owned(),
        abfrage,
        kopf,
        rumpf: Vec::new(),
        zeit: Instant::now(),
    }
}
