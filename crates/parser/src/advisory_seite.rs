//! Advisory-Seiten auf Anforderung (Quelle `advisory_seite`): eine einzelne
//! Hersteller- oder Drittquellen-Seite, als Text ohne HTML.
//!
//! Der Abrufer (`abrufer::quellen::advisory_seite`) legt je Abruf eine Rohdatei
//! im Format [`roh_schreiben`] ab: die Kennung [`ROH_KENNUNG`], eine Zeile JSON
//! mit dem [`Abrufkopf`] (angefragte und letzte Adresse nach Weiterleitungen,
//! HTTP-Status, Inhaltstyp, Art), dann die Antwort unverändert. Bei PDFs bleibt
//! der Rumpf leer (wird nicht ausgewertet).
//!
//! Ein Satz je Seite, Schlüssel = normalisierte angefragte URL (so findet der
//! Aufrufer den Satz nach dem Intake unter der Adresse, die er angefragt hat).
//! Inhalt:
//! - `url`, `endadresse`, `http_status`, `inhaltstyp`, `weiterleitungen`,
//! - `status`: `ok` oder `pdf_uebersprungen` (dann `hinweis` = "PDF, nicht
//!   ausgewertet", `text` leer, wie im Blue-Team-Report-Builder),
//! - `text`: der sichtbare Text, höchstens [`TEXT_MAX_ZEICHEN`] Zeichen
//!   (`text_gekuerzt`, `zeichen` = Länge vor dem Kürzen). Die Kürzung auf
//!   die Länge eines Berichts (dort 6000 Zeichen) macht der Aufrufer,
//! - `cves`: CVE-IDs im ganzen Text (vor dem Kürzen, höchstens
//!   [`CVES_MAX`]). Bewusst kein Eintrag in den CVE-Verweisen
//!   (`speicher::verweise`): Freitext nennt oft nur verwandte CVEs.
//!
//! Die Textextraktion [`text_aus_html`] bildet `_Text` aus
//! `blueteam-report-builder/btrb/sources.py` nach (Python `HTMLParser`):
//! Text in `script`, `style`, `nav`, `footer`, `header` und `noscript` fällt
//! weg (Zähler, verschachtelt), jedes Textstück zwischen zwei Tags wird
//! getrimmt, leere fallen weg, der Rest wird mit einem Leerzeichen verbunden.
//! Bytes werden als UTF-8 mit Ersatzzeichen gelesen, Zeichenreferenzen
//! ersetzt. Bekannte Randabweichung: ein nacktes `<` im Text, das kein Tag
//! beginnt (`x<3`), trennt bei Python das Textstück (`x < 3`), hier nicht.

use serde::{Deserialize, Serialize};
use serde_json::json;

use html5gum::{DefaultEmitter, Token, Tokenizer};

use crate::{Ergebnis, Satz, cves_im_text, format};

/// Erste Zeile jeder Rohdatei dieser Quelle (Formatkennung).
pub const ROH_KENNUNG: &[u8] = b"quellwerk-advisory-seite/1\n";

/// Höchstens so viele Zeichen Text je Satz.
pub const TEXT_MAX_ZEICHEN: usize = 100_000;
/// Höchstens so viele CVE-IDs je Satz.
pub const CVES_MAX: usize = 1000;

/// Hinweis bei übersprungenen PDFs (Wortlaut wie im Blue-Team-Report-Builder).
pub const HINWEIS_PDF: &str = "PDF, nicht ausgewertet";

/// Tags, deren Text wegfällt (wie `_Text` im Blue-Team-Report-Builder).
const OHNE_TEXT: &[&[u8]] = &[
    b"script",
    b"style",
    b"nav",
    b"footer",
    b"header",
    b"noscript",
];

/// Art der abgelegten Antwort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Art {
    /// HTML oder Text: wird ausgewertet.
    Html,
    /// PDF: Rumpf nicht abgelegt, nicht ausgewertet.
    Pdf,
}

/// Metadaten eines Abrufs (eine JSON-Zeile in der Rohdatei).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Abrufkopf {
    /// Normalisierte angefragte URL (= Schlüssel).
    pub url: String,
    /// Adresse der ausgewerteten Antwort (nach Weiterleitungen).
    pub endadresse: String,
    pub http_status: u16,
    pub inhaltstyp: Option<String>,
    pub weiterleitungen: u8,
    pub art: Art,
}

/// Rohdatei aus Kopf und Rumpf.
pub fn roh_schreiben(kopf: &Abrufkopf, rumpf: &[u8]) -> Vec<u8> {
    let zeile = serde_json::to_vec(kopf).unwrap_or_default();
    let mut aus = Vec::with_capacity(ROH_KENNUNG.len() + zeile.len() + 1 + rumpf.len());
    aus.extend_from_slice(ROH_KENNUNG);
    aus.extend_from_slice(&zeile);
    aus.push(b'\n');
    aus.extend_from_slice(rumpf);
    aus
}

/// Liest eine Rohdatei in Kopf und Rumpf.
pub fn roh_lesen(bytes: &[u8]) -> Ergebnis<(Abrufkopf, &[u8])> {
    let rest = bytes
        .strip_prefix(ROH_KENNUNG)
        .ok_or_else(|| format("Advisory-Seite: Formatkennung fehlt"))?;
    let ende = rest
        .iter()
        .position(|b| *b == b'\n')
        .ok_or_else(|| format("Advisory-Seite: Kopfzeile ohne Ende"))?;
    let kopf: Abrufkopf = serde_json::from_slice(&rest[..ende])
        .map_err(|e| format(format!("Advisory-Seite: Kopfzeile: {e}")))?;
    Ok((kopf, &rest[ende + 1..]))
}

/// Leerraum wie Python `str.strip()` (`str.isspace`): Unicode-Leerraum und
/// die Trennzeichen U+001C bis U+001F.
fn python_leerraum(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Sichtbarer Text einer HTML-Seite (siehe Moduldoku).
pub fn text_aus_html(bytes: &[u8]) -> String {
    let html = String::from_utf8_lossy(bytes);
    let mut emitter = DefaultEmitter::default();
    emitter.naively_switch_states(true);

    let mut teile: Vec<String> = Vec::new();
    let mut ueberspringen = 0usize;
    // Python liefert den Text zwischen zwei Tags als ein Stück; html5gum kann
    // ihn in mehrere Zeichenketten teilen. Darum bis zum nächsten Tag sammeln.
    let mut stueck = String::new();
    let abschliessen = |stueck: &mut String, ueberspringen: usize, teile: &mut Vec<String>| {
        if ueberspringen == 0 {
            let t = stueck.trim_matches(python_leerraum);
            if !t.is_empty() {
                teile.push(t.to_owned());
            }
        }
        stueck.clear();
    };
    for token in Tokenizer::new_with_emitter(html.as_ref(), emitter) {
        let Ok(token) = token;
        match token {
            Token::String(s) => stueck.push_str(&String::from_utf8_lossy(&s)),
            Token::StartTag(tag) => {
                abschliessen(&mut stueck, ueberspringen, &mut teile);
                // `<nav/>` ist bei Python Start und Ende zugleich: netto nichts.
                if !tag.self_closing && OHNE_TEXT.contains(&&tag.name[..]) {
                    ueberspringen += 1;
                }
            }
            Token::EndTag(tag) => {
                abschliessen(&mut stueck, ueberspringen, &mut teile);
                if OHNE_TEXT.contains(&&tag.name[..]) && ueberspringen > 0 {
                    ueberspringen -= 1;
                }
            }
            // Kommentare, Doctype, Verarbeitungsanweisungen trennen Text wie
            // ein Tag, liefern aber selbst keinen.
            Token::Comment(_) | Token::Doctype(_) | Token::ProcessingInstruction(_) => {
                abschliessen(&mut stueck, ueberspringen, &mut teile);
            }
            Token::Error(_) => {}
        }
    }
    abschliessen(&mut stueck, ueberspringen, &mut teile);
    teile.join(" ")
}

/// Zerlegt eine Rohdatei in den Satz der Seite.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Satz> {
    let (kopf, rumpf) = roh_lesen(bytes)?;
    let mut inhalt = json!({
        "url": kopf.url,
        "endadresse": kopf.endadresse,
        "http_status": kopf.http_status,
        "inhaltstyp": kopf.inhaltstyp,
        "weiterleitungen": kopf.weiterleitungen,
    });
    let felder = inhalt.as_object_mut().expect("Objekt");
    match kopf.art {
        Art::Pdf => {
            felder.insert("status".into(), json!("pdf_uebersprungen"));
            felder.insert("hinweis".into(), json!(HINWEIS_PDF));
            felder.insert("text".into(), json!(""));
            felder.insert("zeichen".into(), json!(0));
            felder.insert("text_gekuerzt".into(), json!(false));
            felder.insert("cves".into(), json!([]));
        }
        Art::Html => {
            let text = text_aus_html(rumpf);
            // CVEs im ganzen Text, nicht nur im gekürzten (höchstens
            // CVES_MAX, damit eine Seite voller Kennungen den Satz nicht
            // aufbläht).
            let mut cves = cves_im_text(&text);
            cves.truncate(CVES_MAX);
            let zeichen = text.chars().count();
            let gekuerzt = zeichen > TEXT_MAX_ZEICHEN;
            let text: String = if gekuerzt {
                text.chars().take(TEXT_MAX_ZEICHEN).collect()
            } else {
                text
            };
            felder.insert("status".into(), json!("ok"));
            felder.insert("cves".into(), json!(cves));
            felder.insert("text".into(), json!(text));
            felder.insert("zeichen".into(), json!(zeichen));
            felder.insert("text_gekuerzt".into(), json!(gekuerzt));
        }
    }
    Ok(Satz {
        schluessel: kopf.url,
        quellzeit: None,
        inhalt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_tags_verschachtelt_und_selbstschliessend() {
        let html = b"<p>a</p><nav>x<nav>y</nav>z</nav><p>b</p><header/>c<script>var s='<p>no</p>';</script>\
            <style>p{}</style><footer>f</footer>d &amp; e&nbsp;<!-- k -->g";
        assert_eq!(text_aus_html(html), "a b c d & e g");
    }

    #[test]
    fn endtag_ohne_start_zaehlt_nicht_negativ() {
        assert_eq!(text_aus_html(b"</nav>a<nav>b</nav>c"), "a c");
    }

    #[test]
    fn ungueltiges_utf8_wird_ersetzt() {
        assert_eq!(text_aus_html(b"<b>a\xffb</b>"), "a\u{fffd}b");
    }

    #[test]
    fn roh_rundweg() {
        let kopf = Abrufkopf {
            url: "https://example.org/a".into(),
            endadresse: "https://example.org/b".into(),
            http_status: 200,
            inhaltstyp: Some("text/html".into()),
            weiterleitungen: 1,
            art: Art::Html,
        };
        let roh = roh_schreiben(&kopf, b"<p>\nx\n</p>");
        let (k, r) = roh_lesen(&roh).unwrap();
        assert_eq!(k, kopf);
        assert_eq!(r, b"<p>\nx\n</p>");
        assert!(roh_lesen(b"<html>").is_err());
        assert!(roh_lesen(b"quellwerk-advisory-seite/1\n{}").is_err());
    }
}
