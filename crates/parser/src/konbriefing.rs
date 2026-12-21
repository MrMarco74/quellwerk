//! KonBriefing: Seite „Cyber-Angriffe“ (HTML, eine Zeitleiste von Vorfällen).
//!
//! Jeder Vorfall ist ein `div` mit Klasse `kb-event-box` und eindeutiger
//! `id="ResNNN"`; darin `kb-event-date` (Datum auf Deutsch, Tag, Monat oder nur
//! Jahr, ein angehängtes `?` heißt unsicher), eine Flagge `img alt="Flagge
//! <Land>"`, `kb-event-title`, `kb-event-lead` (meist „Organisation – Ort“),
//! `kb-event-text` und Links in `kb-event-source`.
//!
//! Seit 2026-12-20 (kompakte Zeitleiste) ist der Vorfall ein `details` mit
//! derselben Klasse; das Datum steht dann in `span.kb-timeline-compact-date`
//! im `summary`, das Land weiter als Flagge.
//!
//! Schlüssel ist die `id`, Quellzeit nur bei tagesgenauem Datum. Unbrauchbare
//! Einträge (ohne Titel oder Datum) werden mit Warnung übersprungen. Kein
//! einziger Vorfall heißt, dass sich der Seitenaufbau geändert hat: Fehler,
//! keine stille leere Menge. Weniger als `mindestens` Vorfälle ist eine Warnung.

use std::collections::HashSet;

use html5gum::{DefaultEmitter, Token, Tokenizer};
use serde_json::{Value, json};
use time::{Date, Month, OffsetDateTime};

use crate::{Ergebnis, Satz, Zerlegung, format};

/// Felder eines Vorfalls, in die Text fließt.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Rolle {
    Datum,
    Titel,
    Lead,
    Text,
    Quelle,
}

fn rolle(klassen: &str) -> Option<Rolle> {
    klassen.split_ascii_whitespace().find_map(|k| match k {
        // seit 2026-12-20 kompakte Zeitleiste: Datum als <span> im <summary>
        "kb-event-date" | "kb-timeline-compact-date" => Some(Rolle::Datum),
        "kb-event-title" => Some(Rolle::Titel),
        "kb-event-lead" => Some(Rolle::Lead),
        "kb-event-text" => Some(Rolle::Text),
        "kb-event-source" => Some(Rolle::Quelle),
        _ => None,
    })
}

/// Elemente ohne Endtag (kommen nicht auf den Stapel).
fn leer(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "source"
            | "track"
            | "wbr"
    )
}

#[derive(Debug, Default)]
struct Vorfall {
    id: String,
    tiefe: usize,
    datum: String,
    titel: String,
    leads: Vec<String>,
    text: String,
    land: Option<String>,
    links: Vec<(String, String)>,
}

/// Offenes Element: Name und ggf. Rolle.
struct Offen {
    name: String,
    rolle: Option<Rolle>,
    link: bool,
}

fn anhaengen(ziel: &mut String, stueck: &str) {
    ziel.push_str(stueck);
}

fn glatt(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn zu_text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Zerlegt die Seite. `mindestens`: erwartete Mindestzahl an Vorfällen.
pub fn zerlegen(bytes: &[u8], mindestens: usize) -> Ergebnis<Zerlegung> {
    let html =
        std::str::from_utf8(bytes).map_err(|e| format(format!("KonBriefing: kein UTF-8: {e}")))?;
    let mut emitter = DefaultEmitter::default();
    emitter.naively_switch_states(true);

    let mut stapel: Vec<Offen> = Vec::new();
    let mut aktuell: Option<Vorfall> = None;
    let mut fertig: Vec<Vorfall> = Vec::new();

    for token in Tokenizer::new_with_emitter(html, emitter) {
        let Ok(token) = token;
        match token {
            Token::StartTag(tag) => {
                let name = zu_text(&tag.name);
                let attr = |n: &str| tag.attributes.get(n.as_bytes()).map(|v| zu_text(&v.value));
                if name == "img" {
                    if let (Some(v), Some(alt)) = (aktuell.as_mut(), attr("alt"))
                        && let Some(land) = alt.strip_prefix("Flagge ")
                        && v.land.is_none()
                    {
                        v.land = Some(glatt(land));
                    }
                    continue;
                }
                if leer(&name) || tag.self_closing {
                    continue;
                }
                let klassen = attr("class").unwrap_or_default();
                // seit 2026-12-20 ist der Vorfall ein <details> statt <div>
                if (name == "div" || name == "details")
                    && aktuell.is_none()
                    && klassen
                        .split_ascii_whitespace()
                        .any(|k| k == "kb-event-box")
                {
                    aktuell = Some(Vorfall {
                        id: attr("id").unwrap_or_default(),
                        tiefe: stapel.len(),
                        ..Vorfall::default()
                    });
                }
                let r = aktuell.as_ref().and(rolle(&klassen));
                let link = name == "a";
                if link
                    && let Some(v) = aktuell.as_mut()
                    && innerste(&stapel) == Some(Rolle::Quelle)
                {
                    v.links
                        .push((attr("href").unwrap_or_default(), String::new()));
                }
                if r == Some(Rolle::Lead)
                    && let Some(v) = aktuell.as_mut()
                {
                    v.leads.push(String::new());
                }
                stapel.push(Offen {
                    name,
                    rolle: r,
                    link,
                });
            }
            Token::EndTag(tag) => {
                let name = zu_text(&tag.name);
                let Some(pos) = stapel.iter().rposition(|o| o.name == name) else {
                    continue;
                };
                stapel.truncate(pos);
                if let Some(v) = &aktuell
                    && stapel.len() <= v.tiefe
                {
                    fertig.extend(aktuell.take());
                }
                // Absatzgrenzen im Fließtext erhalten.
                if let Some(v) = aktuell.as_mut()
                    && innerste(&stapel) == Some(Rolle::Text)
                    && name == "div"
                {
                    v.text.push(' ');
                }
            }
            Token::String(s) => {
                let Some(v) = aktuell.as_mut() else { continue };
                let stueck = zu_text(&s.value);
                match innerste(&stapel) {
                    Some(Rolle::Datum) => anhaengen(&mut v.datum, &stueck),
                    Some(Rolle::Titel) => anhaengen(&mut v.titel, &stueck),
                    Some(Rolle::Lead) => {
                        if let Some(l) = v.leads.last_mut() {
                            anhaengen(l, &stueck);
                        }
                    }
                    Some(Rolle::Text) => anhaengen(&mut v.text, &stueck),
                    Some(Rolle::Quelle) => {
                        if stapel.iter().any(|o| o.link)
                            && let Some((_, t)) = v.links.last_mut()
                        {
                            anhaengen(t, &stueck);
                        }
                    }
                    None => {}
                }
            }
            _ => {}
        }
    }
    fertig.extend(aktuell.take());

    if fertig.is_empty() {
        return Err(format(
            "KonBriefing: kein Vorfall (kb-event-box) gefunden, Seitenaufbau geändert?",
        ));
    }
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    let mut gesehen = HashSet::new();
    for (i, v) in fertig.into_iter().enumerate() {
        let wo = format!("KonBriefing Vorfall {i} ({})", v.id);
        match vorfall(v) {
            Ok(satz) if gesehen.insert(satz.schluessel.clone()) => z.saetze.push(satz),
            Ok(_) => z.warnen(&mut uebersprungen, format!("{wo}: doppelte id")),
            Err(grund) => z.warnen(&mut uebersprungen, format!("{wo}: {grund}")),
        }
    }
    z.abschliessen("KonBriefing", uebersprungen);
    if z.saetze.is_empty() {
        return Err(format(
            "KonBriefing: kein brauchbarer Vorfall, Seitenaufbau geändert?",
        ));
    }
    if z.saetze.len() < mindestens {
        z.warnungen.push(format!(
            "KonBriefing: nur {} Vorfälle (erwartet mindestens {mindestens}), Seitenaufbau prüfen",
            z.saetze.len()
        ));
    }
    Ok(z)
}

/// Innerste Rolle auf dem Stapel (nur innerhalb eines Vorfalls gesetzt).
fn innerste(stapel: &[Offen]) -> Option<Rolle> {
    stapel.iter().rev().find_map(|o| o.rolle)
}

fn vorfall(v: Vorfall) -> Result<Satz, String> {
    let id = v.id.trim();
    if !id.starts_with("Res") || id.len() <= 3 {
        return Err("keine id ResNNN".into());
    }
    let titel = glatt(&v.titel);
    if titel.is_empty() {
        return Err("kein Titel".into());
    }
    let datum_text = glatt(&v.datum);
    let d = datum(&datum_text).ok_or_else(|| format!("Datum '{datum_text}' unlesbar"))?;
    let leads: Vec<String> = v
        .leads
        .iter()
        .map(|l| glatt(l))
        .filter(|l| !l.is_empty())
        .collect();
    let (organisation, ort) = match leads.first().and_then(|l| l.split_once(" – ")) {
        Some((o, r)) => (Some(o.trim().to_owned()), Some(r.trim().to_owned())),
        None => (leads.first().cloned(), None),
    };
    let links: Vec<Value> = v
        .links
        .iter()
        .filter(|(href, _)| !href.trim().is_empty())
        .map(|(href, t)| json!({ "url": href.trim(), "titel": glatt(t) }))
        .collect();
    let quellzeit = d
        .tag
        .and_then(|t| Date::from_calendar_date(d.jahr, d.monat?, t).ok())
        .map(|t| t.midnight().assume_utc());
    let genauigkeit = match (d.tag, d.monat) {
        (Some(_), _) => "tag",
        (None, Some(_)) => "monat",
        _ => "jahr",
    };
    let inhalt = json!({
        "id": id,
        "datum": quellzeit.map(|q: OffsetDateTime| q.date().to_string()),
        "jahr": d.jahr,
        "monat": d.monat.map(|m| m as u8),
        "genauigkeit": genauigkeit,
        "unsicher": d.unsicher,
        "datum_text": datum_text,
        "land": v.land,
        "titel": titel,
        "lead": leads.first(),
        "leads": leads,
        "organisation": organisation,
        "ort": ort,
        "text": glatt(&v.text),
        "links": links,
    });
    Ok(Satz {
        schluessel: id.to_owned(),
        quellzeit,
        inhalt,
    })
}

#[derive(Debug, PartialEq)]
struct Datum {
    tag: Option<u8>,
    monat: Option<Month>,
    jahr: i32,
    unsicher: bool,
}

const MONATE: [(&str, Month); 12] = [
    ("Januar", Month::January),
    ("Februar", Month::February),
    ("März", Month::March),
    ("April", Month::April),
    ("Mai", Month::May),
    ("Juni", Month::June),
    ("Juli", Month::July),
    ("August", Month::August),
    ("September", Month::September),
    ("Oktober", Month::October),
    ("November", Month::November),
    ("Dezember", Month::December),
];

/// Ungefähre Angaben vor Jahr bzw. Monat (seit 2026-12 auf der Seite, etwa
/// „Sommer 2026“): zählen als jahres- bzw. monatsgenau.
const UNGEFAEHR: [&str; 8] = [
    "Frühjahr",
    "Frühling",
    "Sommer",
    "Herbst",
    "Winter",
    "Anfang",
    "Mitte",
    "Ende",
];

/// „14. Dezember 2026“, „Dezember 2026“, „2026“, jeweils optional mit „?“;
/// dazu „Sommer 2026“, „Ende 2026“ (Jahr) und „Anfang Dezember 2026“ (Monat).
fn datum(text: &str) -> Option<Datum> {
    let mut t = text.trim();
    let unsicher = t.ends_with('?');
    t = t.trim_end_matches('?').trim();
    let teile: Vec<&str> = t.split_whitespace().collect();
    let jahr_aus = |s: &str| {
        (s.len() == 4 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<i32>().ok())
            .flatten()
    };
    let monat_aus = |s: &str| MONATE.iter().find(|(n, _)| *n == s).map(|(_, m)| *m);
    let ungefaehr = |s: &str| UNGEFAEHR.contains(&s);
    let (tag, monat, jahr) = match teile.as_slice() {
        [j] => (None, None, jahr_aus(j)?),
        [w, j] if ungefaehr(w) => (None, None, jahr_aus(j)?),
        [m, j] => (None, Some(monat_aus(m)?), jahr_aus(j)?),
        [w, m, j] if ungefaehr(w) => (None, Some(monat_aus(m)?), jahr_aus(j)?),
        [t, m, j] => {
            let tag: u8 = t.strip_suffix('.')?.parse().ok()?;
            let monat = monat_aus(m)?;
            let jahr = jahr_aus(j)?;
            Date::from_calendar_date(jahr, monat, tag).ok()?;
            (Some(tag), Some(monat), jahr)
        }
        _ => return None,
    };
    Some(Datum {
        tag,
        monat,
        jahr,
        unsicher,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datumsformen() {
        let d = |tag, monat, jahr, unsicher| Datum {
            tag,
            monat,
            jahr,
            unsicher,
        };
        assert_eq!(
            datum("14. Dezember 2026"),
            Some(d(Some(14), Some(Month::December), 2026, false))
        );
        assert_eq!(
            datum("3. März 2026 ?"),
            Some(d(Some(3), Some(Month::March), 2026, true))
        );
        assert_eq!(
            datum("Juli 2026 ?"),
            Some(d(None, Some(Month::July), 2026, true))
        );
        assert_eq!(datum("2026"), Some(d(None, None, 2026, false)));
        assert_eq!(datum("Sommer 2026"), Some(d(None, None, 2026, false)));
        assert_eq!(datum("Ende 2026 ?"), Some(d(None, None, 2026, true)));
        assert_eq!(
            datum("Anfang Dezember 2026"),
            Some(d(None, Some(Month::December), 2026, false))
        );
        for falsch in [
            "",
            "31. Februar 2026",
            "14 Dezember 2026",
            "Dec 2026",
            "26",
            "Sommer",
            "Sommer Dezember",
            "Irgendwann 2026",
        ] {
            assert_eq!(datum(falsch), None, "{falsch}");
        }
    }
}
