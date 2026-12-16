//! Seiten der Web-Oberfläche als Hand-HTML. Alles, was aus der Datenbank,
//! vom Dienst oder aus Eingaben kommt (Namen, Fehlertexte, Parametersätze),
//! läuft durch [`e`]. CSS und JS liegen unter `/static/` (strikte CSP ohne
//! `unsafe-inline`).

use std::fmt::Write as _;

use time::OffsetDateTime;

use super::super::anzeige::{alter, dauer, groesse, hash_kurz, zahl, zeit, zeit_lang};
use super::super::{
    Detail, IntakeAnzeige, NeuerSchluessel, QuelleZeile, SchluesselZeile, ZugangsAnsicht,
};

/// HTML-Escaping für Text und Attributwerte (in doppelten Anführungszeichen).
pub fn e(text: &str) -> String {
    let mut s = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => s.push_str("&amp;"),
            '<' => s.push_str("&lt;"),
            '>' => s.push_str("&gt;"),
            '"' => s.push_str("&quot;"),
            '\'' => s.push_str("&#39;"),
            c => s.push(c),
        }
    }
    s
}

/// Rahmen einer Seite. `neu_laden`: Sekunden bis zum Meta-Refresh.
pub fn seite(titel: &str, inhalt: &str, neu_laden: Option<u32>) -> String {
    let refresh = neu_laden
        .map(|s| format!("<meta http-equiv=\"refresh\" content=\"{s}\">\n"))
        .unwrap_or_default();
    format!(
        "<!doctype html>\n<html lang=\"de\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n{refresh}\
<title>{} – quellwerk</title>\n<link rel=\"icon\" type=\"image/png\" href=\"/static/favicon.png\">\n\
<link rel=\"stylesheet\" href=\"/static/stil.css\">\n\
<script src=\"/static/app.js\" defer></script>\n</head>\n<body>\n<header><nav>\
<a href=\"/\" class=\"marke\"><img src=\"/static/logo.png\" alt=\"\" width=\"28\" height=\"28\">quellwerk</a><a href=\"/\">Übersicht</a>\
<a href=\"/schluessel\">Schlüssel</a><a href=\"/zugaenge\">Zugänge</a></nav></header>\n<main>\n{inhalt}\n</main>\n</body>\n</html>\n",
        e(titel)
    )
}

fn csrf_feld(csrf: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        e(csrf)
    )
}

fn ampel(z: &QuelleZeile) -> String {
    format!(
        "<span class=\"ampel {}\">{}</span>",
        z.status.klasse(),
        e(&z.status.text())
    )
}

fn hinweis_intake(gesperrt: Option<&str>) -> String {
    match gesperrt {
        Some(g) => format!(
            "<p class=\"hinweis warnung\">Intake nicht möglich: {}</p>\n",
            e(g)
        ),
        None => String::new(),
    }
}

/// Übersicht: eine Zeile je Quelle, lädt alle 30 s neu.
pub fn uebersicht(
    zeilen: &[QuelleZeile],
    jetzt: OffsetDateTime,
    intake_gesperrt: Option<&str>,
) -> String {
    let mut t = String::from(
        "<h1>Datenquellen</h1>\n<div class=\"tabelle\"><table>\n<thead><tr><th>Quelle</th>\
<th>Stufe</th><th class=\"zahl\">Datensätze</th><th>letzte Änderung</th><th>letzter Erfolg</th>\
<th>Alter</th><th>Soll</th><th>Status</th><th></th></tr></thead>\n<tbody>\n",
    );
    for z in zeilen {
        let erfolg = z.frische.as_ref().and_then(|f| f.letzter_erfolg);
        let titel = z
            .frische
            .as_ref()
            .and_then(|f| f.fehlertext.as_deref())
            .filter(|_| matches!(z.status, super::super::Status::Fehler(_)))
            .map(|f| format!(" title=\"{}\"", e(f)))
            .unwrap_or_default();
        let _ = writeln!(
            t,
            "<tr><td><a href=\"/quelle/{id}\">{id_t}</a><div class=\"klein\">{name}</div></td>\
<td>{stufe}</td><td class=\"zahl\">{saetze}</td><td>{aend}</td><td>{erfolg}</td><td>{alter}</td>\
<td>{soll}</td><td{titel}>{ampel}</td><td><a class=\"knopf\" href=\"/quelle/{id}#intake\">Intake</a></td></tr>",
            id = e(&z.id),
            id_t = e(&z.id),
            name = e(&z.name),
            stufe = e(z.stufe.as_deref().unwrap_or("–")),
            saetze = if z.saetze > 0 {
                zahl(z.saetze)
            } else {
                "–".into()
            },
            aend = zeit(z.letzte_aenderung),
            erfolg = zeit(erfolg),
            alter = alter(erfolg, jetzt),
            soll = z.takt.map(dauer).unwrap_or_else(|| "–".into()),
            ampel = ampel(z),
        );
    }
    if zeilen.is_empty() {
        t.push_str("<tr><td colspan=\"9\">Keine Quellen in der Datenbank.</td></tr>\n");
    }
    let _ = write!(
        t,
        "</tbody></table></div>\n{}<p class=\"klein\">Stand {} · lädt alle 30 s neu</p>",
        hinweis_intake(intake_gesperrt),
        zeit_lang(Some(jetzt))
    );
    seite("Übersicht", &t, Some(30))
}

/// Quelle im Detail mit Intake-Formular.
pub fn detail(d: &Detail, csrf: &str, intake_gesperrt: Option<&str>) -> String {
    let z = &d.zeile;
    let f = z.frische.as_ref();
    let mut t = format!(
        "<h1>{} <span class=\"klein\">{}</span></h1>\n<p>{}</p>\n<dl class=\"felder\">\
<dt>Stufe</dt><dd>{}</dd><dt>Datensätze</dt><dd>{}</dd><dt>letzte Änderung</dt><dd>{}</dd>\
<dt>Soll-Takt</dt><dd>{}</dd><dt>letzter Versuch</dt><dd>{}</dd><dt>letzter Erfolg</dt><dd>{}</dd>\
<dt>letzter Fehler</dt><dd>{}</dd><dt>Fehler in Folge</dt><dd>{}</dd></dl>\n",
        e(&z.id),
        e(&z.name),
        ampel(z),
        e(z.stufe.as_deref().unwrap_or("–")),
        zahl(z.saetze),
        zeit_lang(z.letzte_aenderung),
        z.takt
            .map(dauer)
            .unwrap_or_else(|| "nicht konfiguriert".into()),
        zeit_lang(f.and_then(|f| f.letzter_versuch)),
        zeit_lang(f.and_then(|f| f.letzter_erfolg)),
        zeit_lang(f.and_then(|f| f.letzter_fehler)),
        f.map_or(0, |f| f.fehler_in_folge),
    );
    if let Some(text) = f.and_then(|f| f.fehlertext.as_deref()) {
        let _ = writeln!(
            t,
            "<h2>Letzter Fehlertext</h2>\n<pre class=\"fehler\">{}</pre>",
            e(text)
        );
    }
    let _ = write!(
        t,
        "<h2 id=\"intake\">Intake starten</h2>\n{}<form method=\"post\" action=\"/quelle/{}/intake\">{}\
<label for=\"parametersatz\">Parametersatz (JSON-Objekt, leer = Standard)</label>\
<textarea id=\"parametersatz\" name=\"parametersatz\" rows=\"3\" placeholder=\"{{ &quot;cve&quot;: &quot;CVE-…&quot; }}\"></textarea>\
<button type=\"submit\"{}>Abruf erzwingen</button></form>\n",
        hinweis_intake(intake_gesperrt),
        e(&z.id),
        csrf_feld(csrf),
        if intake_gesperrt.is_some() {
            " disabled"
        } else {
            ""
        },
    );
    t.push_str(
        "<h2>Letzte Intakes</h2>\n<div class=\"tabelle\"><table><thead><tr><th>Nr.</th><th>Status</th>\
<th>Auslöser</th><th>angelegt</th><th>Dauer</th><th>Parametersatz</th><th>Fehler</th></tr></thead><tbody>\n",
    );
    for i in &d.intakes {
        let dauer_t = match (i.gestartet_am, i.beendet_am) {
            (Some(a), Some(b)) => dauer((b - a).try_into().unwrap_or_default()),
            _ => "–".into(),
        };
        let _ = writeln!(
            t,
            "<tr><td><a href=\"/intake/{id}\">{id}</a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
<td><code>{}</code></td><td>{}</td></tr>",
            e(&i.status),
            e(&i.ausloeser),
            zeit(Some(i.angelegt_am)),
            dauer_t,
            e(&i.parametersatz.to_string()),
            e(i.fehler.as_deref().unwrap_or("")),
            id = i.id,
        );
    }
    if d.intakes.is_empty() {
        t.push_str("<tr><td colspan=\"7\">Noch keine Intakes.</td></tr>\n");
    }
    t.push_str(
        "</tbody></table></div>\n<h2>Letzte Rohdateien</h2>\n<div class=\"tabelle\"><table><thead><tr>\
<th>erstmals</th><th>zuletzt</th><th class=\"zahl\">Größe</th><th>sha256</th></tr></thead><tbody>\n",
    );
    for r in &d.rohdateien {
        let _ = writeln!(
            t,
            "<tr><td>{}</td><td>{}</td><td class=\"zahl\">{}</td><td><code>{}</code></td></tr>",
            zeit(Some(r.erstmals_abgerufen)),
            zeit(Some(r.zuletzt_abgerufen)),
            groesse(r.groesse),
            hash_kurz(&r.sha256),
        );
    }
    if d.rohdateien.is_empty() {
        t.push_str("<tr><td colspan=\"4\">Noch keine Rohdateien.</td></tr>\n");
    }
    t.push_str("</tbody></table></div>");
    seite(&z.id, &t, None)
}

/// Stand eines Intakes; lädt alle 3 s neu, bis der Endstatus erreicht ist.
pub fn intake(a: &IntakeAnzeige) -> String {
    let titel = match a.id {
        Some(id) => format!("Intake {id}"),
        None => "Intake".into(),
    };
    let klasse = match a.status.as_deref() {
        Some("fertig") => "ok",
        Some("fehlgeschlagen") => "fehler",
        None if a.ende => "fehler",
        _ => "neutral",
    };
    let mut t = format!(
        "<h1>{}</h1>\n<p class=\"ergebnis {klasse}\">{}</p>\n<p class=\"klein\">Quelle: {} · Angabe: {}{}</p>\n",
        e(&titel),
        e(&a.text),
        e(a.quelle.as_deref().unwrap_or("–")),
        e(a.herkunft),
        if a.ende { "" } else { " · lädt alle 3 s neu" },
    );
    if let Some(q) = &a.quelle {
        let _ = write!(t, "<p><a href=\"/quelle/{}\">zur Quelle</a></p>", e(q));
    }
    seite(&titel, &t, (!a.ende).then_some(3))
}

/// Schlüsselliste mit Formularen zum Anlegen und Rotieren.
pub fn schluessel(liste: &[SchluesselZeile], csrf: &str) -> String {
    let mut t = String::from(
        "<h1>Werkzeugschlüssel</h1>\n<div class=\"tabelle\"><table><thead><tr><th>Nr.</th><th>Werkzeug</th>\
<th>Rechte</th><th>angelegt</th><th>gültig bis</th><th>widerrufen</th><th>Zustand</th><th></th></tr></thead><tbody>\n",
    );
    for z in liste {
        let k = &z.info;
        let aktion = if z.eigener {
            "<span class=\"klein\">diese Oberfläche</span>".to_string()
        } else if z.gesperrt {
            "<span class=\"klein\">Oberfläche</span>".to_string()
        } else if k.widerrufen_am.is_none() {
            format!(
                "<a class=\"knopf\" href=\"/schluessel/{}/widerrufen\">widerrufen</a>",
                k.id
            )
        } else {
            String::new()
        };
        let _ = writeln!(
            t,
            "<tr class=\"{}\"><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            if z.zustand == "gültig" { "" } else { "blass" },
            k.id,
            e(&k.werkzeug),
            e(&k.rechte.join(", ")),
            zeit(Some(k.angelegt_am)),
            zeit(k.gueltig_bis),
            zeit(k.widerrufen_am),
            e(z.zustand),
            aktion,
        );
    }
    if liste.is_empty() {
        t.push_str("<tr><td colspan=\"8\">Keine Schlüssel.</td></tr>\n");
    }
    let csrf = csrf_feld(csrf);
    let _ = write!(
        t,
        "</tbody></table></div>\n<div class=\"spalten\">\
<form method=\"post\" action=\"/schluessel/anlegen\" class=\"kasten\"><h2>Anlegen</h2>{csrf}\
<label for=\"werkzeug_neu\">Werkzeugname</label><input id=\"werkzeug_neu\" name=\"werkzeug\" required maxlength=\"100\">\
<fieldset><legend>Rechte</legend><label><input type=\"checkbox\" name=\"lesen\" checked> lesen</label>\
<label><input type=\"checkbox\" name=\"bewerten\"> bewerten</label>\
<label><input type=\"checkbox\" name=\"intake\"> intake</label></fieldset>\
<label for=\"gueltig_tage\">Gültigkeit in Tagen (leer = unbefristet)</label>\
<input id=\"gueltig_tage\" name=\"gueltig_tage\" inputmode=\"numeric\" pattern=\"[0-9]*\">\
<button type=\"submit\">Anlegen</button></form>\
<form method=\"post\" action=\"/schluessel/rotieren\" class=\"kasten\"><h2>Rotieren</h2>{csrf}\
<label for=\"werkzeug_rot\">Werkzeugname</label><input id=\"werkzeug_rot\" name=\"werkzeug\" required maxlength=\"100\">\
<label for=\"uebergang_tage\">Übergangszeit in Tagen</label>\
<input id=\"uebergang_tage\" name=\"uebergang_tage\" value=\"7\" inputmode=\"numeric\" pattern=\"[0-9]*\">\
<button type=\"submit\">Rotieren</button></form></div>"
    );
    seite("Schlüssel", &t, None)
}

/// Einmal-Anzeige eines neuen Schlüssels (Antwort auf den POST, `no-store`).
pub fn neuer_schluessel(n: &NeuerSchluessel) -> String {
    let t = format!(
        "<h1>Neuer Schlüssel für {}</h1>\n<p>Schlüssel Nr. {} ({}). Er wird <strong>nur jetzt</strong> \
angezeigt; gespeichert ist nur sein Hash.</p>\n<div class=\"einmal\"><input id=\"klartext\" readonly \
value=\"{}\" aria-label=\"neuer Schlüssel\"><button type=\"button\" data-kopieren=\"klartext\">Kopieren</button></div>\n\
<p><a href=\"/schluessel\">zurück zur Liste</a></p>",
        e(&n.werkzeug),
        n.id,
        e(&n.hinweis),
        e(&n.klartext),
    );
    seite("Neuer Schlüssel", &t, None)
}

/// Zugangsdaten der Quellen: Stand je Quelle, Formulare zum Setzen und Löschen.
/// Werte erscheinen nie in der Seite (Passwortfelder bleiben leer).
pub fn zugaenge(a: &ZugangsAnsicht, csrf: &str) -> String {
    let csrf = csrf_feld(csrf);
    let gesperrt = if a.schluessel_da { "" } else { " disabled" };
    let mut t = String::from("<h1>Zugänge der Quellen</h1>\n");
    if !a.schluessel_da {
        t.push_str(
            "<p class=\"hinweis warnung\">Setzen und Löschen sind gesperrt: \
<code>QUELLWERK_ZUGANGSSCHLUESSEL</code> (64 Hex-Zeichen) fehlt oder ist ungültig in der Umgebung dieser Oberfläche.</p>\n",
        );
    }
    t.push_str(
        "<p class=\"hinweis\">Die Werte liegen verschlüsselt in der Datenbank und werden nie wieder angezeigt. \
Der Dienst liest sie beim Start: Änderungen wirken erst nach einem <strong>Neustart des Dienstes</strong>. \
Ein Wert in der Datenbank hat Vorrang vor der Umgebungsvariable des Dienstes.</p>\n\
<div class=\"tabelle\"><table><thead><tr><th>Quelle</th><th>Art</th><th>Status</th><th>geändert</th>\
<th>Wert setzen oder ersetzen</th><th></th></tr></thead><tbody>\n",
    );
    for z in &a.zeilen {
        let (geaendert, von) = match &z.stand {
            Some(s) => (
                zeit(Some(s.geaendert_am)),
                s.geaendert_von.as_deref().unwrap_or("").to_owned(),
            ),
            None => ("–".to_owned(), String::new()),
        };
        let loeschen = if z.stand.is_some() {
            format!(
                "<form method=\"post\" action=\"/zugaenge/loeschen\">{csrf}\
<input type=\"hidden\" name=\"quelle\" value=\"{}\"><button type=\"submit\" class=\"gefahr\"{gesperrt}>Löschen</button></form>",
                e(z.def.quelle)
            )
        } else {
            String::new()
        };
        let _ = writeln!(
            t,
            "<tr><td>{name}<div class=\"klein\">{id}</div></td><td>{art}</td>\
<td><span class=\"ampel {klasse}\">{status}</span></td><td>{geaendert}<div class=\"klein\">{von}</div></td>\
<td><form method=\"post\" action=\"/zugaenge/setzen\">{csrf}<input type=\"hidden\" name=\"quelle\" value=\"{id}\">\
<input type=\"password\" name=\"wert\" autocomplete=\"off\" required maxlength=\"4096\" aria-label=\"{art} für {name}\"{gesperrt}>\
<button type=\"submit\"{gesperrt}>Speichern</button></form></td><td>{loeschen}</td></tr>",
            name = e(z.def.name),
            id = e(z.def.quelle),
            art = e(z.def.art),
            klasse = z.status.klasse(),
            status = e(z.status.text()),
            geaendert = geaendert,
            von = e(&von),
        );
    }
    t.push_str(
        "</tbody></table></div>\n<p class=\"klein\">„nur Umgebung“ erkennt diese Oberfläche nur, wenn die \
Umgebungsvariable auch in ihrem eigenen Prozess gesetzt ist; sonst steht dort „nicht in Datenbank“.</p>",
    );
    seite("Zugänge", &t, None)
}

/// Rückfrage vor dem Widerruf.
pub fn widerruf_frage(z: &SchluesselZeile, csrf: &str) -> String {
    let t = format!(
        "<h1>Schlüssel {} widerrufen?</h1>\n<p>Werkzeug <strong>{}</strong>, Rechte {}. \
Der Widerruf gilt sofort und lässt sich nicht zurücknehmen.</p>\n\
<form method=\"post\" action=\"/schluessel/{}/widerrufen\">{}<button type=\"submit\" class=\"gefahr\">Widerrufen</button> \
<a href=\"/schluessel\">abbrechen</a></form>",
        z.info.id,
        e(&z.info.werkzeug),
        e(&z.info.rechte.join(", ")),
        z.info.id,
        csrf_feld(csrf),
    );
    seite("Widerruf", &t, None)
}

/// Kurze Meldung mit Rücklink (Erfolg oder Fehler).
pub fn meldung(titel: &str, text: &str, fehler: bool, zurueck: &str) -> String {
    let t = format!(
        "<h1>{}</h1>\n<p class=\"ergebnis {}\">{}</p>\n<p><a href=\"{}\">zurück</a></p>",
        e(titel),
        if fehler { "fehler" } else { "ok" },
        e(text),
        e(zurueck),
    );
    seite(titel, &t, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        assert_eq!(
            e("<script>alert(\"x\")</script> & 'y'"),
            "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;y&#39;"
        );
        assert_eq!(e("ä–ü"), "ä–ü");
    }

    #[test]
    fn meldung_escapt_alles() {
        let s = meldung("<t>", "<b>\"", true, "/\"x");
        assert!(!s.contains("<t>") && !s.contains("<b>") && !s.contains("/\"x"));
    }
}
