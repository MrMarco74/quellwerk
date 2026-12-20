//! Kleiner XML-Scanner ohne Bibliothek: liefert Start-, End- und
//! Textereignisse der Reihe nach, ohne einen Baum aufzubauen (große Dateien
//! wie der CWE-Katalog bleiben so bei einem Durchlauf über den Text).
//!
//! Behandelt: Elemente mit Attributen (in `"` oder `'`), leere Elemente
//! (`<a/>` ergibt Start und Ende), Kommentare, Verarbeitungsanweisungen
//! (`<?xml …?>`), `<!DOCTYPE …>` (ohne eingebettete Deklarationen) und
//! CDATA (als Text, unverändert). Entitäten in Text und Attributen werden
//! einmal ersetzt ([`crate::entitaeten_ersetzen`]). Namensräume bleiben Teil
//! des Namens (`xhtml:p`). Wohlgeformtheit wird nur grob geprüft: ein
//! unvollständiges Konstrukt am Ende ist ein Fehler; ob Start und Ende
//! zusammenpassen, prüft der Aufrufer.

use crate::{Ergebnis, entitaeten_ersetzen, format};

/// Ein Ereignis des Scanners.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Ereignis<'a> {
    Start {
        name: &'a str,
        attribute: Vec<(&'a str, String)>,
    },
    Ende {
        name: &'a str,
    },
    /// Text zwischen Elementen (Entitäten ersetzt) oder CDATA.
    Text(String),
}

/// Scanner über einen XML-Text.
pub(crate) struct Scanner<'a> {
    rest: &'a str,
    /// Ende eines leeren Elements, das nach dem Start noch zu melden ist.
    offenes_ende: Option<&'a str>,
}

impl<'a> Scanner<'a> {
    pub(crate) fn neu(text: &'a str) -> Self {
        Self {
            rest: text,
            offenes_ende: None,
        }
    }

    /// Nächstes Ereignis; `None` am Ende des Textes.
    pub(crate) fn naechstes(&mut self) -> Option<Ergebnis<Ereignis<'a>>> {
        if let Some(name) = self.offenes_ende.take() {
            return Some(Ok(Ereignis::Ende { name }));
        }
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let Some(pos) = self.rest.find('<') else {
                let text = std::mem::take(&mut self.rest);
                return Some(Ok(Ereignis::Text(entitaeten_ersetzen(text))));
            };
            if pos > 0 {
                let text = &self.rest[..pos];
                self.rest = &self.rest[pos..];
                return Some(Ok(Ereignis::Text(entitaeten_ersetzen(text))));
            }
            let r = self.rest;
            if let Some(innen) = r.strip_prefix("<!--") {
                match innen.find("-->") {
                    Some(e) => self.rest = &innen[e + 3..],
                    None => return Some(Err(format("XML: Kommentar ohne Ende"))),
                }
                continue;
            }
            if let Some(innen) = r.strip_prefix("<![CDATA[") {
                return Some(match innen.find("]]>") {
                    Some(e) => {
                        self.rest = &innen[e + 3..];
                        Ok(Ereignis::Text(innen[..e].to_owned()))
                    }
                    None => Err(format("XML: CDATA ohne Ende")),
                });
            }
            if let Some(innen) = r.strip_prefix("<?") {
                match innen.find("?>") {
                    Some(e) => self.rest = &innen[e + 2..],
                    None => return Some(Err(format("XML: Verarbeitungsanweisung ohne Ende"))),
                }
                continue;
            }
            if let Some(innen) = r.strip_prefix("<!") {
                match innen.find('>') {
                    Some(e) => self.rest = &innen[e + 1..],
                    None => return Some(Err(format("XML: Deklaration ohne Ende"))),
                }
                continue;
            }
            if let Some(innen) = r.strip_prefix("</") {
                return Some(match innen.find('>') {
                    Some(e) => {
                        self.rest = &innen[e + 1..];
                        Ok(Ereignis::Ende {
                            name: innen[..e].trim(),
                        })
                    }
                    None => Err(format("XML: Endmarke ohne '>'")),
                });
            }
            return Some(self.starttag());
        }
    }

    /// Liest `<name attr="wert" …>` bzw. `…/>`; `self.rest` beginnt mit `<`.
    fn starttag(&mut self) -> Ergebnis<Ereignis<'a>> {
        let r = &self.rest[1..];
        let name_ende = r
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .ok_or_else(|| format("XML: Startmarke ohne Ende"))?;
        let name = &r[..name_ende];
        if name.is_empty() {
            return Err(format("XML: Startmarke ohne Namen"));
        }
        let mut rest = &r[name_ende..];
        let mut attribute = Vec::new();
        loop {
            rest = rest.trim_start();
            if let Some(n) = rest.strip_prefix("/>") {
                self.rest = n;
                self.offenes_ende = Some(name);
                return Ok(Ereignis::Start { name, attribute });
            }
            if let Some(n) = rest.strip_prefix('>') {
                self.rest = n;
                return Ok(Ereignis::Start { name, attribute });
            }
            let gleich = rest
                .find('=')
                .ok_or_else(|| format(format!("XML: Attribut ohne Wert in <{name}>")))?;
            let attr = rest[..gleich].trim();
            let nach = rest[gleich + 1..].trim_start();
            let quote = nach
                .chars()
                .next()
                .filter(|c| *c == '"' || *c == '\'')
                .ok_or_else(|| format(format!("XML: Attributwert ohne Anführung in <{name}>")))?;
            let wert_ab = &nach[1..];
            let ende = wert_ab
                .find(quote)
                .ok_or_else(|| format(format!("XML: Attributwert ohne Ende in <{name}>")))?;
            if attr.is_empty() || attr.contains(|c: char| c.is_whitespace() || c == '<' || c == '>')
            {
                return Err(format(format!("XML: Attribut ohne Namen in <{name}>")));
            }
            attribute.push((attr, entitaeten_ersetzen(&wert_ab[..ende])));
            rest = &wert_ab[ende + 1..];
        }
    }
}

/// Wert eines Attributs.
pub(crate) fn attribut<'b>(attribute: &'b [(&str, String)], name: &str) -> Option<&'b str> {
    attribute
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, w)| w.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alle(text: &str) -> Ergebnis<Vec<Ereignis<'_>>> {
        let mut s = Scanner::neu(text);
        let mut v = Vec::new();
        while let Some(e) = s.naechstes() {
            v.push(e?);
        }
        Ok(v)
    }

    #[test]
    fn elemente_attribute_text() {
        let v = alle(
            "<?xml version=\"1.0\"?><!-- k --><a x=\"1 &amp; 2\" y='z'>T&lt;<b/><![CDATA[<roh>]]></a>",
        )
        .unwrap();
        assert_eq!(
            v,
            [
                Ereignis::Start {
                    name: "a",
                    attribute: vec![("x", "1 & 2".into()), ("y", "z".into())]
                },
                Ereignis::Text("T<".into()),
                Ereignis::Start {
                    name: "b",
                    attribute: vec![]
                },
                Ereignis::Ende { name: "b" },
                Ereignis::Text("<roh>".into()),
                Ereignis::Ende { name: "a" },
            ]
        );
    }

    #[test]
    fn leeres_element_mit_attributen_und_namensraum() {
        let v = alle("<xhtml:br/><R CWE_ID=\"74\" View_ID=\"1000\" />").unwrap();
        assert_eq!(v.len(), 4);
        assert_eq!(
            v[2],
            Ereignis::Start {
                name: "R",
                attribute: vec![("CWE_ID", "74".into()), ("View_ID", "1000".into())]
            }
        );
        assert_eq!(v[1], Ereignis::Ende { name: "xhtml:br" });
    }

    #[test]
    fn unvollstaendig_ist_fehler() {
        for kaputt in [
            "<a",
            "<a x=\"1>",
            "<a x>",
            "<!-- offen",
            "<![CDATA[x",
            "</a",
            "<>",
            "<a x=1>",
            "<a x><b c=\"1\">",
        ] {
            assert!(alle(kaputt).is_err(), "{kaputt}");
        }
    }
}
