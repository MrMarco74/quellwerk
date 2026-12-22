//! Ländernamen (deutsch oder englisch) und ISO-3166-Kürzel auf das Kürzel
//! mit zwei Buchstaben bringen, für die Suche über alle Quellen.

/// Kürzel, dann die Schreibweisen (klein), die in den Quellen vorkommen.
const LAENDER: &[(&str, &[&str])] = &[
    (
        "AE",
        &[
            "vereinigte arabische emirate",
            "united arab emirates",
            "vae",
            "uae",
        ],
    ),
    ("AR", &["argentinien", "argentina"]),
    ("AT", &["österreich", "austria"]),
    ("AU", &["australien", "australia"]),
    ("BD", &["bangladesch", "bangladesh"]),
    ("BE", &["belgien", "belgium"]),
    ("BG", &["bulgarien", "bulgaria"]),
    ("BO", &["bolivien", "bolivia"]),
    ("BR", &["brasilien", "brazil"]),
    ("BY", &["belarus", "weißrussland"]),
    ("CA", &["kanada", "canada"]),
    ("CH", &["schweiz", "switzerland"]),
    ("CL", &["chile"]),
    ("CN", &["china"]),
    ("CO", &["kolumbien", "colombia"]),
    ("CR", &["costa rica"]),
    ("CU", &["kuba", "cuba"]),
    ("CY", &["zypern", "cyprus"]),
    ("CZ", &["tschechien", "czechia", "czech republic"]),
    ("DE", &["deutschland", "germany"]),
    ("DK", &["dänemark", "denmark"]),
    ("DO", &["dominikanische republik", "dominican republic"]),
    ("DZ", &["algerien", "algeria"]),
    ("EC", &["ecuador"]),
    ("EE", &["estland", "estonia"]),
    ("EG", &["ägypten", "egypt"]),
    ("ES", &["spanien", "spain"]),
    ("FI", &["finnland", "finland"]),
    ("FR", &["frankreich", "france"]),
    (
        "GB",
        &[
            "großbritannien",
            "vereinigtes königreich",
            "united kingdom",
            "uk",
            "england",
        ],
    ),
    ("GE", &["georgien", "georgia"]),
    ("GR", &["griechenland", "greece"]),
    ("HK", &["hongkong", "hong kong"]),
    ("HR", &["kroatien", "croatia"]),
    ("HU", &["ungarn", "hungary"]),
    ("ID", &["indonesien", "indonesia"]),
    ("IE", &["irland", "ireland"]),
    ("IL", &["israel"]),
    ("IN", &["indien", "india"]),
    ("IR", &["iran"]),
    ("IS", &["island", "iceland"]),
    ("IT", &["italien", "italy"]),
    ("JM", &["jamaika", "jamaica"]),
    ("JP", &["japan"]),
    ("KE", &["kenia", "kenya"]),
    ("KR", &["südkorea", "south korea", "korea, republic of"]),
    ("KW", &["kuwait"]),
    ("KZ", &["kasachstan", "kazakhstan"]),
    ("LI", &["liechtenstein"]),
    ("LT", &["litauen", "lithuania"]),
    ("LU", &["luxemburg", "luxembourg"]),
    ("LV", &["lettland", "latvia"]),
    ("MA", &["marokko", "morocco"]),
    ("MD", &["moldau", "moldova"]),
    ("MT", &["malta"]),
    ("MX", &["mexiko", "mexico"]),
    ("MY", &["malaysia"]),
    ("NA", &["namibia"]),
    ("NG", &["nigeria"]),
    ("NL", &["niederlande", "netherlands"]),
    ("NO", &["norwegen", "norway"]),
    ("NZ", &["neuseeland", "new zealand"]),
    ("PE", &["peru"]),
    ("PH", &["philippinen", "philippines"]),
    ("PK", &["pakistan"]),
    ("PL", &["polen", "poland"]),
    ("PT", &["portugal"]),
    ("RO", &["rumänien", "romania"]),
    ("RS", &["serbien", "serbia"]),
    ("RU", &["russland", "russia", "russian federation"]),
    ("SA", &["saudi-arabien", "saudi arabia"]),
    ("SE", &["schweden", "sweden"]),
    ("SG", &["singapur", "singapore"]),
    ("SI", &["slowenien", "slovenia"]),
    ("SK", &["slowakei", "slovakia"]),
    ("TH", &["thailand"]),
    ("TN", &["tunesien", "tunisia"]),
    ("TR", &["türkei", "turkey", "türkiye"]),
    ("TW", &["taiwan"]),
    ("UA", &["ukraine"]),
    (
        "US",
        &[
            "usa",
            "vereinigte staaten",
            "united states",
            "united states of america",
        ],
    ),
    ("VN", &["vietnam", "viet nam"]),
    ("ZA", &["südafrika", "south africa"]),
];

/// `Deutschland`, `Germany` oder `de` → `DE`. Unbekannte Namen: `None`;
/// unbekannte Kürzel aus zwei Buchstaben bleiben, wie sie sind.
pub fn iso_kuerzel(land: &str) -> Option<String> {
    let l = land.trim().to_lowercase();
    if let Some((k, _)) = LAENDER
        .iter()
        .find(|(_, namen)| namen.contains(&l.as_str()))
    {
        return Some((*k).to_owned());
    }
    (l.len() == 2 && l.bytes().all(|b| b.is_ascii_alphabetic())).then(|| l.to_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namen_und_kuerzel() {
        for (ein, aus) in [
            ("Deutschland", Some("DE")),
            ("germany", Some("DE")),
            (" de ", Some("DE")),
            ("ÖSTERREICH", Some("AT")),
            ("uk", Some("GB")),
            ("BB", Some("BB")),
            ("Atlantis", None),
            ("", None),
            ("d1", None),
        ] {
            assert_eq!(iso_kuerzel(ein).as_deref(), aus, "{ein}");
        }
    }
}
