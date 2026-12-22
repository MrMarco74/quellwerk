-- Suchtabelle über alle Quellen (crates/speicher/src/quellen_suche.rs): eine
-- Zeile je Satz der Quellen mit einem Profil in crates/parser/src/suchfelder.rs
-- (Advisories, Vorfälle, Meldungen, Exploits, Regeln, Techniken), abgeleitet aus
-- der aktuellen Version in rohsatz/rohsatz_stand; ein Hintergrundjob zieht
-- neue Versionen nach. CVEs stehen in cve_suche.
--
-- Ändern sich die Profile, muss die Tabelle geleert werden (TRUNCATE in einer
-- Migration); der Job füllt sie neu.

CREATE TABLE quellen_suche (
    quelle_id    text NOT NULL REFERENCES quelle (id),
    schluessel   text NOT NULL,
    art          text NOT NULL,
    -- Erste Veröffentlichung; ohne Angabe 1970-01-01 und datiert = false.
    zeit         timestamptz NOT NULL,
    datiert      boolean NOT NULL,
    geaendert    timestamptz,
    titel        text NOT NULL,
    text         text NOT NULL,
    -- Hersteller, Produkte, Organisationen, Gruppen, Schlagwörter: je Zeile einer.
    namentext    text NOT NULL,
    -- Schlüssel, eigene Kennung und genannte CVEs, groß, je Zeile eine.
    kennungstext text NOT NULL,
    schwere      text CHECK (schwere IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    cvss         double precision CHECK (cvss >= 0 AND cvss <= 10),
    land         text,
    branche      text,
    gruppe       text,
    link         text,
    -- Zurückgezogen oder veraltet: nie in den Treffern.
    versteckt    boolean NOT NULL,
    -- version_von der übernommenen Version (rohsatz_stand.version_von).
    version_von  timestamptz NOT NULL,
    PRIMARY KEY (quelle_id, schluessel)
);

-- Teiltextsuche; der Ausdruck muss dem in quellen_suche.rs
-- (QUELLEN_SUCHAUSDRUCK) gleichen.
CREATE INDEX quellen_suche_text_idx ON quellen_suche
    USING gin ((titel || E'\n' || namentext || E'\n' || kennungstext || E'\n' || text) gin_trgm_ops);
CREATE INDEX quellen_suche_zeit_idx ON quellen_suche (zeit DESC, quelle_id DESC, schluessel DESC);

GRANT SELECT ON quellen_suche TO quellwerk_lesen;
GRANT INSERT, UPDATE, DELETE ON quellen_suche TO quellwerk_abruf;
