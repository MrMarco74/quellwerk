-- IOC-Suche (crates/speicher/src/ioc_suche.rs): eine Zeile je Satz der Quellen
-- in parser::ioc::QUELLEN (URLhaus, MalwareBazaar, ThreatFox, Feodo, OTX) mit
-- seinen Marken, abgeleitet aus der aktuellen Version in
-- rohsatz/rohsatz_stand; ein Hintergrundjob zieht neue Versionen nach. Alle
-- übrigen Angaben liest die Suche aus dem Rohsatz.
--
-- Ändern sich die Marken (crates/parser/src/ioc.rs), muss die Tabelle geleert
-- werden (TRUNCATE in einer Migration); der Job füllt sie neu.

CREATE TABLE ioc_suche (
    quelle_id    text NOT NULL REFERENCES quelle (id),
    schluessel   text NOT NULL,
    -- Aufnahme bei der Quelle; NULL ohne Angabe.
    zeit         timestamptz,
    -- Vorsatz und Wert, z. B. 'domain:evil.example'; leer bei Sätzen ohne
    -- lesbaren Indikator (sie gelten trotzdem als übernommen).
    marken       text[] NOT NULL,
    -- version_von der übernommenen Version (rohsatz_stand.version_von).
    version_von  timestamptz NOT NULL,
    PRIMARY KEY (quelle_id, schluessel)
);

-- fastupdate aus: die Suche soll keine lange Warteliste mitlesen.
CREATE INDEX ioc_suche_marken_idx ON ioc_suche USING gin (marken) WITH (fastupdate = off);

GRANT SELECT ON ioc_suche TO quellwerk_lesen;
GRANT INSERT, UPDATE, DELETE ON ioc_suche TO quellwerk_abruf;
