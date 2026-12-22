-- Suche nach Produkt und Version (crates/speicher/src/cve_betroffen.rs): eine
-- Zeile je CVE, Quelle (nvd: CPE-Bereiche, cna: affected), Hersteller und
-- Produkt mit den Versionsregeln (parser::versionen) als JSON, abgeleitet aus
-- der aktuellen Version der Quelle nvd; ein Hintergrundjob zieht nach.
-- Verglichen wird in Rust, SQL findet nur die CVEs eines Produkts.
--
-- Ändern sich Regeln oder Namen, müssen beide Tabellen geleert werden
-- (TRUNCATE in einer Migration); der Job füllt sie neu.

CREATE TABLE cve_betroffen (
    cve         text NOT NULL,
    quelle      text NOT NULL CHECK (quelle IN ('nvd', 'cna')),
    -- Kleingeschrieben, ohne Unterstriche; leer ohne Angabe.
    hersteller  text NOT NULL,
    -- Produktname und seine anderen Schreibweisen.
    namen       text[] NOT NULL,
    angaben     jsonb NOT NULL
);

CREATE INDEX cve_betroffen_cve_idx ON cve_betroffen (cve);
CREATE INDEX cve_betroffen_namen_idx ON cve_betroffen USING gin (namen) WITH (fastupdate = off);

-- Übernommene Version je CVE, auch für CVEs ohne jede Produktangabe.
CREATE TABLE cve_betroffen_stand (
    cve          text PRIMARY KEY,
    version_von  timestamptz NOT NULL
);

GRANT SELECT ON cve_betroffen, cve_betroffen_stand TO quellwerk_lesen;
GRANT INSERT, UPDATE, DELETE ON cve_betroffen, cve_betroffen_stand TO quellwerk_abruf;
