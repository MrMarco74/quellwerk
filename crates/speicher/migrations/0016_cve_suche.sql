-- Suchtabelle für CVEs (crates/speicher/src/cve_suche.rs): eine Zeile je
-- NVD-CVE in ihrer aktuellen Version, abgeleitet aus rohsatz/rohsatz_stand der
-- Quelle nvd; ein Hintergrundjob zieht neue Versionen nach. Eigene Tabelle,
-- weil eine Textsuche auf den komprimierten rohsatz-Chunks den ganzen
-- nvd-Bestand entpacken und auch in Verweisen und CPE-Listen treffen würde.
--
-- EPSS, KEV und Exploit-Quellen stehen bewusst nicht hier: sie ändern sich
-- unabhängig von NVD und werden bei der Abfrage dazugenommen.

-- Seit PostgreSQL 13 "trusted": der Eigentümer der Datenbank darf es anlegen.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE cve_suche (
    cve              text PRIMARY KEY,
    veroeffentlicht  timestamptz NOT NULL,
    geaendert        timestamptz,
    abgelehnt        boolean NOT NULL,
    beschreibung     text NOT NULL,
    -- Kleingeschrieben, ohne Unterstriche, aus CPE und den Angaben der CNA.
    hersteller       text[] NOT NULL,
    produkte         text[] NOT NULL,
    -- hersteller und produkte, eine Angabe je Zeile (für Suche und Rang).
    produkttext      text NOT NULL,
    cwe              text[] NOT NULL,
    -- CVSS nach derselben Rangfolge wie nvd_einstufung.
    cvss             double precision CHECK (cvss >= 0 AND cvss <= 10),
    stufe            text CHECK (stufe IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    cvss_herkunft    text CHECK (cvss_herkunft IN ('nvd', 'cna', 'adp')),
    -- version_von der übernommenen Version (rohsatz_stand.version_von).
    version_von      timestamptz NOT NULL
);

-- Teiltextsuche; der Ausdruck muss dem in cve_suche.rs (SUCHAUSDRUCK) gleichen.
CREATE INDEX cve_suche_text_idx ON cve_suche
    USING gin ((cve || E'\n' || produkttext || E'\n' || beschreibung) gin_trgm_ops);
CREATE INDEX cve_suche_zeit_idx ON cve_suche (veroeffentlicht DESC, cve DESC);

GRANT SELECT ON cve_suche TO quellwerk_lesen;
GRANT INSERT, UPDATE, DELETE ON cve_suche TO quellwerk_abruf;
