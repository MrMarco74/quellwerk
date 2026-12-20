-- Einstufung jeder NVD-CVE in ihrer aktuellen Version, für die Wochenzählung
-- (crates/speicher/src/nvd_wochen.rs). Abgeleitet aus rohsatz/rohsatz_stand der
-- Quelle nvd; ein Hintergrundjob zieht neue Versionen nach. Eigene Tabelle,
-- weil "CVEs veröffentlicht in Woche X" auf den komprimierten rohsatz-Chunks
-- (orderby schluessel, keine quellzeit-Grenzen) den ganzen nvd-Bestand
-- entpacken würde.
--
-- stufe/herkunft: Schwere nach der Regel von cyberlage/cve_wochen.py
-- (NVD vor CNA vor CISA-ADP, je Quelle CVSS 3.1 vor 3.0 vor 4.0, NONE zählt
-- als LOW); NULL = ohne Einstufung.

CREATE TABLE nvd_einstufung (
    cve              text PRIMARY KEY,
    veroeffentlicht  timestamptz NOT NULL,
    stufe            text CHECK (stufe IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    herkunft         text CHECK (herkunft IN ('nvd', 'cna', 'adp')),
    abgelehnt        boolean NOT NULL,
    -- version_von der eingestuften Version (rohsatz_stand.version_von).
    version_von      timestamptz NOT NULL,
    CHECK ((stufe IS NULL) = (herkunft IS NULL))
);

CREATE INDEX nvd_einstufung_zeit_idx ON nvd_einstufung (veroeffentlicht);

GRANT SELECT ON nvd_einstufung TO quellwerk_lesen;
GRANT INSERT, UPDATE, DELETE ON nvd_einstufung TO quellwerk_abruf;
