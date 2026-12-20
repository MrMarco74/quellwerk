-- EPSS (FIRST): nur der aktuelle Stand je CVE, keine Historie.
--
-- Rund 300.000 CVEs ändern täglich ihren Wert; eine rohsatz-Version je CVE und
-- Tag ist ausdrücklich nicht gewollt. Die Tagesdatei liegt wie jede Lieferung
-- in rohdatei (Aufbewahrung für EPSS 7 Tage, Konfiguration je Quelle); die
-- Werte stehen in epss_aktuell und werden je Abruf in einer Transaktion als
-- Ganzes ersetzt (DELETE + INSERT, kein TRUNCATE: Leser sehen bis zum Commit
-- den alten Stand). Kopfdaten der Datei stehen einmal in epss_stand.

CREATE TABLE epss_aktuell (
    cve       text PRIMARY KEY CHECK (cve ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    score     double precision NOT NULL CHECK (score >= 0 AND score <= 1),
    perzentil double precision NOT NULL CHECK (perzentil >= 0 AND perzentil <= 1)
);

-- Genau eine Zeile (einzig = true).
CREATE TABLE epss_stand (
    einzig          boolean PRIMARY KEY DEFAULT true CHECK (einzig),
    quelle_id       text NOT NULL REFERENCES quelle (id),
    modell_version  text NOT NULL,
    -- Tag der Werte (UTC-Datum von score_date) und score_date selbst.
    datum           date NOT NULL,
    veroeffentlicht timestamptz NOT NULL,
    anzahl          integer NOT NULL CHECK (anzahl >= 0),
    -- Gelieferte Datei (Herkunft); die Zeile bleibt, auch wenn die Datei nach
    -- der Aufbewahrung entfernt ist.
    rohdatei_id     bigint NOT NULL REFERENCES rohdatei (id),
    abgerufen_am    timestamptz NOT NULL
);

GRANT SELECT ON epss_aktuell, epss_stand TO quellwerk_lesen;
-- Ersetzen je Tag: DELETE + INSERT; Kopfzeile per Upsert.
GRANT INSERT, DELETE ON epss_aktuell TO quellwerk_abruf;
GRANT INSERT, UPDATE ON epss_stand TO quellwerk_abruf;
