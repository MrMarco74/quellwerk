-- Rohablage (S1-M2): Aufbewahrung 90 Tage, danach eine Datei je Woche (§11a).
--
-- rohsatz.rohdatei_id verweist auf rohdatei, und rohsatz ist nur anhängend und
-- komprimiert. Der Aufräumjob löscht deshalb nur die Datei im Dateisystem und
-- markiert die Zeile; die Herkunft (Prüfsumme, URL, Zeiten) bleibt erhalten.
-- Kommt derselbe Inhalt später wieder, wird die Datei neu geschrieben und die
-- Marke gelöscht.

ALTER TABLE rohdatei ADD COLUMN datei_entfernt_am timestamptz;

-- dateipfad ist relativ zur konfigurierten Ablage: <sha256>.zst
COMMENT ON COLUMN rohdatei.dateipfad IS 'relativ zur Rohablage, <sha256 hex>.zst';

CREATE INDEX rohdatei_aufraeumen_idx ON rohdatei (zuletzt_abgerufen)
    WHERE datei_entfernt_am IS NULL;
