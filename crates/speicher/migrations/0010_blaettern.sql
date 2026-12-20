-- Blättern mit Cursor (Konsumenten-Umstellung, M0).
--
-- /aenderungen sortiert nach (abgerufen_von, schluessel) und blättert per
-- Zeilenvergleich; /liste nach (quellzeit, schluessel, abgerufen_von). Ohne
-- passende Indizes sortiert PostgreSQL bei großen Abrufen (NVD-Vollimport,
-- ~450.000 Versionen mit gleicher Abrufzeit) jede Seite neu.
-- Komprimierte Chunks (älter als 60 Tage) nutzen die Indizes nicht; dort
-- liegen nur alte Versionen.

CREATE INDEX rohsatz_abruf_idx ON rohsatz (quelle_id, abgerufen_von, schluessel);
CREATE INDEX rohsatz_quellzeit_reihe_idx ON rohsatz (quelle_id, quellzeit, schluessel, abgerufen_von)
    WHERE quellzeit IS NOT NULL;
