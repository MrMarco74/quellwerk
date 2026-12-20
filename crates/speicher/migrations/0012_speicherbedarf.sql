-- Speicherbedarf je Quelle: Momentaufnahme, die der Dienst periodisch misst
-- (crates/speicher/src/speicherbedarf.rs). Die Übersicht liest nur diese
-- Tabelle; die Messung selbst ist zu teuer für jeden Seitenaufruf.
--
-- datei_bytes: Größe der zstd-Dateien in der Rohablage auf der Platte.
-- db_bytes:    Anteil der Quelle an den Tabellen (komprimierte Chunks von
--              rohsatz, rohsatz_stand, rohdatei, objekt_quelle; bei EPSS
--              epss_aktuell/epss_stand), Indizes und TOAST anteilig.

CREATE TABLE quelle_speicher (
    quelle_id        text PRIMARY KEY REFERENCES quelle (id),
    datei_bytes      bigint NOT NULL CHECK (datei_bytes >= 0),
    dateien_fehlend  integer NOT NULL DEFAULT 0 CHECK (dateien_fehlend >= 0),
    db_bytes         bigint NOT NULL CHECK (db_bytes >= 0),
    gemessen_am      timestamptz NOT NULL
);

GRANT SELECT ON quelle_speicher TO quellwerk_lesen;
GRANT INSERT, UPDATE, DELETE ON quelle_speicher TO quellwerk_abruf;
