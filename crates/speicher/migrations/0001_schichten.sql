-- quellwerk: drei Schichten (Entwurf §5) und Zwei-Zeiten-Historie (§11).
--
-- Rohschicht: quelle, rohdatei, rohsatz (Hypertable, nur anhängend), rohsatz_stand
-- Zusammengeführte Sicht: objekt, objekt_quelle
-- Bewertungsschicht: bewertung (nur anhängend)
-- Betrieb: intake, intake_anfrage, werkzeug_schluessel, frische

CREATE EXTENSION IF NOT EXISTS timescaledb;

-- Quellen ------------------------------------------------------------------

CREATE TABLE quelle (
    id                  text PRIMARY KEY CHECK (id ~ '^[a-z0-9_]+$'),
    name                text NOT NULL,
    anbieter            text NOT NULL,
    -- Quellstufe A–D; NULL = keine Stufe (z. B. EPSS).
    stufe               char(1) CHECK (stufe IN ('A', 'B', 'C', 'D')),
    -- Standard: nur interne Nutzung durch die eigenen Werkzeuge (§11).
    nutzungsbedingungen text NOT NULL DEFAULT 'intern',
    mandant             text NOT NULL DEFAULT 'homelab',
    angelegt_am         timestamptz NOT NULL DEFAULT now()
);

-- Rohschicht (a): gelieferte Dateien ----------------------------------------
-- Die Datei selbst liegt zstd-komprimiert unter /var/lib/quellwerk/roh/<sha256>.zst
-- (S1-M2), hier nur die Metadaten. Dedupliziert über die Prüfsumme.

CREATE TABLE rohdatei (
    id                   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sha256               bytea NOT NULL UNIQUE CHECK (length(sha256) = 32),
    groesse              bigint NOT NULL CHECK (groesse >= 0),
    quelle_id            text NOT NULL REFERENCES quelle (id),
    herkunft_url         text NOT NULL,
    parametersatz        jsonb NOT NULL DEFAULT '{}'::jsonb,
    dateipfad            text NOT NULL,
    erstmals_abgerufen   timestamptz NOT NULL,
    zuletzt_abgerufen    timestamptz NOT NULL,
    mandant              text NOT NULL DEFAULT 'homelab',
    CHECK (zuletzt_abgerufen >= erstmals_abgerufen)
);

CREATE INDEX rohdatei_quelle_idx ON rohdatei (quelle_id, zuletzt_abgerufen DESC);

-- Rohschicht (b): Datensätze, eine Zeile je inhaltlicher Änderung -----------
-- Nur anhängend: eine Version wird nach dem Schreiben nie mehr geändert, damit
-- komprimierte Chunks unangetastet bleiben. Gültig ist eine Version ab
-- abgerufen_von bis zum abgerufen_von der nächsten Version desselben Schlüssels;
-- für die jüngste Version steht das Ende der Beobachtung in rohsatz_stand.

CREATE TABLE rohsatz (
    quelle_id      text NOT NULL REFERENCES quelle (id),
    schluessel     text NOT NULL,
    -- Abrufzeit bei quellwerk, ab der dieser Inhalt galt (Zeitachse 1).
    abgerufen_von  timestamptz NOT NULL,
    -- Zeit laut Quelle, z. B. KEV dateAdded (Zeitachse 2); NULL wenn unbekannt.
    quellzeit      timestamptz,
    inhalt         jsonb NOT NULL,
    -- sha256 des normalisierten Inhalts (sortierte Schlüssel, kompaktes JSON).
    pruefsumme     bytea NOT NULL CHECK (length(pruefsumme) = 32),
    rohdatei_id    bigint REFERENCES rohdatei (id),
    mandant        text NOT NULL DEFAULT 'homelab',
    PRIMARY KEY (quelle_id, schluessel, abgerufen_von)
);

SELECT create_hypertable('rohsatz', by_range('abgerufen_von', INTERVAL '30 days'));

CREATE INDEX rohsatz_quellzeit_idx ON rohsatz (quelle_id, schluessel, quellzeit);

ALTER TABLE rohsatz SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'quelle_id',
    timescaledb.compress_orderby = 'schluessel, abgerufen_von DESC'
);

SELECT add_compression_policy('rohsatz', INTERVAL '60 days');

-- Aktueller Stand je Schlüssel: Grundlage der Schreibregel "nur Änderungen".
-- Kleine, normale Tabelle; hier wird bei jedem Abruf zuletzt_gesehen fortgeschrieben.
CREATE TABLE rohsatz_stand (
    quelle_id         text NOT NULL REFERENCES quelle (id),
    schluessel        text NOT NULL,
    pruefsumme        bytea NOT NULL CHECK (length(pruefsumme) = 32),
    -- abgerufen_von der jüngsten Version in rohsatz.
    version_von       timestamptz NOT NULL,
    erstmals_gesehen  timestamptz NOT NULL,
    zuletzt_gesehen   timestamptz NOT NULL,
    PRIMARY KEY (quelle_id, schluessel),
    CHECK (erstmals_gesehen <= version_von AND version_von <= zuletzt_gesehen)
);

-- Zusammengeführte Sicht ----------------------------------------------------
-- Zusammengeführt wird nur über eindeutige Schlüssel (§11): CVE-ID, normalisierte
-- Domain, IP, Paket mit Ökosystem. Kein Urteil, welcher Wert stimmt.

CREATE TABLE objekt (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    art              text NOT NULL CHECK (art IN ('cve', 'domain', 'ip', 'paket')),
    -- normalisiert, z. B. CVE-2026-0001, example.org, 192.0.2.1, pypi:requests
    schluessel       text NOT NULL,
    -- Widerspruchsmarke: welche Felder sich zwischen Quellen widersprechen.
    widerspruch      jsonb,
    widerspruch_seit timestamptz,
    angelegt_am      timestamptz NOT NULL DEFAULT now(),
    mandant          text NOT NULL DEFAULT 'homelab',
    UNIQUE (art, schluessel)
);

-- Verknüpfung Objekt <-> Datensatz einer Quelle. Zeigt auf rohsatz_stand (keine
-- Fremdschlüssel in eine Hypertable); die Historie liefert rohsatz.
CREATE TABLE objekt_quelle (
    objekt_id      bigint NOT NULL REFERENCES objekt (id),
    quelle_id      text NOT NULL,
    schluessel     text NOT NULL,
    verknuepft_am  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (objekt_id, quelle_id, schluessel),
    FOREIGN KEY (quelle_id, schluessel) REFERENCES rohsatz_stand (quelle_id, schluessel)
);

CREATE INDEX objekt_quelle_satz_idx ON objekt_quelle (quelle_id, schluessel);

-- Bewertungsschicht ---------------------------------------------------------
-- Nur anhängend: keine Rolle bekommt UPDATE oder DELETE (siehe 0002_rollen.sql).

CREATE TABLE bewertung (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    werkzeug         text NOT NULL,
    -- Gegenstand: ein Objekt oder etwas anderes (z. B. art 'cyberlage_woche').
    gegenstand_art   text NOT NULL,
    gegenstand       text NOT NULL,
    objekt_id        bigint REFERENCES objekt (id),
    -- Art der Bewertung, z. B. 'ssvc', 'konfidenz', 'plausibilitaet'.
    art              text NOT NULL,
    inhalt           jsonb NOT NULL,
    -- Bei KI: verwendetes Modell und Judge-Modell.
    modell           text,
    judge_modell     text,
    zeitpunkt        timestamptz NOT NULL DEFAULT now(),
    -- Liste der Quellstände: [{"quelle": ..., "schluessel": ..., "abgerufen_von": ...}]
    grundlage        jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(grundlage) = 'array'),
    mandant          text NOT NULL DEFAULT 'homelab'
);

CREATE INDEX bewertung_gegenstand_idx ON bewertung (gegenstand_art, gegenstand, zeitpunkt DESC);

-- Betrieb -------------------------------------------------------------------

-- Ein Intake je (Quelle, Parametersatz) und Lauf; Anforderungen hängen sich an (S1-M3).
CREATE TABLE intake (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    quelle_id      text NOT NULL REFERENCES quelle (id),
    parametersatz  jsonb NOT NULL DEFAULT '{}'::jsonb,
    status         text NOT NULL DEFAULT 'wartet'
                   CHECK (status IN ('wartet', 'laeuft', 'fertig', 'fehlgeschlagen')),
    fruehestens    timestamptz,
    angelegt_am    timestamptz NOT NULL DEFAULT now(),
    gestartet_am   timestamptz,
    beendet_am     timestamptz,
    fehler         text
);

-- Höchstens ein offener Intake je Quelle und Parametersatz.
CREATE UNIQUE INDEX intake_offen_idx ON intake (quelle_id, parametersatz)
    WHERE status IN ('wartet', 'laeuft');

-- Jede Anforderung mit Werkzeug und Zeitpunkt protokolliert.
CREATE TABLE intake_anfrage (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    intake_id     bigint REFERENCES intake (id),
    werkzeug      text NOT NULL,
    quelle_id     text NOT NULL REFERENCES quelle (id),
    parametersatz jsonb NOT NULL DEFAULT '{}'::jsonb,
    hoechstalter  interval,
    angefragt_am  timestamptz NOT NULL DEFAULT now(),
    -- z. B. 'angehaengt', 'neu', 'frisch_genug'
    ergebnis      text NOT NULL
);

-- API-Schlüssel je Werkzeug; gespeichert wird nur der Hash.
CREATE TABLE werkzeug_schluessel (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    werkzeug         text NOT NULL,
    schluessel_hash  bytea NOT NULL UNIQUE,
    rechte           text[] NOT NULL
                     CHECK (rechte <@ ARRAY['lesen', 'bewerten', 'intake']::text[]
                            AND cardinality(rechte) > 0),
    angelegt_am      timestamptz NOT NULL DEFAULT now(),
    gueltig_bis      timestamptz,
    widerrufen_am    timestamptz
);

-- Frische je Quelle (S1-M2 füllt sie).
CREATE TABLE frische (
    quelle_id        text PRIMARY KEY REFERENCES quelle (id),
    letzter_versuch  timestamptz,
    letzter_erfolg   timestamptz,
    letzter_fehler   timestamptz,
    fehlertext       text,
    fehler_in_folge  integer NOT NULL DEFAULT 0
);
