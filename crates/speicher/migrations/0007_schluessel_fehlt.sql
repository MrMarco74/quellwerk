-- Schlüssel, die eine Quelle (noch) nicht kennt, z. B. CVE.org antwortet 404
-- auf eine KEV-CVE. Ohne Merkliste fragte der Folgeabruf solche Schlüssel bei
-- jedem Lauf erneut ab. Wiederholt wird mit Rückoff (Tage nach dem n-ten
-- Fehlschlag: 1, 3, 7, danach wöchentlich; Werte im Code, speicher::FEHLT_RUECKOFF_TAGE).
-- Eine Zeile gilt nur, solange die Quelle keinen Datensatz zum Schlüssel hat;
-- ist er später gefunden, räumt der Folgeabruf sie weg.

CREATE TABLE schluessel_fehlt (
    quelle_id          text NOT NULL REFERENCES quelle (id),
    schluessel         text NOT NULL,
    erstmals           timestamptz NOT NULL,
    zuletzt            timestamptz NOT NULL,
    anzahl             integer NOT NULL CHECK (anzahl > 0),
    naechster_versuch  timestamptz NOT NULL,
    PRIMARY KEY (quelle_id, schluessel)
);

GRANT SELECT ON schluessel_fehlt TO quellwerk_lesen;
GRANT INSERT, UPDATE, DELETE ON schluessel_fehlt TO quellwerk_abruf;
