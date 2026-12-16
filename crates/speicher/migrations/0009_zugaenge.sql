-- Zugangsdaten der Quellen (Token, API-Schlüssel), verschlüsselt (AEAD).
--
-- Der Klartext steht nie in der Datenbank: chiffrat ist ChaCha20-Poly1305 mit
-- zufälliger 12-Byte-Nonce, die Quellkennung ist als zusätzliche Daten (AAD)
-- gebunden. Der Hauptschlüssel liegt nur in der Umgebung (QUELLWERK_ZUGANGSSCHLUESSEL)
-- von Dienst und quellwerk-admin, nie in der Datenbank.
--
-- Verwaltung (setzen, löschen) braucht den Tabelleneigentümer (quellwerk-admin).
-- Der Dienst liest beim Start; deshalb bekommt allein quellwerk_dienst SELECT,
-- nicht quellwerk_lesen/_bewerten/_abruf.

CREATE TABLE quellzugang (
    quelle       text PRIMARY KEY CHECK (quelle ~ '^[a-z0-9_]{1,64}$'),
    nonce        bytea NOT NULL CHECK (length(nonce) = 12),
    chiffrat     bytea NOT NULL CHECK (length(chiffrat) >= 17),
    geaendert_am timestamptz NOT NULL DEFAULT now(),
    geaendert_von text
);

GRANT SELECT ON quellzugang TO quellwerk_dienst;
