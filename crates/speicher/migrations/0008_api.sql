-- API und Werkzeugschlüssel (S1-M6).
--
-- Der Dienst prüft Schlüssel, ohne die Hashes lesen zu dürfen: die Funktion
-- schluessel_pruefen läuft mit den Rechten des Tabelleneigentümers (SECURITY
-- DEFINER) und liefert zu einem Hash nur Werkzeug und Rechte eines gültigen
-- Schlüssels. werkzeug_schluessel selbst bleibt allein beim Eigentümer
-- (Verwaltung über quellwerk-admin).
--
-- quellwerk_dienst ist die Rolle des laufenden Dienstes (Anmelde-Rolle beim
-- Ausrollen per GRANT): Abruf und Bewertung, dazu Schlüsselprüfung. Bewertungen
-- schreibt der Dienst nach SET LOCAL ROLE quellwerk_bewerten, damit dieselbe
-- Transaktion keine Rohtabelle ändern kann.

DO $$
BEGIN
    CREATE ROLE quellwerk_dienst NOLOGIN;
EXCEPTION WHEN duplicate_object OR unique_violation THEN
    NULL;
END
$$;

GRANT quellwerk_abruf, quellwerk_bewerten TO quellwerk_dienst;

ALTER TABLE werkzeug_schluessel
    ADD CONSTRAINT werkzeug_schluessel_name_check CHECK (werkzeug ~ '^[a-z0-9_-]{1,64}$'),
    ADD CONSTRAINT werkzeug_schluessel_hash_check CHECK (length(schluessel_hash) = 32);

CREATE INDEX werkzeug_schluessel_werkzeug_idx ON werkzeug_schluessel (werkzeug);

-- Gültig: nicht widerrufen und (ohne Ablauf oder Ablauf in der Zukunft).
CREATE FUNCTION schluessel_pruefen(hash bytea)
RETURNS TABLE (werkzeug text, rechte text[])
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT w.werkzeug, w.rechte
      FROM public.werkzeug_schluessel w
     WHERE w.schluessel_hash = hash
       AND w.widerrufen_am IS NULL
       AND (w.gueltig_bis IS NULL OR w.gueltig_bis > now())
$$;

REVOKE ALL ON FUNCTION schluessel_pruefen(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION schluessel_pruefen(bytea) TO quellwerk_dienst;

-- Objekt über alle Quellen: Suche nach dem Schlüssel allein (CVE-ID u. a.).
CREATE INDEX rohsatz_stand_schluessel_idx ON rohsatz_stand (schluessel);

-- Der Dienst prüft beim Start, ob alle Migrationen eingespielt sind
-- (eingespielt wird mit quellwerk-admin migrieren als Eigentümer).
GRANT SELECT ON _sqlx_migrations TO quellwerk_lesen;
