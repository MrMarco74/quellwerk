-- Datenbankrollen (ohne Login). Anmelde-Rollen des Dienstes werden beim
-- Ausrollen angelegt und bekommen eine dieser Rollen per GRANT.
--
--   quellwerk_lesen    : liest alle Schichten (ohne Schlüssel-Hashes)
--   quellwerk_bewerten : wie lesen, dazu nur INSERT in bewertung
--   quellwerk_abruf    : schreibt Rohschicht, zusammengeführte Sicht, Intake, Frische
--
-- Keine Rolle darf bewertung ändern oder löschen; quellwerk_bewerten hat auf den
-- Rohtabellen kein INSERT, UPDATE oder DELETE. werkzeug_schluessel gehört allein
-- dem Eigentümer der Tabellen (Verwaltung über quellwerk-admin).
--
-- Rollen gelten clusterweit; parallele Migrationen (Tests) dürfen sich nicht stören.

DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['quellwerk_lesen', 'quellwerk_bewerten', 'quellwerk_abruf'] LOOP
        BEGIN
            EXECUTE format('CREATE ROLE %I NOLOGIN', r);
        EXCEPTION WHEN duplicate_object OR unique_violation THEN
            NULL;
        END;
    END LOOP;
END
$$;

-- lesen
GRANT SELECT ON quelle, rohdatei, rohsatz, rohsatz_stand, objekt, objekt_quelle,
                bewertung, intake, intake_anfrage, frische
    TO quellwerk_lesen;

-- bewerten = lesen + bewertung anhängen
GRANT quellwerk_lesen TO quellwerk_bewerten;
GRANT INSERT ON bewertung TO quellwerk_bewerten;

-- abruf = lesen + Roh-/Sicht-/Betriebstabellen schreiben
GRANT quellwerk_lesen TO quellwerk_abruf;
GRANT INSERT, UPDATE ON quelle, rohdatei, rohsatz_stand, objekt, intake, frische
    TO quellwerk_abruf;
-- rohsatz nur anhängen; rohdatei-Aufräumjob (90 Tage) braucht DELETE.
GRANT INSERT ON rohsatz, objekt_quelle, intake_anfrage TO quellwerk_abruf;
GRANT DELETE ON rohdatei TO quellwerk_abruf;
