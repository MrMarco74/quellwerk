-- Recht intake_web: Intake auf Quellen, die beliebige Webadressen abrufen
-- (advisory_seite). Bestehende Schlüssel bekommen es nicht automatisch.
ALTER TABLE werkzeug_schluessel DROP CONSTRAINT werkzeug_schluessel_rechte_check;
ALTER TABLE werkzeug_schluessel ADD CONSTRAINT werkzeug_schluessel_rechte_check
    CHECK (rechte <@ ARRAY['lesen', 'bewerten', 'intake', 'intake_web']::text[]
           AND cardinality(rechte) > 0);
