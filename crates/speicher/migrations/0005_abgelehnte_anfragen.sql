-- Abgelehnte Anforderungen (unbekannte Quelle, später fehlende Rechte) stehen
-- im Protokoll, nicht nur im Log: Ergebnis 'abgelehnt' mit Grund, ohne Intake.
--
-- Die angefragte Quelle muss dafür nicht in quelle stehen; der Fremdschlüssel
-- auf quelle entfällt. Angenommene Anforderungen prüft der Dienst selbst (nur
-- angemeldete Abrufer, deren Quellen beim Start angelegt werden).

ALTER TABLE intake_anfrage
    DROP CONSTRAINT intake_anfrage_quelle_id_fkey,
    DROP CONSTRAINT intake_anfrage_ergebnis_check,
    DROP CONSTRAINT intake_anfrage_intake_check,
    ADD COLUMN grund text,
    ADD CONSTRAINT intake_anfrage_ergebnis_check
        CHECK (ergebnis IN ('neu', 'angehaengt', 'frisch_genug', 'abgelehnt')),
    -- "frisch genug" und "abgelehnt" kommen ohne Intake aus, alle anderen nicht.
    ADD CONSTRAINT intake_anfrage_intake_check
        CHECK ((ergebnis IN ('frisch_genug', 'abgelehnt')) = (intake_id IS NULL)),
    -- Grund genau bei Ablehnung.
    ADD CONSTRAINT intake_anfrage_grund_check
        CHECK ((ergebnis = 'abgelehnt') = (grund IS NOT NULL));
