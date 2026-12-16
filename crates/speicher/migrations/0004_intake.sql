-- Intake auf Anforderung (S1-M3). Die Tabellen intake und intake_anfrage stehen
-- seit 0001; hier kommen Auslöser, Abrufzeit des Ergebnisses, Prüfungen und
-- Indizes dazu.
--
-- Geplante Läufe des Schedulers sind ebenfalls Intakes (ausloeser 'planer'),
-- damit Anforderungen sich an sie anhängen können und das Höchstalter je Quelle
-- und Parametersatz aus intake ablesbar ist.

ALTER TABLE intake
    ADD COLUMN ausloeser text NOT NULL DEFAULT 'anforderung'
        CHECK (ausloeser IN ('anforderung', 'planer')),
    -- Abrufzeit des Ergebnisses (= abgerufen_von der geschriebenen Rohsätze).
    ADD COLUMN abgerufen_am timestamptz,
    ADD CONSTRAINT intake_fertig_mit_abrufzeit
        CHECK (status <> 'fertig' OR abgerufen_am IS NOT NULL);

ALTER TABLE intake_anfrage
    ADD CONSTRAINT intake_anfrage_ergebnis_check
        CHECK (ergebnis IN ('neu', 'angehaengt', 'frisch_genug')),
    -- Nur "frisch genug" kommt ohne Intake aus.
    ADD CONSTRAINT intake_anfrage_intake_check
        CHECK ((ergebnis = 'frisch_genug') = (intake_id IS NULL));

-- Höchstalter: letzter erfolgreicher Intake je Quelle und Parametersatz.
CREATE INDEX intake_erfolg_idx ON intake (quelle_id, parametersatz, abgerufen_am DESC)
    WHERE status = 'fertig';

CREATE INDEX intake_anfrage_zeit_idx ON intake_anfrage (quelle_id, angefragt_am DESC);
