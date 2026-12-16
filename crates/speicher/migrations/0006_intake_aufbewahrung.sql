-- Aufbewahrung von Intakes und Anforderungsprotokoll (Aufräumjob im Dienst).
--
-- Beendete Intakes (fertig, fehlgeschlagen) werden nach intake_aufbewahrung_tage
-- gelöscht, Protokollzeilen nach anfrage_aufbewahrung_tage. Offene Intakes nie.
-- Ein Intake, auf den noch eine Protokollzeile verweist, bleibt, bis diese
-- gelöscht ist; die Prüfungen von intake_anfrage bleiben so unverändert.

GRANT DELETE ON intake, intake_anfrage TO quellwerk_abruf;

CREATE INDEX intake_beendet_idx ON intake (beendet_am)
    WHERE status IN ('fertig', 'fehlgeschlagen');
CREATE INDEX intake_anfrage_alter_idx ON intake_anfrage (angefragt_am);
CREATE INDEX intake_anfrage_intake_idx ON intake_anfrage (intake_id)
    WHERE intake_id IS NOT NULL;
