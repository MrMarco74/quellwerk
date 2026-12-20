-- Einordnung der Nutzung je Quelle (offen, kommerziell, grauzone) aus der
-- Konfiguration, damit jede Herkunft in API und MCP sie mitliefert.
ALTER TABLE quelle ADD COLUMN nutzung text
    CHECK (nutzung IN ('offen', 'kommerziell', 'grauzone'));
