-- UAC collectors (ADR 0017).
ALTER TABLE collectors DROP CONSTRAINT IF EXISTS collectors_tool_check;
ALTER TABLE collectors ADD CONSTRAINT collectors_tool_check CHECK (tool IN ('velociraptor', 'orc', 'uac'));
