-- IOC types: machine names and registry keys.
ALTER TABLE iocs DROP CONSTRAINT IF EXISTS iocs_type_check;
ALTER TABLE iocs ADD CONSTRAINT iocs_type_check
    CHECK (type IN ('ip', 'domain', 'hostname', 'url', 'hash', 'filename', 'path', 'registry', 'user', 'string'));
