-- PHP2Shell (CVE-2026-109618 / CVE-2026-109619): OffSec indicator in PHP /
-- Apache error logs. Added to the YARA library (editable, can be disabled);
-- an existing rule with the same name is left untouched.
INSERT INTO yara_rules (name, description, content)
VALUES (
    'APHP_PHP2Shell_MemoryExhaustion_Unknown_Line0',
    'Indicateur PHP2Shell (CVE-2026-109618/109619) : épuisement mémoire PHP « in Unknown on line 0 » dans un error_log. Règle de tri : la corrélation avec un POST répondu 500 est faite par le moteur « Logs web ».',
    $yara$rule APHP_PHP2Shell_MemoryExhaustion_Unknown_Line0
{
    meta:
        description = "Indicateur OffSec PHP2Shell (CVE-2026-109618/109619) : epuisement memoire PHP 'in Unknown on line 0' dans un error_log Apache/PHP"
        author = "APHP DFIR"
        date = "2026-11-23"
        score = 60
    strings:
        $ind = /PHP Fatal error:\s+Allowed memory size of \d+ bytes exhausted \(tried to allocate \d+ bytes\) in Unknown on line 0/
    condition:
        $ind
}
$yara$
)
ON CONFLICT (name) DO NOTHING;
