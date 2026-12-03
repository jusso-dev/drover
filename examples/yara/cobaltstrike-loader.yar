/*
   Example YARA rule for mapping malware telemetry & hashes into Microsoft Sentinel
*/
rule Suspicious_CobaltStrike_Loader : cobaltstrike loader T1055
{
    meta:
        description = "Detects Cobalt Strike beacon staging strings and known loader hash"
        author = "Drover Community"
        severity = "High"
        tactics = "Execution, DefenseEvasion, CommandAndControl"
        mitre_attack = "T1055, T1071"
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    strings:
        $s1 = "ReflectiveLoader" ascii wide nocase
        $s2 = "%s as %s\\%s: %d" ascii
        $s3 = /beacon\.(dll|exe)/i
        $hex_mz = { 4D 5A 90 00 03 00 }

    condition:
        2 of ($s*)
}
