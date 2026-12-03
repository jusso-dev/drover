using System.Text.RegularExpressions;

namespace Drover.Core.Validation;

/// <summary>
/// Offline MITRE ATT&CK tactic-to-technique validator aligned with Microsoft Sentinel's supported Enterprise ATT&CK matrix.
/// Flags unsupported / out-of-range techniques (e.g., T1699) and tactic-technique mismatches before ARM deployment.
/// </summary>
public static partial class MitreAttackMatrix
{
    // Key Sentinel-supported Enterprise ATT&CK technique -> allowed Sentinel tactic(s) mapping
    // Covers commonly used ATT&CK Enterprise techniques; techniques outside Sentinel's supported ID range (> T1665) are explicitly rejected.
    private const int MaxSentinelSupportedTechniqueId = 1665;
    private const int MinSentinelSupportedTechniqueId = 1001;

    private static readonly Dictionary<string, string[]> KnownTechniqueTactics = new(StringComparer.OrdinalIgnoreCase)
    {
        ["T1003"] = ["CredentialAccess"],
        ["T1005"] = ["Collection"],
        ["T1021"] = ["LateralMovement"],
        ["T1027"] = ["DefenseEvasion"],
        ["T1036"] = ["DefenseEvasion"],
        ["T1041"] = ["Exfiltration"],
        ["T1046"] = ["Discovery"],
        ["T1047"] = ["Execution"],
        ["T1048"] = ["Exfiltration"],
        ["T1053"] = ["Execution", "Persistence", "PrivilegeEscalation"],
        ["T1055"] = ["DefenseEvasion", "PrivilegeEscalation"],
        ["T1059"] = ["Execution"],
        ["T1068"] = ["PrivilegeEscalation"],
        ["T1070"] = ["DefenseEvasion"],
        ["T1071"] = ["CommandAndControl"],
        ["T1078"] = ["DefenseEvasion", "Persistence", "PrivilegeEscalation", "InitialAccess"],
        ["T1082"] = ["Discovery"],
        ["T1087"] = ["Discovery"],
        ["T1090"] = ["CommandAndControl"],
        ["T1098"] = ["Persistence", "PrivilegeEscalation"],
        ["T1105"] = ["CommandAndControl"],
        ["T1110"] = ["CredentialAccess"],
        ["T1136"] = ["Persistence"],
        ["T1140"] = ["DefenseEvasion"],
        ["T1190"] = ["InitialAccess"],
        ["T1204"] = ["Execution"],
        ["T1213"] = ["Collection"],
        ["T1218"] = ["DefenseEvasion"],
        ["T1219"] = ["CommandAndControl"],
        ["T1486"] = ["Impact"],
        ["T1490"] = ["Impact"],
        ["T1505"] = ["Persistence"],
        ["T1543"] = ["Persistence", "PrivilegeEscalation"],
        ["T1546"] = ["Persistence", "PrivilegeEscalation"],
        ["T1547"] = ["Persistence", "PrivilegeEscalation"],
        ["T1550"] = ["DefenseEvasion", "LateralMovement"],
        ["T1552"] = ["CredentialAccess"],
        ["T1558"] = ["CredentialAccess"],
        ["T1562"] = ["DefenseEvasion"],
        ["T1566"] = ["InitialAccess"],
        ["T1567"] = ["Exfiltration"],
        ["T1569"] = ["Execution"],
        ["T1572"] = ["CommandAndControl"],
        ["T1574"] = ["Persistence", "PrivilegeEscalation", "DefenseEvasion"],
        ["T1580"] = ["Discovery"],
        ["T1588"] = ["ResourceDevelopment"],
        ["T1592"] = ["Reconnaissance"],
        ["T1594"] = ["Reconnaissance"],
        ["T1595"] = ["Reconnaissance"],
        ["T1611"] = ["PrivilegeEscalation"],
        ["T1620"] = ["DefenseEvasion"],
        ["T1621"] = ["CredentialAccess"],
        ["T1651"] = ["Execution"]
    };

    public static bool IsSentinelSupportedTechniqueId(string? technique)
    {
        if (string.IsNullOrWhiteSpace(technique)) return false;
        var m = TechniqueFormatRegex().Match(technique.Trim());
        if (!m.Success) return false;
        var num = int.Parse(m.Groups["num"].Value);
        return num >= MinSentinelSupportedTechniqueId && num <= MaxSentinelSupportedTechniqueId;
    }

    public static IEnumerable<string> ValidateTacticsAndTechniques(IReadOnlyList<string> tactics, IReadOnlyList<string> techniques, IReadOnlyList<string> subTechniques)
    {
        var allTechniques = techniques.Concat(subTechniques)
            .Where(t => !string.IsNullOrWhiteSpace(t))
            .Select(t => t.Trim().ToUpperInvariant())
            .Distinct(StringComparer.OrdinalIgnoreCase);

        var tacticSet = new HashSet<string>(tactics, StringComparer.OrdinalIgnoreCase);

        foreach (var tech in allTechniques)
        {
            var m = TechniqueFormatRegex().Match(tech);
            if (!m.Success)
            {
                yield return $"Invalid MITRE ATT&CK technique format '{tech}'. Expected T#### or T####.###.";
                continue;
            }

            var num = int.Parse(m.Groups["num"].Value);
            var parent = $"T{m.Groups["num"].Value}";

            if (num < MinSentinelSupportedTechniqueId || num > MaxSentinelSupportedTechniqueId)
            {
                yield return $"MITRE technique '{tech}' is outside Microsoft Sentinel's supported ATT&CK range (T{MinSentinelSupportedTechniqueId}-T{MaxSentinelSupportedTechniqueId}) and will be rejected by the Sentinel API.";
                continue;
            }

            if (tacticSet.Count > 0 && KnownTechniqueTactics.TryGetValue(parent, out var validTactics))
            {
                if (!validTactics.Any(vt => tacticSet.Contains(vt)))
                {
                    yield return $"MITRE technique '{tech}' does not match rule tactics [{string.Join(", ", tactics)}]; Sentinel requires at least one matching tactic ({string.Join(", ", validTactics)}).";
                }
            }
            else if (tacticSet.Count == 0)
            {
                yield return $"MITRE technique '{tech}' is declared without any matching tactic in 'tactics'; Sentinel requires at least one valid corresponding tactic.";
            }
        }
    }

    [GeneratedRegex(@"^T(?<num>\d{4})(?:\.\d{3})?$", RegexOptions.IgnoreCase)]
    private static partial Regex TechniqueFormatRegex();
}
