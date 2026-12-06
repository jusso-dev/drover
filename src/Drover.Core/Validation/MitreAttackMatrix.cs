namespace Drover.Core.Validation;

public static class MitreAttackMatrix
{
    private const int MinId = 1001, MaxId = 1665;
    private static readonly Dictionary<string, string[]> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        ["T1003"] = ["CredentialAccess"], ["T1005"] = ["Collection"], ["T1021"] = ["LateralMovement"],
        ["T1027"] = ["DefenseEvasion"], ["T1036"] = ["DefenseEvasion"], ["T1041"] = ["Exfiltration"],
        ["T1046"] = ["Discovery"], ["T1047"] = ["Execution"], ["T1048"] = ["Exfiltration"],
        ["T1053"] = ["Execution", "Persistence", "PrivilegeEscalation"],
        ["T1055"] = ["DefenseEvasion", "PrivilegeEscalation"], ["T1059"] = ["Execution"],
        ["T1068"] = ["PrivilegeEscalation"], ["T1070"] = ["DefenseEvasion"], ["T1071"] = ["CommandAndControl"],
        ["T1078"] = ["DefenseEvasion", "Persistence", "PrivilegeEscalation", "InitialAccess"],
        ["T1082"] = ["Discovery"], ["T1087"] = ["Discovery"], ["T1090"] = ["CommandAndControl"],
        ["T1098"] = ["Persistence", "PrivilegeEscalation"], ["T1105"] = ["CommandAndControl"],
        ["T1110"] = ["CredentialAccess"], ["T1136"] = ["Persistence"], ["T1140"] = ["DefenseEvasion"],
        ["T1190"] = ["InitialAccess"], ["T1204"] = ["Execution"], ["T1213"] = ["Collection"],
        ["T1218"] = ["DefenseEvasion"], ["T1219"] = ["CommandAndControl"], ["T1486"] = ["Impact"],
        ["T1490"] = ["Impact"], ["T1505"] = ["Persistence"],
        ["T1543"] = ["Persistence", "PrivilegeEscalation"], ["T1546"] = ["Persistence", "PrivilegeEscalation"],
        ["T1547"] = ["Persistence", "PrivilegeEscalation"], ["T1550"] = ["DefenseEvasion", "LateralMovement"],
        ["T1552"] = ["CredentialAccess"], ["T1558"] = ["CredentialAccess"], ["T1562"] = ["DefenseEvasion"],
        ["T1566"] = ["InitialAccess"], ["T1567"] = ["Exfiltration"], ["T1569"] = ["Execution"],
        ["T1572"] = ["CommandAndControl"], ["T1574"] = ["Persistence", "PrivilegeEscalation", "DefenseEvasion"],
        ["T1580"] = ["Discovery"], ["T1588"] = ["ResourceDevelopment"], ["T1592"] = ["Reconnaissance"],
        ["T1594"] = ["Reconnaissance"], ["T1595"] = ["Reconnaissance"], ["T1611"] = ["PrivilegeEscalation"],
        ["T1620"] = ["DefenseEvasion"], ["T1621"] = ["CredentialAccess"], ["T1651"] = ["Execution"]
    };
    private static readonly Dictionary<string, string[]>.AlternateLookup<ReadOnlySpan<char>> KnownSpan = Known.GetAlternateLookup<ReadOnlySpan<char>>();

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining | System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static bool TryParseTech(ReadOnlySpan<char> s, out int num)
    {
        num = 0;
        s = s.Trim();
        if (s.Length is not (5 or 9) || (s[0] != 'T' && s[0] != 't')) return false;
        if (s.Length == 9 && (s[5] != '.' || !char.IsAsciiDigit(s[6]) || !char.IsAsciiDigit(s[7]) || !char.IsAsciiDigit(s[8]))) return false;
        if (!char.IsAsciiDigit(s[1]) || !char.IsAsciiDigit(s[2]) || !char.IsAsciiDigit(s[3]) || !char.IsAsciiDigit(s[4])) return false;
        num = (s[1] - '0') * 1000 + (s[2] - '0') * 100 + (s[3] - '0') * 10 + (s[4] - '0');
        return true;
    }

    /// <summary>Known tactics for a technique (T#### or T####.###); empty when the technique is not in the built-in table.</summary>
    public static IReadOnlyList<string> KnownTactics(string? technique) =>
        !string.IsNullOrWhiteSpace(technique) && technique.Trim().Length >= 5 && Known.TryGetValue(technique.Trim()[..5], out var t) ? t : [];

    public static bool IsSentinelSupportedTechniqueId(string? technique) =>
        !string.IsNullOrWhiteSpace(technique) && TryParseTech(technique, out var n) && n is >= MinId and <= MaxId;

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    public static IEnumerable<string> ValidateTacticsAndTechniques(IReadOnlyList<string> tactics, IReadOnlyList<string> techniques, IReadOnlyList<string> subTechniques)
    {
        if (techniques.Count == 0 && subTechniques.Count == 0) return [];
        List<string>? errors = null;
        HashSet<string>? seen = techniques.Count + subTechniques.Count > 1 ? new(StringComparer.OrdinalIgnoreCase) : null;
        CheckList(techniques, tactics, seen, ref errors);
        CheckList(subTechniques, tactics, seen, ref errors);
        return errors ?? (IEnumerable<string>)[];
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static void CheckList(IReadOnlyList<string> list, IReadOnlyList<string> tactics, HashSet<string>? seen, ref List<string>? errors)
    {
        for (var i = 0; i < list.Count; i++)
        {
            var raw = list[i];
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var span = raw.AsSpan().Trim();
            if (seen is not null && !seen.Add(span.Length == raw.Length ? raw : span.ToString())) continue;
            if (!TryParseTech(span, out var num))
            {
                (errors ??= []).Add($"Invalid MITRE ATT&CK technique format '{span.ToString().ToUpperInvariant()}'. Expected T#### or T####.###.");
                continue;
            }
            if (num is < MinId or > MaxId)
            {
                (errors ??= []).Add($"MITRE technique '{span.ToString().ToUpperInvariant()}' is outside Microsoft Sentinel's supported ATT&CK range (T{MinId}-T{MaxId}) and will be rejected by the Sentinel API.");
                continue;
            }
            if (tactics.Count == 0)
                (errors ??= []).Add($"MITRE technique '{span.ToString().ToUpperInvariant()}' is declared without any matching tactic in 'tactics'; Sentinel requires at least one valid corresponding tactic.");
            else if (KnownSpan.TryGetValue(span[..5], out var valid) && !AnyMatchCI(tactics, valid))
                (errors ??= []).Add($"MITRE technique '{span.ToString().ToUpperInvariant()}' does not match rule tactics [{string.Join(", ", tactics)}]; Sentinel requires at least one matching tactic ({string.Join(", ", valid)}).");
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
    private static bool AnyMatchCI(IReadOnlyList<string> tactics, string[] valid)
    {
        for (var i = 0; i < valid.Length; i++)
            for (var j = 0; j < tactics.Count; j++)
                if (tactics[j].Equals(valid[i], StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }
}
