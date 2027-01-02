using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace Drover.Core.Services;

/// <summary>
/// Unified Defender XDR operational policy, exclusion, and Automatic Attack Disruption control plane:
/// - Inventories and risk-scores exclusions, ASR rules, indicators, TABL entries, and alert tuning rules across MDE, MDO, MDI, and Intune.
/// - Exports canonical Git-diffable YAML and detects exclusion drift against a baseline folder.
/// - Evaluates Automatic Attack Disruption blast radius across break-glass accounts, Tier-0 servers, service principals, and VIPs.
/// Strictly read-only against live tenants.
/// </summary>
public static class DefenderPostureService
{
    private static readonly HashSet<string> BroadRootPatterns = new(StringComparer.OrdinalIgnoreCase)
    {
        "*", "*.*", "c:", "c:\\", "c:\\*", "d:", "d:\\", "d:\\*",
        "%systemdrive%", "%systemdrive%\\*", "%windir%", "%windir%\\*",
        "c:\\windows", "c:\\windows\\", "c:\\windows\\*",
        "c:\\users", "c:\\users\\", "c:\\users\\*",
        "c:\\programdata", "c:\\programdata\\", "c:\\programdata\\*",
        "c:\\temp", "c:\\temp\\", "c:\\temp\\*",
        "/", "/*", "/tmp", "/tmp/*", "/var/tmp", "/var/tmp/*"
    };

    private static readonly HashSet<string> DangerousExtensionsOrLolbins = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", "*.ps1", "ps1", ".bat", "*.bat", "bat", ".cmd", "*.cmd", ".vbs", "*.vbs", "vbs",
        ".js", "*.js", ".jse", "*.jse", ".hta", "*.hta", ".exe", "*.exe", "exe", ".dll", "*.dll", "dll", ".scr", "*.scr",
        "powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
        "certutil.exe", "wscript.exe", "cscript.exe", "wmic.exe", "bitsadmin.exe", "msiexec.exe", "curl.exe"
    };

    private static readonly HashSet<string> Tier0Roles = new(StringComparer.OrdinalIgnoreCase)
    {
        "DomainController", "EntraConnect", "ADConnect", "Pki", "CertificateAuthority", "Hypervisor", "BackupServer", "IdentityProvider"
    };

    // ---------------- Exclusions & Policies ----------------

    public static DefenderExclusionSnapshot LoadExclusionSnapshot(string path)
    {
        if (Directory.Exists(path))
        {
            var snap = new DefenderExclusionSnapshot { TenantId = Path.GetFileName(Path.TrimEndingDirectorySeparator(path)) };
            foreach (var file in Directory.GetFiles(path, "*.*", SearchOption.TopDirectoryOnly)
                         .Where(f => Path.GetExtension(f).ToLowerInvariant() is ".yaml" or ".yml" or ".json")
                         .OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
            {
                var ext = Path.GetExtension(file).ToLowerInvariant();
                var text = File.ReadAllText(file);
                if (ext == ".json")
                {
                    var loaded = JsonSerializer.Deserialize<DefenderExclusionSnapshot>(text, DroverInternal.JsonIndented);
                    if (loaded is not null) snap.Entries.AddRange(loaded.Entries);
                }
                else
                {
                    var list = DroverInternal.YamlCamel.Deserialize<List<DefenderExclusionEntry>>(text);
                    if (list is not null) snap.Entries.AddRange(list);
                }
            }
            return snap;
        }

        var raw = File.ReadAllText(path);
        if (Path.GetExtension(path).ToLowerInvariant() is ".yaml" or ".yml")
        {
            var entries = DroverInternal.YamlCamel.Deserialize<List<DefenderExclusionEntry>>(raw) ?? [];
            return new DefenderExclusionSnapshot { TenantId = Path.GetFileNameWithoutExtension(path), Entries = entries };
        }
        return JsonSerializer.Deserialize<DefenderExclusionSnapshot>(raw, DroverInternal.JsonIndented)
            ?? throw new InvalidDataException($"Exclusion snapshot '{path}' parsed to null.");
    }

    public static async Task<DefenderExclusionSnapshot> CollectLiveExclusionsAsync(IDefenderClient client, CancellationToken ct = default)
    {
        var snap = new DefenderExclusionSnapshot { TenantId = client.Target.ResolveTenantKey() };

        // 1. Intune Endpoint Security configuration policies (AV exclusions & ASR rules)
        try
        {
            var policies = await client.ListGraphCollectionAsync("/beta/deviceManagement/configurationPolicies", ct).ConfigureAwait(false);
            foreach (var pol in policies)
            {
                var name = TryStr(pol["name"]) ?? "(unnamed policy)";
                var id = TryStr(pol["id"]) ?? name;
                var templateFamily = TryStr(pol["templateReference"]?["templateFamily"]) ?? "";
                if (!templateFamily.Contains("endpointSecurity", StringComparison.OrdinalIgnoreCase) &&
                    !name.Contains("Defender", StringComparison.OrdinalIgnoreCase) &&
                    !name.Contains("ASR", StringComparison.OrdinalIgnoreCase) &&
                    !name.Contains("Exclusion", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (pol["settings"] is JsonArray settings)
                    ExtractIntunePolicyEntries(id, name, settings, snap.Entries);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            snap.Warnings.Add($"Could not read Intune Endpoint Security policies (needs DeviceManagementConfiguration.Read.All): {FirstLine(ex.Message)}");
        }

        // 2. Defender Threat Intelligence / Custom Indicators (allow/block/audit)
        try
        {
            var indicators = await client.ListGraphCollectionAsync("/beta/security/tiIndicators", ct).ConfigureAwait(false);
            foreach (var ind in indicators)
            {
                var action = TryStr(ind["action"]) ?? "Alert";
                var val = TryStr(ind["fileHashValue"]) ?? TryStr(ind["networkIPv4"]) ?? TryStr(ind["domainName"]) ?? TryStr(ind["url"]) ?? TryStr(ind["description"]) ?? "";
                if (string.IsNullOrWhiteSpace(val)) continue;
                var cat = ind["fileHashValue"] is not null ? "FileHash" : ind["networkIPv4"] is not null ? "IpAddress" : ind["domainName"] is not null ? "Domain" : "Url";
                snap.Entries.Add(new DefenderExclusionEntry
                {
                    Id = TryStr(ind["id"]) ?? val,
                    Source = "MDE-Indicator",
                    Category = cat,
                    Value = val,
                    PolicyName = TryStr(ind["targetProduct"]) ?? "Microsoft Defender ATP",
                    Action = action,
                    Justification = TryStr(ind["description"]),
                    CreatedAt = TryDate(ind["ingestedDateTime"]),
                    ExpiresAt = TryDate(ind["expirationDateTime"])
                });
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            snap.Warnings.Add($"Could not read Defender indicators (needs ThreatIndicators.Read.All): {FirstLine(ex.Message)}");
        }

        // 3. Alert tuning / suppression rules
        try
        {
            var tuning = await client.ListGraphCollectionAsync("/beta/security/alertTuningRules", ct).ConfigureAwait(false);
            foreach (var t in tuning)
            {
                snap.Entries.Add(new DefenderExclusionEntry
                {
                    Id = TryStr(t["id"]) ?? "",
                    Source = "AlertTuning",
                    Category = "AlertRule",
                    Value = TryStr(t["displayName"]) ?? TryStr(t["ruleName"]) ?? "(unnamed tuning rule)",
                    PolicyName = "Defender Alert Tuning",
                    Action = TryStr(t["action"]) ?? "Suppress",
                    Owner = TryStr(t["createdBy"]),
                    Justification = TryStr(t["description"]),
                    CreatedAt = TryDate(t["createdDateTime"]),
                    ExpiresAt = TryDate(t["expirationDateTime"])
                });
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            snap.Warnings.Add($"Could not read Defender alert tuning rules: {FirstLine(ex.Message)}");
        }

        return snap;
    }

    public static DefenderExclusionAuditReport AuditExclusions(
        DefenderExclusionSnapshot current,
        DefenderExclusionSnapshot? baseline = null,
        DateTimeOffset? now = null)
    {
        var clock = now ?? DateTimeOffset.UtcNow;
        var findings = new List<ExclusionRiskFinding>();

        // Group by normalised value to spot cross-portal duplicates
        var byValue = new Dictionary<string, List<DefenderExclusionEntry>>(StringComparer.OrdinalIgnoreCase);

        foreach (var e in current.Entries)
        {
            var val = (e.Value ?? "").Trim();
            var norm = val.TrimEnd('\\', '/');
            var isAllowOrExclude = e.Action.Equals("Exclude", StringComparison.OrdinalIgnoreCase)
                || e.Action.Equals("Allow", StringComparison.OrdinalIgnoreCase)
                || e.Action.Equals("Suppress", StringComparison.OrdinalIgnoreCase);

            // 1. Broad / root-drive wildcard exclusions
            if (isAllowOrExclude && (BroadRootPatterns.Contains(val) || BroadRootPatterns.Contains(norm) || val.StartsWith("*\\", StringComparison.Ordinal) || val == "**"))
            {
                findings.Add(new("Critical", "DR-EXCL-001", e.Source, val, e.PolicyName,
                    $"Overly broad or root-level exclusion '{val}' blinds Defender across large swathes of the filesystem.",
                    "Replace with a narrowly scoped full path, signed publisher/certificate rule, or specific file hash."));
            }

            // 2. Dangerous script / LOLBin / executable extension exclusions
            var leaf = val.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? val;
            if (isAllowOrExclude && (DangerousExtensionsOrLolbins.Contains(val) || DangerousExtensionsOrLolbins.Contains(leaf)))
            {
                findings.Add(new("Error", "DR-EXCL-002", e.Source, val, e.PolicyName,
                    $"High-risk script/binary or LOLBin exclusion '{val}' enables trivial attacker defence evasion.",
                    "Remove the global extension/LOLBin exclusion and scope to signed scripts or specific vetted directories."));
            }

            // 3. ASR rules left in Audit or Disabled
            if (e.Source.Equals("MDE-ASR", StringComparison.OrdinalIgnoreCase) && e.Category.Equals("AsrRule", StringComparison.OrdinalIgnoreCase) &&
                (e.Action.Equals("Audit", StringComparison.OrdinalIgnoreCase) || e.Action.Equals("Disabled", StringComparison.OrdinalIgnoreCase) || e.Action.Equals("Off", StringComparison.OrdinalIgnoreCase)))
            {
                findings.Add(new("Warning", "DR-EXCL-003", e.Source, val, e.PolicyName,
                    $"Attack Surface Reduction rule '{val}' is set to '{e.Action}' instead of 'Block'.",
                    "Review telemetry for false positives and promote this ASR rule to Block mode (or Warn where required)."));
            }

            // 4. Stale / expired / unowned exclusions & allowlists
            if (isAllowOrExclude)
            {
                if (e.ExpiresAt.HasValue && e.ExpiresAt.Value < clock)
                {
                    findings.Add(new("Warning", "DR-EXCL-004", e.Source, val, e.PolicyName,
                        $"Exclusion/allowlist '{val}' expired on {e.ExpiresAt.Value:yyyy-MM-dd} but is still present.",
                        "Remove the expired entry or renew it with a reviewed ticket and new expiry date."));
                }
                else if (string.IsNullOrWhiteSpace(e.Owner) && string.IsNullOrWhiteSpace(e.Ticket) && string.IsNullOrWhiteSpace(e.Justification))
                {
                    findings.Add(new("Warning", "DR-EXCL-004", e.Source, val, e.PolicyName,
                        $"Exclusion '{val}' has no recorded owner, ticket, or justification.",
                        "Document owner, ticket ID, and expiry date in GitOps exclusion metadata so reviewers know why it exists."));
                }
                else if (e.CreatedAt.HasValue && (clock - e.CreatedAt.Value).TotalDays > 180 && !e.ExpiresAt.HasValue)
                {
                    findings.Add(new("Warning", "DR-EXCL-004", e.Source, val, e.PolicyName,
                        $"Permanent exclusion '{val}' is {(int)(clock - e.CreatedAt.Value).TotalDays} days old with no expiry date.",
                        "Recertify this exclusion and set an expiry date."));
                }
            }

            if (!string.IsNullOrWhiteSpace(val))
            {
                if (!byValue.TryGetValue(val, out var list)) byValue[val] = list = [];
                list.Add(e);
            }
        }

        // 5. Cross-portal duplicate or conflicting exclusions
        foreach (var (val, list) in byValue)
        {
            var distinctSources = list.Select(x => x.Source).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (distinctSources.Count > 1)
            {
                var actions = list.Select(x => x.Action).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                var kindDesc = actions.Count > 1 ? $"conflicting actions ({string.Join(" vs ", actions)})" : "duplicate definitions";
                findings.Add(new("Warning", "DR-EXCL-005", string.Join("+", distinctSources), val, string.Join(", ", list.Select(x => x.PolicyName).Distinct()),
                    $"Entry '{val}' appears across multiple portals ({string.Join(", ", distinctSources)}) with {kindDesc}.",
                    "Consolidate into a single authoritative policy surface (Intune Endpoint Security or Defender Alert Tuning) and remove the duplicate."));
            }
        }

        // Drift against baseline
        var drift = new List<ExclusionDriftItem>();
        if (baseline is not null)
        {
            static string Key(DefenderExclusionEntry e) => $"{e.Source}|{e.Category}|{e.Value.Trim()}".ToLowerInvariant();
            var baseMap = baseline.Entries.GroupBy(Key).ToDictionary(g => g.Key, g => g.First());
            var curMap = current.Entries.GroupBy(Key).ToDictionary(g => g.Key, g => g.First());

            foreach (var (k, cur) in curMap)
            {
                if (!baseMap.TryGetValue(k, out var b))
                    drift.Add(new("Added", cur.Source, cur.Category, cur.Value, $"Present in live/current policy '{cur.PolicyName}' ({cur.Action}) but absent from Git baseline."));
                else if (!string.Equals(cur.Action, b.Action, StringComparison.OrdinalIgnoreCase) || !string.Equals(cur.Scope, b.Scope, StringComparison.OrdinalIgnoreCase))
                    drift.Add(new("Modified", cur.Source, cur.Category, cur.Value, $"Changed from action='{b.Action}' scope='{b.Scope}' to action='{cur.Action}' scope='{cur.Scope}'."));
            }
            foreach (var (k, b) in baseMap)
            {
                if (!curMap.ContainsKey(k))
                    drift.Add(new("Removed", b.Source, b.Category, b.Value, $"Expected by Git baseline ('{b.PolicyName}') but missing from live/current snapshot."));
            }
        }

        var counts = current.Entries
            .GroupBy(e => e.Source, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        return new DefenderExclusionAuditReport(
            current.TenantId,
            clock,
            current.Entries.Count,
            counts,
            findings.OrderBy(f => f.Severity switch { "Critical" => 0, "Error" => 1, "Warning" => 2, _ => 3 }).ThenBy(f => f.Value, StringComparer.OrdinalIgnoreCase).ToList(),
            drift,
            current.Entries.OrderBy(e => e.Source, StringComparer.OrdinalIgnoreCase).ThenBy(e => e.Value, StringComparer.OrdinalIgnoreCase).ToList(),
            current.Warnings);
    }

    private static readonly ISerializer YamlSer = new SerializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .ConfigureDefaultValuesHandling(DefaultValuesHandling.OmitNull)
        .Build();

    public static Dictionary<string, string> BuildCanonicalExportFiles(List<DefenderExclusionEntry> entries)
    {
        var files = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var g in entries.GroupBy(e => e.Source, StringComparer.OrdinalIgnoreCase).OrderBy(x => x.Key, StringComparer.OrdinalIgnoreCase))
        {
            var fileName = $"{Slug(g.Key)}.yaml";
            var ordered = g.OrderBy(x => x.Category, StringComparer.OrdinalIgnoreCase).ThenBy(x => x.Value, StringComparer.OrdinalIgnoreCase).ToList();
            files[fileName] = YamlSer.Serialize(ordered);
        }
        return files;
    }

    // ---------------- Automatic Attack Disruption ----------------

    public static DisruptionPostureSnapshot LoadDisruptionSnapshot(string path) =>
        JsonSerializer.Deserialize<DisruptionPostureSnapshot>(File.ReadAllText(path), DroverInternal.JsonIndented)
            ?? throw new InvalidDataException($"Disruption snapshot '{path}' parsed to null.");

    public static async Task<DisruptionPostureSnapshot> CollectLiveDisruptionSnapshotAsync(IDefenderClient client, CancellationToken ct = default)
    {
        var snap = new DisruptionPostureSnapshot { TenantId = client.Target.ResolveTenantKey() };

        try
        {
            var users = await client.ListGraphCollectionAsync("/v1.0/users?$select=id,displayName,userPrincipalName,jobTitle", ct).ConfigureAwait(false);
            foreach (var u in users)
            {
                var dn = TryStr(u["displayName"]) ?? "";
                var upn = TryStr(u["userPrincipalName"]) ?? "";
                var title = TryStr(u["jobTitle"]) ?? "";
                var isBg = dn.Contains("break", StringComparison.OrdinalIgnoreCase) && dn.Contains("glass", StringComparison.OrdinalIgnoreCase)
                    || upn.Contains("breakglass", StringComparison.OrdinalIgnoreCase) || dn.Contains("emergency", StringComparison.OrdinalIgnoreCase);
                var isExec = title.Contains("CEO", StringComparison.OrdinalIgnoreCase) || title.Contains("CFO", StringComparison.OrdinalIgnoreCase) || title.Contains("Chief ", StringComparison.OrdinalIgnoreCase);
                var isSvc = dn.StartsWith("svc", StringComparison.OrdinalIgnoreCase) || upn.StartsWith("svc-", StringComparison.OrdinalIgnoreCase) || upn.StartsWith("svc_", StringComparison.OrdinalIgnoreCase);
                if (!isBg && !isExec && !isSvc) continue;
                snap.Identities.Add(new DisruptionIdentity
                {
                    Id = TryStr(u["id"]) ?? upn,
                    DisplayName = dn,
                    UserPrincipalName = upn,
                    Kind = isBg ? "BreakGlass" : isExec ? "Executive" : "ServiceAccount",
                    IsPrivileged = isBg || isSvc
                });
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            snap.Warnings.Add($"Could not enumerate Entra users (needs User.Read.All): {FirstLine(ex.Message)}");
        }

        try
        {
            var devices = await client.ListGraphCollectionAsync("/v1.0/devices?$select=id,displayName,operatingSystem", ct).ConfigureAwait(false);
            foreach (var d in devices)
            {
                var dn = TryStr(d["displayName"]) ?? "";
                var role = InferAssetRole(dn);
                if (role is null) continue;
                snap.Assets.Add(new DisruptionAsset
                {
                    Id = TryStr(d["id"]) ?? dn,
                    Name = dn,
                    Role = role,
                    Criticality = "Normal"
                });
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            snap.Warnings.Add($"Could not enumerate Entra devices (needs Device.Read.All): {FirstLine(ex.Message)}");
        }

        return snap;
    }

    public static DisruptionReadinessReport EvaluateAttackDisruption(
        DisruptionPostureSnapshot snapshot,
        IEnumerable<string>? extraVips = null)
    {
        var findings = new List<DisruptionFinding>();
        var score = 100;

        var vipSet = (extraVips ?? []).Select(v => v.Trim()).Where(v => v.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);

        // 1. Break-glass account protection
        var breakGlass = snapshot.Identities.Where(i => i.Kind.Equals("BreakGlass", StringComparison.OrdinalIgnoreCase)).ToList();
        var protectedBg = breakGlass.Where(i => i.ExcludedFromDisruption).ToList();
        if (breakGlass.Count < 2)
        {
            score -= 25;
            findings.Add(new("Error", "DR-DISR-001", "BreakGlass", "EmergencyAccess",
                $"Only {breakGlass.Count} break-glass / emergency access account(s) identified (minimum 2 required). If Automatic Attack Disruption disables admin identities during an incident, recovery access is at risk.",
                "Provision at least 2 cloud-only break-glass accounts and explicitly exclude them from Automatic Attack Disruption / Conditional Access containment."));
        }
        foreach (var bg in breakGlass.Where(i => !i.ExcludedFromDisruption))
        {
            score -= 20;
            findings.Add(new("Error", "DR-DISR-001", "BreakGlass", bg.UserPrincipalName ?? bg.DisplayName,
                $"Break-glass account '{bg.DisplayName}' is NOT marked excluded from Automatic Attack Disruption.",
                "Add this account to your Defender XDR / Entra break-glass exclusion group before enforcing Attack Disruption."));
        }

        // 2. Tier-0 infrastructure blast radius
        var tier0 = snapshot.Assets.Where(a => Tier0Roles.Contains(a.Role) || InferAssetRole(a.Name) is not null).ToList();
        var tier0Protected = tier0.Where(a => a.ExcludedFromIsolation || a.Criticality.Equals("VeryHigh", StringComparison.OrdinalIgnoreCase)).ToList();
        foreach (var asset in tier0)
        {
            if (!asset.Criticality.Equals("VeryHigh", StringComparison.OrdinalIgnoreCase))
            {
                score -= 10;
                findings.Add(new("Warning", "DR-DISR-002", "Tier0Asset", asset.Name,
                    $"Tier-0 asset '{asset.Name}' ({asset.Role}) has criticality '{asset.Criticality}' instead of 'VeryHigh' in Defender asset criticality.",
                    "Mark Tier-0 servers (DCs, Entra Connect, PKI, Hypervisors, Backups) as VeryHigh criticality so containment triage and SOC playbooks treat them carefully."));
            }
            if (!asset.ExcludedFromIsolation && (asset.Role.Equals("DomainController", StringComparison.OrdinalIgnoreCase) || asset.Role.Equals("EntraConnect", StringComparison.OrdinalIgnoreCase)))
            {
                score -= 10;
                findings.Add(new("Warning", "DR-DISR-002", "Tier0Asset", asset.Name,
                    $"Core identity host '{asset.Name}' ({asset.Role}) has no documented isolation exclusion or containment guardrail; accidental network isolation can cause tenant-wide outage.",
                    "Verify Defender device-group containment scope and test the un-isolate rollback runbook before enabling full Automatic Attack Disruption."));
            }
        }

        // 3. Privileged service accounts / daemon principals
        var riskySvc = snapshot.Identities.Where(i =>
            (i.Kind.Equals("ServiceAccount", StringComparison.OrdinalIgnoreCase) || i.Kind.Equals("ServicePrincipal", StringComparison.OrdinalIgnoreCase)) &&
            (i.IsPrivileged || i.UsesLegacyOrInteractiveAuth) &&
            !i.ExcludedFromDisruption).ToList();
        foreach (var svc in riskySvc)
        {
            score -= 8;
            findings.Add(new("Warning", "DR-DISR-003", "ServiceIdentity", svc.UserPrincipalName ?? svc.DisplayName,
                $"Privileged/automation identity '{svc.DisplayName}' ({svc.Kind}{(svc.UsesLegacyOrInteractiveAuth ? ", legacy/interactive auth" : "")}) is unprotected against automated suspension.",
                "Migrate to Managed Identity / workload federation where possible, or document containment blast radius and fast re-enable owner."));
        }

        // 4. VIP / Executive accounts
        var vips = snapshot.Identities.Where(i =>
            i.Kind.Equals("Executive", StringComparison.OrdinalIgnoreCase) ||
            (i.UserPrincipalName is not null && vipSet.Contains(i.UserPrincipalName)) ||
            vipSet.Contains(i.DisplayName)).ToList();
        foreach (var v in vips.Where(x => !x.ExcludedFromDisruption))
        {
            score -= 5;
            findings.Add(new("Info", "DR-DISR-004", "VIP", v.UserPrincipalName ?? v.DisplayName,
                $"Executive/VIP account '{v.DisplayName}' is in scope for Automatic Attack Disruption without an executive escalation tag.",
                "Keep Attack Disruption active for VIPs (high target value), but ensure SOC has an executive notification & fast-recovery runbook."));
        }
        foreach (var missingVip in vipSet.Where(v => !snapshot.Identities.Any(i => string.Equals(i.UserPrincipalName, v, StringComparison.OrdinalIgnoreCase) || i.DisplayName.Equals(v, StringComparison.OrdinalIgnoreCase))))
        {
            findings.Add(new("Info", "DR-DISR-004", "VIP", missingVip,
                $"VIP '{missingVip}' from --vip-file was not present in the identity snapshot; verify account naming and coverage.",
                "Confirm the exact UPN in Entra ID."));
        }

        score = Math.Clamp(score, 0, 100);
        var hasErrors = findings.Any(f => f.Severity.Equals("Error", StringComparison.OrdinalIgnoreCase));
        var status = !hasErrors && score >= 80 ? "Ready" : !hasErrors && score >= 55 ? "Caution" : "HighBlastRadius";

        var rollback = new List<string>
        {
            "1. Device isolation rollback: Defender portal > Assets > Devices > select device > Release from isolation (or Graph POST /security/machines/{id}/unisolate).",
            "2. Disabled Entra user rollback: Entra admin center > Users > Account enabled = Yes + confirm user risk state in Entra ID Protection before restoring sessions.",
            "3. Contained AD user rollback: Defender for Identity / Action Center > History > select 'Contain user' > Undo (clears MDI containment block on Domain Controllers).",
            "4. Record incident ID and add targeted Alert Tuning or asset criticality tag before re-enabling disruption on the affected workload."
        };

        return new DisruptionReadinessReport(
            snapshot.TenantId,
            DateTimeOffset.UtcNow,
            snapshot.AutomaticAttackDisruptionEnabled,
            score,
            status,
            protectedBg.Count,
            tier0.Count,
            tier0Protected.Count,
            vips.Count,
            riskySvc.Count,
            findings,
            rollback,
            snapshot.Warnings);
    }

    public static string RenderExclusionsMarkdown(DefenderExclusionAuditReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Defender XDR Unified Exclusion & Policy Audit: `{r.TenantId}`");
        sb.AppendLine();
        sb.AppendLine($"- **Total entries inventoried:** {r.TotalEntries} ({string.Join(", ", r.CountsBySource.Select(kv => $"{kv.Key}: {kv.Value}"))})");
        sb.AppendLine($"- **Critical/Error risks:** {r.CriticalOrErrorCount} | **Warnings:** {r.WarningCount} | **Baseline drift:** {r.DriftItems.Count}");
        sb.AppendLine();
        if (r.Findings.Count > 0)
        {
            sb.AppendLine("## Risk Findings");
            sb.AppendLine("| Severity | Code | Source | Value | Policy | Detail | Fix |");
            sb.AppendLine("|---|---|---|---|---|---|---|");
            foreach (var f in r.Findings)
                sb.AppendLine($"| **{f.Severity}** | `{f.Code}` | {Md(f.Source)} | `{Md(f.Value)}` | {Md(f.PolicyName)} | {Md(f.Message)} | {Md(f.Fix)} |");
            sb.AppendLine();
        }
        if (r.DriftItems.Count > 0)
        {
            sb.AppendLine("## Drift vs Git Baseline");
            foreach (var d in r.DriftItems)
                sb.AppendLine($"- **[{d.Kind}]** `{Md(d.Source)}` / `{Md(d.Value)}`: {Md(d.Detail)}");
        }
        return sb.ToString();
    }

    public static string RenderDisruptionMarkdown(DisruptionReadinessReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Automatic Attack Disruption Blast-Radius Assessment: `{r.TenantId}`");
        sb.AppendLine();
        sb.AppendLine($"- **Readiness Score:** **{r.ReadinessScore}/100** (`{r.Status}`) | **Safe to enable:** {(r.SafeToEnable ? "YES" : "NO")}");
        sb.AppendLine($"- **Break-glass protected:** {r.BreakGlassProtectedCount} | **Tier-0 assets:** {r.Tier0ProtectedCount}/{r.Tier0AssetCount} protected | **Risky service identities:** {r.RiskyServiceIdentityCount}");
        sb.AppendLine();
        if (r.Findings.Count > 0)
        {
            sb.AppendLine("## Findings");
            sb.AppendLine("| Severity | Code | Category | Subject | Detail | Fix |");
            sb.AppendLine("|---|---|---|---|---|---|");
            foreach (var f in r.Findings)
                sb.AppendLine($"| {f.Severity} | `{f.Code}` | {Md(f.Category)} | `{Md(f.Subject)}` | {Md(f.Message)} | {Md(f.Fix)} |");
            sb.AppendLine();
        }
        sb.AppendLine("## Emergency Rollback Checklist");
        foreach (var step in r.RollbackChecklist) sb.AppendLine($"- {step}");
        return sb.ToString();
    }

    private static void ExtractIntunePolicyEntries(string policyId, string policyName, JsonArray settings, List<DefenderExclusionEntry> dest)
    {
        foreach (var s in settings.OfType<JsonObject>())
        {
            var inst = s["settingInstance"] as JsonObject;
            if (inst is null) continue;
            var defId = TryStr(inst["settingDefinitionId"]) ?? "";
            if (defId.Contains("excludedpaths", StringComparison.OrdinalIgnoreCase) ||
                defId.Contains("excludedextensions", StringComparison.OrdinalIgnoreCase) ||
                defId.Contains("excludedprocesses", StringComparison.OrdinalIgnoreCase))
            {
                var cat = defId.Contains("extension", StringComparison.OrdinalIgnoreCase) ? "Extension"
                    : defId.Contains("process", StringComparison.OrdinalIgnoreCase) ? "Process" : "Path";
                if (inst["simpleSettingCollectionValue"] is JsonArray vals)
                {
                    foreach (var v in vals.OfType<JsonObject>())
                    {
                        var text = TryStr(v["value"]);
                        if (string.IsNullOrWhiteSpace(text)) continue;
                        dest.Add(new DefenderExclusionEntry
                        {
                            Id = $"{policyId}:{cat}:{text}",
                            Source = "MDE-AV",
                            Category = cat,
                            Value = text,
                            PolicyName = policyName,
                            Action = "Exclude"
                        });
                    }
                }
            }
            else if (defId.Contains("attacksurfacereduction", StringComparison.OrdinalIgnoreCase))
            {
                var action = TryStr(inst["choiceSettingValue"]?["value"]) ?? "Audit";
                var normAction = action.Contains("block", StringComparison.OrdinalIgnoreCase) ? "Block"
                    : action.Contains("audit", StringComparison.OrdinalIgnoreCase) ? "Audit"
                    : action.Contains("off", StringComparison.OrdinalIgnoreCase) || action.Contains("disable", StringComparison.OrdinalIgnoreCase) ? "Disabled"
                    : action;
                dest.Add(new DefenderExclusionEntry
                {
                    Id = $"{policyId}:{defId}",
                    Source = "MDE-ASR",
                    Category = "AsrRule",
                    Value = defId.Split('_').LastOrDefault() ?? defId,
                    PolicyName = policyName,
                    Action = normAction
                });
            }
        }
    }

    private static string? InferAssetRole(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        if (name.Contains("dc0", StringComparison.OrdinalIgnoreCase) || name.Contains("-dc", StringComparison.OrdinalIgnoreCase) || name.StartsWith("dc-", StringComparison.OrdinalIgnoreCase))
            return "DomainController";
        if (name.Contains("adconnect", StringComparison.OrdinalIgnoreCase) || name.Contains("entraconnect", StringComparison.OrdinalIgnoreCase) || name.Contains("aadconnect", StringComparison.OrdinalIgnoreCase))
            return "EntraConnect";
        if (name.Contains("pki", StringComparison.OrdinalIgnoreCase) || name.Contains("rootca", StringComparison.OrdinalIgnoreCase) || name.Contains("subca", StringComparison.OrdinalIgnoreCase))
            return "Pki";
        if (name.Contains("veeam", StringComparison.OrdinalIgnoreCase) || name.Contains("backup", StringComparison.OrdinalIgnoreCase))
            return "BackupServer";
        return null;
    }

    private static string? TryStr(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
    private static DateTimeOffset? TryDate(JsonNode? n) => TryStr(n) is { } s && DateTimeOffset.TryParse(s, out var dt) ? dt : null;
    private static string FirstLine(string s) { var i = s.IndexOfAny(['\r', '\n']); return i < 0 ? s : s[..i]; }
    private static string Md(string? s) => (s ?? "").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");
    private static string Slug(string s) => new string(s.Select(ch => char.IsLetterOrDigit(ch) ? char.ToLowerInvariant(ch) : '-').ToArray()).Trim('-');
}
