using System.Text.Json.Nodes;

namespace Drover.Core.Models;

/// <summary>Target Microsoft Defender XDR tenant via Microsoft Graph (<c>/v1.0/security/rules/detectionRules</c>).</summary>
public sealed class DefenderTenantTarget
{
    public string TenantId { get; set; } = "";
    public string? Cloud { get; set; }
    public string? GraphEndpointOverride { get; set; }
    /// <summary>True when an explicit Graph access token was supplied (e.g. via <c>--graph-token</c> or <c>GRAPH_ACCESS_TOKEN</c>).</summary>
    public bool HasExplicitToken { get; set; }

    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(TenantId) ||
        !string.IsNullOrWhiteSpace(GraphEndpointOverride) ||
        HasExplicitToken;

    public string GraphEndpoint
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(GraphEndpointOverride))
            {
                var ov = GraphEndpointOverride.Trim().TrimEnd('/');
                if (!Uri.TryCreate(ov, UriKind.Absolute, out var u) ||
                    (!u.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
                     !(u.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && u.IsLoopback)))
                {
                    throw new ArgumentException($"Refusing insecure or invalid Microsoft Graph endpoint override '{GraphEndpointOverride}' (HTTPS required, or HTTP on loopback for local testing).");
                }
                return ov;
            }
            var c = Cloud?.Trim().TrimEnd('/').ToLowerInvariant() ?? "";
            return c switch
            {
                // Microsoft Graph for GCC (US Gov L2) uses the global endpoint; only GCC High (L4) and DoD (L5) use .us hosts.
                "" or "commercial" or "public" or "azurepublic" or "azurecloud" or "gcc" or "https://graph.microsoft.com" or "https://management.azure.com" => "https://graph.microsoft.com",
                "usgov" or "azureusgovernment" or "gcchigh" or "usgovl4" or "https://graph.microsoft.us" or "https://management.usgovcloudapi.net" => "https://graph.microsoft.us",
                "dod" or "azureusgovernmentdod" or "usgovdod" or "usgovl5" or "https://dod-graph.microsoft.us" => "https://dod-graph.microsoft.us",
                "china" or "azurechina" or "azurechinacloud" or "https://microsoftgraph.chinacloudapi.cn" or "https://management.chinacloudapi.cn" => "https://microsoftgraph.chinacloudapi.cn",
                _ => throw new ArgumentException($"Unknown Microsoft Graph cloud '{Cloud}'. Expected: AzurePublic, GCC, AzureUSGovernment (GCCHigh), AzureUSGovernmentDoD (DoD), or AzureChina.")
            };
        }
    }

    public string TokenScope => $"{GraphEndpoint}/.default";

    /// <summary>Authority host matching this cloud, for Entra token acquisition.</summary>
    public Uri ResolveAuthorityHost()
    {
        var c = Cloud?.Trim().ToLowerInvariant() ?? "";
        if (c == "gcc") return Azure.Identity.AzureAuthorityHosts.AzurePublicCloud;
        if (c.Contains("usgov") || c is "gcchigh" or "dod" || GraphEndpoint.Contains(".microsoft.us", StringComparison.OrdinalIgnoreCase))
            return Azure.Identity.AzureAuthorityHosts.AzureGovernment;
        if (c.Contains("china") || GraphEndpoint.Contains(".chinacloudapi.cn", StringComparison.OrdinalIgnoreCase))
            return Azure.Identity.AzureAuthorityHosts.AzureChina;
        return Azure.Identity.AzureAuthorityHosts.AzurePublicCloud;
    }

    public string ResolveTenantKey(string? resolvedTenantId = null)
    {
        var ep = GraphEndpoint.TrimEnd('/').ToLowerInvariant();
        var tenant = !string.IsNullOrWhiteSpace(resolvedTenantId) ? resolvedTenantId.Trim().ToLowerInvariant()
            : !string.IsNullOrWhiteSpace(TenantId) ? TenantId.Trim().ToLowerInvariant()
            : "default";
        return $"defender/{ep}/{tenant}";
    }

    public string DisplayTarget => !string.IsNullOrWhiteSpace(TenantId) ? $"Defender ({TenantId.Trim()})" : $"Defender ({new Uri(GraphEndpoint).Host})";
}

/// <summary>Optional <c>defender:</c> block in <c>drover.yaml</c>.</summary>
public sealed class ManifestDefenderConfig
{
    public string? TenantId { get; set; }
    public string? Cloud { get; set; }
    /// <summary>When true, forces all Defender XDR custom detections in the bundle to <c>status: disabled</c> on load (before <c>--keep-enabled</c>).</summary>
    public bool DisableRules { get; set; }
}

/// <summary>
/// A Microsoft Defender XDR custom detection rule (<c>microsoft.graph.security.detectionRule</c>, Graph v1.0).
/// Stores the lossless Graph JSON object in <see cref="Body"/> so every Graph v1.0 property round-trips cleanly.
/// </summary>
public sealed class DefenderDetectionDefinition
{
    public const string StatusEnabled = "enabled";
    public const string StatusDisabled = "disabled";
    public const string StatusAutoDisabled = "autoDisabled";

    /// <summary>Graph server-managed read-only properties that must not be sent on POST or PATCH.</summary>
    public static readonly string[] ReadOnlyProperties = ["createdBy", "createdDateTime", "lastModifiedBy", "lastModifiedDateTime"];

    /// <summary>Properties Graph v1.0 accepts on PATCH (POST additionally takes <c>id</c>).</summary>
    public static readonly string[] UpdatableProperties = ["displayName", "description", "status", "queryCondition", "schedule", "detectionAction"];

    public string? Id { get; set; }
    public JsonObject Body { get; set; } = new();
    public string? SourcePath { get; set; }
    public DateTimeOffset? LastModifiedDateTime { get; set; }
    public string? LastModifiedBy { get; set; }

    public string DisplayName
    {
        get => GetString(Body, "displayName") ?? Id ?? "";
        set => Body["displayName"] = value;
    }

    public string? Description
    {
        get => GetString(Body, "description");
        set
        {
            if (value is null) Body.Remove("description");
            else Body["description"] = value;
        }
    }

    public string Status
    {
        get => GetString(Body, "status") ?? "";
        set => Body["status"] = value;
    }

    public bool IsEnabled => string.Equals(Status, StatusEnabled, StringComparison.OrdinalIgnoreCase);
    public bool IsAutoDisabled => string.Equals(Status, StatusAutoDisabled, StringComparison.OrdinalIgnoreCase);

    public string? Query
    {
        get => GetString(Body["queryCondition"] as JsonObject, "queryText");
        set
        {
            var qc = Body["queryCondition"] as JsonObject ?? new JsonObject();
            qc["queryText"] = value ?? "";
            Body["queryCondition"] = qc;
        }
    }

    public string? Frequency
    {
        get => GetString(Body["schedule"] as JsonObject, "frequency");
        set
        {
            var sc = Body["schedule"] as JsonObject ?? new JsonObject();
            sc["frequency"] = value ?? "";
            Body["schedule"] = sc;
        }
    }

    public JsonObject? AlertTemplate => (Body["detectionAction"] as JsonObject)?["alertTemplate"] as JsonObject;
    public string? AlertTitle => GetString(AlertTemplate, "title");
    public string? Severity => GetString(AlertTemplate, "severity");

    /// <summary>Automated response actions configured on this detection (e.g. <c>isolateDevices</c>, <c>disableUsers</c>).</summary>
    public List<string> AutomatedActions =>
        ((Body["detectionAction"] as JsonObject)?["automatedActions"] as JsonObject ?? [])
            .Where(p => p.Value is JsonArray { Count: > 0 })
            .Select(p => p.Key)
            .OrderBy(k => k, StringComparer.OrdinalIgnoreCase)
            .ToList();

    public string ResolveRuleId()
    {
        if (!string.IsNullOrWhiteSpace(Id)) return Id.Trim();
        var bodyId = GetString(Body, "id");
        if (!string.IsNullOrWhiteSpace(bodyId)) return bodyId.Trim();
        return DeterministicGuid.FromString($"defender-detection:{DisplayName}").ToString();
    }

    public DefenderDetectionDefinition Clone() => new()
    {
        Id = Id,
        Body = (JsonObject)Body.DeepClone(),
        SourcePath = SourcePath,
        LastModifiedDateTime = LastModifiedDateTime,
        LastModifiedBy = LastModifiedBy
    };

    /// <summary>Builds the Graph v1.0 JSON payload for POST (with <paramref name="includeId"/> = true) or PATCH (false).</summary>
    public JsonObject BuildGraphPayload(bool includeId, bool liveHadDescription = false, JsonObject? liveDetectionAction = null)
    {
        var result = new JsonObject();
        if (includeId) result["id"] = ResolveRuleId();
        foreach (var prop in UpdatableProperties)
        {
            if (Body.TryGetPropertyValue(prop, out var val) && val is not null)
            {
                result[prop] = val.DeepClone();
            }
        }
        // autoDisabled is set by Defender; Graph rejects sending it back.
        if (string.Equals(GetString(result, "status"), StatusAutoDisabled, StringComparison.OrdinalIgnoreCase))
            result["status"] = StatusDisabled;
        // Normalise alertTemplate.severity to lowercase as Graph v1.0 expects.
        if ((result["detectionAction"] as JsonObject)?["alertTemplate"] is JsonObject tpl && GetString(tpl, "severity") is { Length: > 0 } sev)
            tpl["severity"] = sev.Trim().ToLowerInvariant();
        // PATCH preserves omitted properties; send empty/null explicitly when removed from the desired rule.
        if (!includeId && liveHadDescription && (!result.TryGetPropertyValue("description", out var descNode) || descNode is null))
            result["description"] = "";
        if (!includeId && liveDetectionAction is not null && result["detectionAction"] is JsonObject desAction)
        {
            foreach (var nested in new[] { "automatedActions", "organizationalScope" })
            {
                if (liveDetectionAction.ContainsKey(nested) && liveDetectionAction[nested] is not null && !desAction.ContainsKey(nested))
                    desAction[nested] = null;
            }
        }
        StripAnnotations(result);
        return result;
    }

    internal static void StripAnnotations(JsonNode? node)
    {
        if (node is JsonObject obj)
        {
            foreach (var key in obj.Select(p => p.Key).ToList())
            {
                if (key.Contains("@odata.", StringComparison.Ordinal)) obj.Remove(key);
                else StripAnnotations(obj[key]);
            }
        }
        else if (node is JsonArray arr)
        {
            foreach (var item in arr) StripAnnotations(item);
        }
    }

    internal static string? GetString(JsonObject? obj, string key) =>
        obj is not null && obj.TryGetPropertyValue(key, out var node) && node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
}
