using System.Net;
using System.Text.Json.Nodes;
using Drover.Core.Loaders;
using Drover.Core.Models;

namespace Drover.Core.Client;

public sealed class InMemoryDefenderClient : IDefenderClient
{
    private readonly Lock _gate = new();
    public DefenderTenantTarget Target { get; }
    public List<DefenderDetectionDefinition> Detections { get; } = [];
    public List<string> WriteCalls { get; } = [];
    public HashSet<string> FailOnDisplayNames { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>When set, every read fails with this HTTP status (simulating 401/403 permission failures).</summary>
    public HttpStatusCode? FailListWithStatus { get; set; }

    public InMemoryDefenderClient(string tenantId = "00000000-0000-0000-0000-000000000000") =>
        Target = new DefenderTenantTarget { TenantId = tenantId };

    private void ThrowIfListBlocked()
    {
        if (FailListWithStatus is { } status)
            throw new DefenderApiException(status, "GET", $"{Target.GraphEndpoint}{DefenderRestClient.DetectionRulesRelativePath}",
                "{\"error\":{\"code\":\"Authorization_RequestDenied\",\"message\":\"Insufficient privileges to complete the operation.\"}}",
                "Authorization_RequestDenied",
                "Grant CustomDetection.Read.All (or CustomDetection.ReadWrite.All) with admin consent.");
    }

    public Task<List<DefenderDetectionDefinition>> ListDetectionRulesAsync(CancellationToken ct = default)
    {
        lock (_gate)
        {
            ThrowIfListBlocked();
            return Task.FromResult(Detections.Select(d => d.Clone()).OrderBy(d => d.DisplayName, StringComparer.OrdinalIgnoreCase).ToList());
        }
    }

    public Task<DefenderDetectionDefinition?> GetDetectionRuleAsync(string id, CancellationToken ct = default)
    {
        lock (_gate)
        {
            ThrowIfListBlocked();
            var match = Detections.FirstOrDefault(d => d.ResolveRuleId().Equals(id, StringComparison.OrdinalIgnoreCase));
            return Task.FromResult(match?.Clone());
        }
    }

    public Task<DefenderDetectionDefinition> CreateDetectionRuleAsync(DefenderDetectionDefinition rule, CancellationToken ct = default)
    {
        lock (_gate)
        {
            var id = rule.ResolveRuleId();
            WriteCalls.Add($"CreateDefenderDetection:{rule.DisplayName}");
            if (FailOnDisplayNames.Contains(rule.DisplayName))
                throw new DefenderApiException(HttpStatusCode.BadRequest, "POST", $"{Target.GraphEndpoint}{DefenderRestClient.DetectionRulesRelativePath}",
                    $"{{\"error\":{{\"code\":\"BadRequest\",\"message\":\"Simulated Graph rejection for '{rule.DisplayName}'.\"}}}}");
            if (Detections.Any(d => d.ResolveRuleId().Equals(id, StringComparison.OrdinalIgnoreCase)))
                throw new DefenderApiException(HttpStatusCode.Conflict, "POST", $"{Target.GraphEndpoint}{DefenderRestClient.DetectionRulesRelativePath}",
                    $"{{\"error\":{{\"code\":\"Conflict\",\"message\":\"Detection rule '{id}' already exists.\"}}}}");
            var stored = DefenderDetectionLoader.FromLiveGraphObject(rule.BuildGraphPayload(includeId: true));
            stored.LastModifiedDateTime = DateTimeOffset.UtcNow;
            Detections.Add(stored);
            return Task.FromResult(stored.Clone());
        }
    }

    public Task<DefenderDetectionDefinition> UpdateDetectionRuleAsync(string id, DefenderDetectionDefinition rule, DefenderDetectionDefinition? live = null, CancellationToken ct = default)
    {
        lock (_gate)
        {
            WriteCalls.Add($"UpdateDefenderDetection:{rule.DisplayName}");
            if (FailOnDisplayNames.Contains(rule.DisplayName))
                throw new DefenderApiException(HttpStatusCode.BadRequest, "PATCH", $"{Target.GraphEndpoint}{DefenderRestClient.DetectionRulesRelativePath}/{id}",
                    $"{{\"error\":{{\"code\":\"BadRequest\",\"message\":\"Simulated Graph rejection for '{rule.DisplayName}'.\"}}}}");
            var idx = Detections.FindIndex(d => d.ResolveRuleId().Equals(id, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
                throw new DefenderApiException(HttpStatusCode.NotFound, "PATCH", $"{Target.GraphEndpoint}{DefenderRestClient.DetectionRulesRelativePath}/{id}",
                    $"{{\"error\":{{\"code\":\"NotFound\",\"message\":\"Detection rule '{id}' was not found.\"}}}}");
            var existing = Detections[idx];
            var patch = rule.BuildGraphPayload(includeId: false, liveHadDescription: !string.IsNullOrWhiteSpace(existing.Description));
            var merged = existing.BuildGraphPayload(includeId: true);
            foreach (var (k, v) in patch) merged[k] = v?.DeepClone();
            var stored = DefenderDetectionLoader.FromLiveGraphObject(merged);
            stored.LastModifiedDateTime = DateTimeOffset.UtcNow;
            Detections[idx] = stored;
            return Task.FromResult(stored.Clone());
        }
    }

    public Task DeleteDetectionRuleAsync(string id, CancellationToken ct = default)
    {
        lock (_gate)
        {
            WriteCalls.Add($"DeleteDefenderDetection:{id}");
            Detections.RemoveAll(d => d.ResolveRuleId().Equals(id, StringComparison.OrdinalIgnoreCase));
            return Task.CompletedTask;
        }
    }

    public Task<List<JsonObject>> ListRawDetectionRulesAsync(CancellationToken ct = default)
    {
        lock (_gate)
        {
            ThrowIfListBlocked();
            return Task.FromResult(Detections.Select(d => d.BuildGraphPayload(includeId: true)).ToList());
        }
    }

    public Dictionary<string, List<JsonObject>> GraphCollections { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, JsonObject> GraphObjects { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Task<List<JsonObject>> ListGraphCollectionAsync(string relativePath, CancellationToken ct = default)
    {
        lock (_gate)
        {
            ThrowIfListBlocked();
            var key = relativePath.TrimEnd('/');
            if (GraphCollections.TryGetValue(key, out var items))
                return Task.FromResult(items.Select(o => (JsonObject)o.DeepClone()).ToList());
            var qIdx = key.IndexOf('?');
            if (qIdx > 0 && GraphCollections.TryGetValue(key[..qIdx], out var baseItems))
                return Task.FromResult(baseItems.Select(o => (JsonObject)o.DeepClone()).ToList());
            return Task.FromResult(new List<JsonObject>());
        }
    }

    public Task<JsonObject?> GetGraphObjectAsync(string relativePath, CancellationToken ct = default)
    {
        lock (_gate)
        {
            ThrowIfListBlocked();
            var key = relativePath.TrimEnd('/');
            return Task.FromResult(GraphObjects.TryGetValue(key, out var obj) ? (JsonObject?)obj.DeepClone() : null);
        }
    }

    public async Task PutRawDetectionRuleAsync(string id, JsonObject rawRule, bool exists, CancellationToken ct = default)
    {
        var def = DefenderDetectionLoader.FromLiveGraphObject(rawRule);
        def.Id = id;
        if (exists) await UpdateDetectionRuleAsync(id, def, null, ct);
        else await CreateDetectionRuleAsync(def, ct);
    }
}
