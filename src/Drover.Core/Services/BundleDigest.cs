using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Services;

/// <summary>
/// A fingerprint of everything a bundle would deploy. A reviewed plan records it, so content that changed after the review is not
/// deployed under that approval. It leaves out file paths and times of day, which differ between two loads of the same files.
/// </summary>
public static class BundleDigest
{
    public static string Compute(DroverBundle b)
    {
        var lines = new List<string>();
        void Add(string type, string name, JsonNode? body) => lines.Add($"{type}|{name}|{ReconciliationEngine.CanonicalizeNode(body)}");

        foreach (var s in b.ContentHubSolutions) Add("ContentHubSolution", s.ContentId, JsonSerializer.SerializeToNode(s));
        foreach (var r in b.AnalyticRules) Add("AnalyticRule", Name(r), SentinelPayloadBuilder.BuildAnalyticRulePayload(r));
        foreach (var d in b.DefenderDetections) Add("DefenderDetection", d.ResolveRuleId(), ReconciliationEngine.CanonicalizeDefenderBody(d));
        foreach (var h in b.HuntingQueries) Add("HuntingQuery", Name(h), SentinelPayloadBuilder.BuildHuntingQueryPayload(h));
        foreach (var p in b.Parsers) Add("KqlParser", Name(p), SentinelPayloadBuilder.BuildKqlParserPayload(p));
        foreach (var a in b.AutomationRules) Add("AutomationRule", Name(a), SentinelPayloadBuilder.BuildAutomationRulePayload(a));
        foreach (var w in b.Workbooks) Add("Workbook", Name(w), JsonSerializer.SerializeToNode(new { w.DisplayName, w.Category, w.Version, w.Tags, w.SerializedData }));
        foreach (var w in b.Watchlists)
        {
            Add("Watchlist", w.Alias, SentinelPayloadBuilder.BuildWatchlistPayload(w));
            foreach (var row in w.Items) Add("WatchlistRow", w.Alias, SentinelPayloadBuilder.BuildWatchlistItemPayload(row));
        }
        foreach (var e in b.ExchangeBlockedDomains) Add("ExchangeBlockDomain", $"{e.ListType}:{e.Value}", JsonSerializer.SerializeToNode(new { e.Remove, e.Notes }));
        // A live feed changes by the hour, and the plan only ever showed how many indicators there were
        if (!b.HasLiveThreatFeeds)
            foreach (var i in b.ThreatIntelIndicators) Add("ThreatIntel", i.ResolveStixId(), JsonSerializer.SerializeToNode(new { i.Pattern, i.Revoked, i.Confidence, i.TlpLevel, i.Source, i.Labels }));

        lines.Sort(StringComparer.Ordinal);
        return ReconciliationEngine.ComputeSha256Hex(string.Join('\n', lines));
    }

    /// <summary>Throws unless <paramref name="bundle"/> is what the plan was reviewed for.</summary>
    public static void EnsureCovered(SignedPlanArtifact plan, DroverBundle bundle)
    {
        if (string.IsNullOrWhiteSpace(plan.ContentSha256))
            throw new InvalidOperationException("The reviewed plan does not record which content it covers, because an older Drover version made it. Create the plan again and have it reviewed.");
        if (!plan.ContentSha256.Trim().Equals(Compute(bundle), StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The content has changed since this plan was reviewed, so it was not deployed. Create a new plan and have it reviewed.");
    }

    /// <summary>
    /// Throws when the workspace changed after the review in a way that the approved changes would overwrite. What is already as the plan
    /// wants it does not count, so a plan that was only partly applied can be used again. Deletions are compared when they would be
    /// carried out, by the settings of the resource; rows of a watchlist are not.
    /// </summary>
    public static async Task EnsureWorkspaceUnchangedAsync(DeploymentPlan reviewed, DroverBundle bundle, ISentinelClient? client, bool skipExistingEnabled, DroverStateManifest? state = null, bool prune = false, CancellationToken ct = default, IDefenderClient? defenderClient = null)
    {
        static string Key(PlanItem i) => $"{i.ResourceType}:{i.ResourceId}";
        static string Live(PlanItem i) => string.Join('\n', (i.Changes ?? []).Select(c => $"{c.Field}|{c.Before}|{c.UnifiedDiff}").Order(StringComparer.Ordinal));
        var now = (await new BundleOrchestrator().BuildPlanAsync(bundle, client, state, prune, skipExistingEnabled, ct, defenderClient)).Items.GroupBy(Key, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var changed = new List<string>();
        foreach (var item in reviewed.Items.Where(i => i.Operation is PlanOperation.Create or PlanOperation.Update or PlanOperation.Replace))
        {
            if (!now.TryGetValue(Key(item), out var current) || current.Operation is PlanOperation.Unchanged or PlanOperation.Skip) continue;
            var what = SolutionVersions.OffersAnother(item, current) ? "is not offered in the reviewed version any more" : item.Operation == PlanOperation.Create ? (current.Operation == PlanOperation.Create ? null : "exists now")
                : current.Operation == PlanOperation.Create ? "was deleted"
                : Live(item) == Live(current) ? null : "was changed";
            if (what is not null) changed.Add($"{item.ResourceType} '{item.DisplayName}' {what}");
        }
        if (prune)
            foreach (var item in reviewed.Items.Where(i => i.Operation == PlanOperation.Delete && i.LiveDigest is not null))
                if (now.TryGetValue(Key(item), out var current) && current.LiveDigest is { } live && live != item.LiveDigest) changed.Add($"{item.ResourceType} '{item.DisplayName}', which would be deleted, was changed");
        if (changed.Count > 0)
            throw new InvalidOperationException($"The workspace has changed since this plan was reviewed, so nothing was deployed: {string.Join("; ", changed.Take(10))}{(changed.Count > 10 ? $"; and {changed.Count - 10} more" : "")}. Create a new plan and have it reviewed.");
    }

    // The name before any workspace lookup, so planning against a workspace gives the same fingerprint as loading the files
    private static string Name(IDeployable item) => item.ResourceNames().Current;
}
