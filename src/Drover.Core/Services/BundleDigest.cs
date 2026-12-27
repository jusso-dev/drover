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

    // The name before any workspace lookup, so planning against a workspace gives the same fingerprint as loading the files
    private static string Name(IDeployable item) => item.ResourceNames().Current;
}
