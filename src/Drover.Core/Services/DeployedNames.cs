using Drover.Core.Models;

namespace Drover.Core.Services;

/// <summary>The resource name an item is deployed under in one workspace.</summary>
internal sealed record DeployedName(string Workspace, string Name);

/// <summary>Content whose resource name Drover derives when the source does not set one.</summary>
internal interface IDeployable
{
    string Id { get; }
    DeployedName? Deployed { get; set; }

    /// <summary>
    /// Current is the name Drover gives new content. Legacy is the name native PowerShell releases up to 0.3.0 gave the same
    /// content, or null when it is identical. Content already live under its legacy name keeps it.
    /// </summary>
    (string Current, string? Legacy) ResourceNames();
}

/// <summary>Content live under both its current and its legacy name, which happens when both tools deployed it before they agreed on names.</summary>
internal sealed record DuplicateDeployment(string ResourceType, string DisplayName, string Current, string Legacy, string? SourcePath);

/// <summary>Finds the name each item is already deployed under, so neither tool creates a second copy of the other's content.</summary>
internal static class DeployedNames
{
    internal static (string Current, string? Legacy) ForGuidNamed(string? id, string? displayName, string seed, string legacySeed)
    {
        var hasId = !string.IsNullOrWhiteSpace(id);
        var current = Guid.TryParse(id, out var parsed) ? parsed.ToString() : DeterministicGuid.FromString($"{seed}:{(hasId ? id : displayName)}").ToString();
        var legacy = hasId ? id!.Trim() : DeterministicGuid.FromString($"{legacySeed}:{displayName}").ToString();
        return (current, legacy.Equals(current, StringComparison.OrdinalIgnoreCase) ? null : legacy);
    }

    internal static (string Current, string? Legacy) ForSavedSearch(string? id, string name, string prefix, string seed, string legacySeed) =>
        !string.IsNullOrWhiteSpace(id) ? (id.Trim(), null)
        : ($"{prefix}{DeterministicGuid.FromString($"{seed}:{name}"):N}", DeterministicGuid.FromString($"{legacySeed}:{name}").ToString());

    /// <summary>The name of a resource read from a workspace, exactly as Sentinel returned it.</summary>
    internal static string LiveName(IDeployable item) =>
        item.Deployed?.Name ?? (string.IsNullOrWhiteSpace(item.Id) ? item.ResourceNames().Current : item.Id.Trim());

    internal static List<T> MarkLive<T>(List<T> items, SentinelWorkspaceTarget target) where T : IDeployable
    {
        var workspace = ReconciliationEngine.BuildWorkspaceKey(target);
        foreach (var item in items)
            if (!string.IsNullOrWhiteSpace(item.Id) && item.Deployed?.Workspace != workspace) item.Deployed = new(workspace, item.Id.Trim());
        return items;
    }

    /// <summary>Points each desired item at its live resource, preferring the current name over the legacy one.</summary>
    internal static void Adopt<T>(IEnumerable<T> desired, IEnumerable<T> live, SentinelWorkspaceTarget target, string type, Func<T, string> displayName, Func<T, string?> sourcePath, List<DuplicateDeployment>? duplicates = null) where T : IDeployable
    {
        var workspace = ReconciliationEngine.BuildWorkspaceKey(target);
        var names = new HashSet<string>(live.Select(l => LiveName(l)), StringComparer.OrdinalIgnoreCase);
        foreach (var item in desired)
        {
            var (current, legacy) = item.ResourceNames();
            var hasCurrent = names.Contains(current); var hasLegacy = legacy is not null && names.Contains(legacy);
            item.Deployed = new(workspace, hasLegacy && !hasCurrent ? legacy! : current);
            if (hasCurrent && hasLegacy) duplicates?.Add(new(type, displayName(item), current, legacy!, sourcePath(item)));
        }
    }

    internal static void Clear(DroverBundle bundle)
    {
        foreach (var item in All(bundle)) item.Deployed = null;
    }

    /// <summary>Every name that belongs to a bundle item, so state written by an older release never makes it look orphaned.</summary>
    internal static IEnumerable<string> StateKeys(DroverBundle bundle)
    {
        static IEnumerable<string> Keys(string type, IEnumerable<IDeployable> items) =>
            items.Select(i => i.ResourceNames()).SelectMany(n => n.Legacy is null ? [n.Current] : new[] { n.Current, n.Legacy }).Select(n => $"{type}:{n}");
        return Keys("AnalyticRule", bundle.AnalyticRules).Concat(Keys("HuntingQuery", bundle.HuntingQueries)).Concat(Keys("KqlParser", bundle.Parsers))
            .Concat(Keys("AutomationRule", bundle.AutomationRules)).Concat(Keys("Workbook", bundle.Workbooks));
    }

    /// <summary>Resolves names for a deploy that did not build its own plan. Lists only the resource types that could have a legacy copy.</summary>
    internal static async Task AdoptAsync(DroverBundle bundle, Client.ISentinelClient client, CancellationToken ct)
    {
        var workspace = ReconciliationEngine.BuildWorkspaceKey(client.Target);
        async Task One<T>(List<T> desired, Func<Task<List<T>>> list) where T : IDeployable
        {
            if (desired.All(d => d.Deployed?.Workspace == workspace)) return;
            var live = desired.Any(d => d.ResourceNames().Legacy is not null) ? await list() : [];
            Adopt(desired, live, client.Target, "", _ => "", _ => null);
        }
        await One(bundle.AnalyticRules, () => client.ListAnalyticRulesAsync(ct));
        await One(bundle.HuntingQueries, () => client.ListHuntingQueriesAsync(ct));
        await One(bundle.Parsers, () => client.ListParsersAsync(ct));
        await One(bundle.AutomationRules, () => client.ListAutomationRulesAsync(ct));
        await One(bundle.Workbooks, () => client.ListWorkbooksAsync(ct));
    }

    /// <summary>Resolves the name for a single write. A failed lookup throws rather than risk a duplicate.</summary>
    internal static async Task<string> ResolveForWriteAsync(IDeployable item, SentinelWorkspaceTarget target, Func<string, Task<bool>> exists)
    {
        var workspace = ReconciliationEngine.BuildWorkspaceKey(target);
        if (item.Deployed is { } known && known.Workspace == workspace) return known.Name;
        var (current, legacy) = item.ResourceNames();
        var name = legacy is not null && !await exists(current) && await exists(legacy) ? legacy : current;
        item.Deployed = new(workspace, name);
        return name;
    }

    private static IEnumerable<IDeployable> All(DroverBundle b) =>
        b.AnalyticRules.Cast<IDeployable>().Concat(b.HuntingQueries).Concat(b.Parsers).Concat(b.AutomationRules).Concat(b.Workbooks);
}
