using Drover.Core.Models;

namespace Drover.Core.Services;

/// <summary>The resource name an item is deployed under in one workspace.</summary>
internal sealed record DeployedName(string Workspace, string Name);

/// <summary>Content whose resource name Drover derives when the source does not set one.</summary>
internal interface IDeployable
{
    string Id { get; }
    string DisplayName { get; }
    DeployedName? Deployed { get; set; }

    /// <summary>
    /// Current is the name Drover gives new content. Legacy holds the other names earlier PowerShell releases gave the same
    /// content, newest first. Content already live under a legacy name keeps it.
    /// </summary>
    (string Current, string[] Legacy) ResourceNames();

    /// <summary>
    /// Names earlier PowerShell releases gave an item whose ID is a template formula such as [newGuid()]. Other items got the same
    /// ones, so what is live under them is only this item when the title matches as well.
    /// </summary>
    string[] SharedNames() => [];
}

/// <summary>Content live under more than one of its names, which happens when both tools deployed it before they agreed on names.</summary>
internal sealed record DuplicateDeployment(string ResourceType, string DisplayName, string Current, string Legacy, string? SourcePath);

/// <summary>Finds the name each item is already deployed under, so neither tool creates a second copy of the other's content.</summary>
internal static class DeployedNames
{
    internal static (string Current, string[] Legacy) ForGuidNamed(string? id, string? displayName, string seed, string legacySeed)
    {
        var hasId = !string.IsNullOrWhiteSpace(id);
        var current = Guid.TryParse(id, out var parsed) ? parsed.ToString() : DeterministicGuid.FromString($"{seed}:{(hasId ? id : displayName)}").ToString();
        var legacy = hasId ? id!.Trim() : DeterministicGuid.FromString($"{legacySeed}:{displayName}").ToString();
        return (current, legacy.Equals(current, StringComparison.OrdinalIgnoreCase) ? [] : [legacy]);
    }

    internal static (string Current, string[] Legacy) ForSavedSearch(string? id, string name, string prefix, string seed, string legacySeed, string[]? former = null)
    {
        var current = !string.IsNullOrWhiteSpace(id) ? id.Trim() : $"{prefix}{DeterministicGuid.FromString($"{seed}:{name}"):N}";
        var legacy = former ?? (!string.IsNullOrWhiteSpace(id) ? [] : [DeterministicGuid.FromString($"{legacySeed}:{name}").ToString()]);
        return (current, [.. legacy.Where(l => !l.Equals(current, StringComparison.OrdinalIgnoreCase))]);
    }

    /// <summary>The name of a resource read from a workspace, exactly as Sentinel returned it.</summary>
    internal static string LiveName(IDeployable item) =>
        item.Deployed?.Name ?? (string.IsNullOrWhiteSpace(item.Id) ? item.ResourceNames().Current : item.Id.Trim());

    internal static string[] FormulaNames(string? formula, string? seed) =>
        string.IsNullOrEmpty(formula) ? [] : seed is null ? [formula] : [DeterministicGuid.FromString($"{seed}:{formula}").ToString(), formula];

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
        var titles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var l in live) titles[LiveName(l)] = l.DisplayName;
        var items = desired.ToList();
        // A name one item uses now, or has just been matched to, cannot also be an earlier name of another
        var taken = new HashSet<string>(items.Select(i => i.ResourceNames().Current), StringComparer.OrdinalIgnoreCase);
        foreach (var item in items)
        {
            var (current, legacy) = item.ResourceNames();
            var found = legacy.Where(titles.ContainsKey).Concat(item.SharedNames().Where(s => titles.TryGetValue(s, out var title) && title == item.DisplayName)).Where(l => !taken.Contains(l)).ToList();
            if (titles.ContainsKey(current)) found.Insert(0, current);
            item.Deployed = new(workspace, found.FirstOrDefault() ?? current);
            taken.UnionWith(found);
            foreach (var other in found.Skip(1)) duplicates?.Add(new(type, displayName(item), found[0], other, sourcePath(item)));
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
            items.SelectMany(i => i.ResourceNames() is var n ? n.Legacy.Prepend(n.Current).Concat(i.SharedNames()) : []).Select(n => $"{type}:{n}");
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
            var live = desired.Any(d => d.ResourceNames().Legacy.Length > 0 || d.SharedNames().Length > 0) ? await list() : [];
            Adopt(desired, live, client.Target, "", _ => "", _ => null);
        }
        await One(bundle.AnalyticRules, () => client.ListAnalyticRulesAsync(ct));
        await One(bundle.HuntingQueries, () => client.ListHuntingQueriesAsync(ct));
        await One(bundle.Parsers, () => client.ListParsersAsync(ct));
        await One(bundle.AutomationRules, () => client.ListAutomationRulesAsync(ct));
        await One(bundle.Workbooks, () => client.ListWorkbooksAsync(ct));
    }

    /// <summary>
    /// Resolves the name for a single write. The lookup gives the title of what is live under a name, or null when nothing is. A
    /// failed lookup throws rather than risk a duplicate.
    /// </summary>
    internal static async Task<string> ResolveForWriteAsync(IDeployable item, SentinelWorkspaceTarget target, Func<string, Task<string?>> titleOf)
    {
        var workspace = ReconciliationEngine.BuildWorkspaceKey(target);
        if (item.Deployed is { } known && known.Workspace == workspace) return known.Name;
        var (current, legacy) = item.ResourceNames();
        var name = current; var shared = item.SharedNames();
        if (legacy.Length + shared.Length > 0 && await titleOf(current) is null)
            foreach (var old in legacy.Concat(shared))
                if (await titleOf(old) is { } title && (legacy.Contains(old) || title == item.DisplayName)) { name = old; break; }
        item.Deployed = new(workspace, name);
        return name;
    }

    private static IEnumerable<IDeployable> All(DroverBundle b) =>
        b.AnalyticRules.Cast<IDeployable>().Concat(b.HuntingQueries).Concat(b.Parsers).Concat(b.AutomationRules).Concat(b.Workbooks);
}
