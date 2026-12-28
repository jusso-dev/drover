using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Services;

/// <summary>
/// What installing a Content Hub solution would do. Content Hub only offers the current version of a solution, so a version asked for is a
/// wish: an older one cannot be installed, and must not be taken for a change that every deployment makes again.
/// The PowerShell module has the same rules, and both are tested with tests/shared/solution-versions.json.
/// </summary>
public static class SolutionVersions
{
    public const string NotOffered = "Not found in the Content Hub catalogue, so it cannot be installed";

    /// <param name="wanted">The version asked for, if any.</param>
    /// <param name="installed">The version in the workspace, or null when the solution is not installed.</param>
    /// <param name="offered">The version in the catalogue, empty when the solution is not in it, or null when the catalogue was not read.</param>
    public static (PlanOperation Operation, string Reason) Decide(string? wanted, string? installed, string? offered)
    {
        var asked = !string.IsNullOrWhiteSpace(wanted);
        if (installed is null)
            return (PlanOperation.Create, offered is null ? "Install Content Hub solution" : offered.Length == 0 ? NotOffered
                : !asked || Same(wanted, offered) ? $"Install Content Hub solution ({offered})" : $"Install Content Hub solution ({offered}). Content Hub does not offer {wanted}, the version asked for");
        if (!asked || Same(wanted, installed)) return (PlanOperation.Unchanged, $"Installed ({installed})");
        if (Older(wanted, installed)) return (PlanOperation.Unchanged, $"Installed ({installed}), newer than {wanted}, the version asked for");
        if (offered is null || Same(wanted, offered)) return (PlanOperation.Update, $"Upgrade {installed} -> {wanted}");
        if (offered.Length == 0) return (PlanOperation.Unchanged, $"Installed ({installed}). It is no longer in the Content Hub catalogue, so it cannot be upgraded to {wanted}");
        return Older(installed, offered) ? (PlanOperation.Update, $"Upgrade {installed} -> {offered}. Content Hub does not offer {wanted}, the version asked for")
            : (PlanOperation.Unchanged, $"Installed ({installed}). Content Hub does not offer {wanted}, the version asked for");
    }

    /// <summary>The version Content Hub offers, empty when the solution is not in the catalogue, or null when that cannot be told.</summary>
    public static async Task<string?> OfferedAsync(ISentinelClient client, string contentId, CancellationToken ct = default, List<ContentHubPackageInfo>? catalogue = null)
    {
        try
        {
            catalogue ??= await client.ListContentHubCatalogAsync(null, ct);
            // The catalogue of a workspace is never empty
            if (catalogue.Count == 0) return null;
            if (catalogue.FirstOrDefault(p => p.ContentId.Equals(contentId, StringComparison.OrdinalIgnoreCase) || p.PackageId.Equals(contentId, StringComparison.OrdinalIgnoreCase)) is { } listed)
                return string.IsNullOrWhiteSpace(listed.Version) ? null : listed.Version;
            // It may be named by its product ID, which the list does not show
            if (await client.GetContentProductPackageAsync(contentId, ct) is not { } package) return "";
            return package["properties"]?["version"]?.ToString() is { Length: > 0 } version ? version : null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return null; }
    }

    /// <summary>Whether a reviewed plan item names a version, and the catalogue now offers another one or cannot be read.</summary>
    public static bool OffersAnother(PlanItem reviewed, PlanItem now) =>
        reviewed.ResourceType == "ContentHubSolution" && reviewed.Reason != "Install Content Hub solution" && reviewed.Reason != now.Reason;

    /// <summary>Why a solution cannot be installed as asked, or null. For a direct install, where nobody reads a plan first.</summary>
    public static string? Problem(string contentId, string? wanted, string? offered) =>
        offered is null ? string.IsNullOrWhiteSpace(wanted) ? null : $"The Content Hub catalogue could not be read, so version {wanted} of '{contentId}' could not be confirmed. Try again, or leave the version out."
        : offered.Length == 0 ? $"'{contentId}' was not found in the Content Hub catalogue."
        : string.IsNullOrWhiteSpace(wanted) || Same(wanted, offered) ? null
        : $"Content Hub offers version {offered} of '{contentId}', not {wanted}. Leave the version out to install it.";

    private static bool Same(string? a, string? b) => TemplateUpgradeService.ParseVersion(a) == TemplateUpgradeService.ParseVersion(b);
    private static bool Older(string? a, string? b) => TemplateUpgradeService.ParseVersion(a) < TemplateUpgradeService.ParseVersion(b);
}
