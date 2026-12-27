using System.Diagnostics;
using System.Globalization;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

public sealed class ExchangeSyncOptions
{
    public bool DryRun { get; set; }
    public bool Force { get; set; }
    public bool Prune { get; set; }
    /// <summary>When true along with <see cref="Prune"/>, allows removing live Exchange block entries even without a state manifest.</summary>
    public bool PruneUnmanaged { get; set; }
    public string? StatePath { get; set; }
    public int? MaxChanges { get; set; }
    public string ListType { get; set; } = "Sender";
    public bool SkipValidation { get; set; }
    public HashSet<string> ProtectedDomains { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public static class ExchangeBlockService
{
    public static async Task<DeploymentPlan> BuildPlanAsync(
        IReadOnlyList<ExchangeBlockEntry> entries,
        IExchangeOnlineClient? client = null,
        DroverStateManifest? state = null,
        ExchangeSyncOptions? options = null,
        CancellationToken ct = default)
    {
        options ??= new ExchangeSyncOptions();
        var validator = new ContentValidator();
        var validation = new ValidationReport();
        foreach (var e in entries) validator.ValidateExchangeBlockEntry(e, validation, options.ProtectedDomains);

        var plan = new DeploymentPlan
        {
            OfflineMode = client is null,
            WorkspaceName = client is null ? null : $"Exchange ({client.Target.ResolvedTenantSegment})",
            Validation = validation
        };

        var listTypes = entries.Select(e => ExchangeDomainLoader.NormalizeListType(e.ListType)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (listTypes.Count == 0) listTypes.Add(ExchangeDomainLoader.NormalizeListType(options.ListType));
        var activeListTypes = new HashSet<string>(listTypes, StringComparer.OrdinalIgnoreCase);

        var liveByType = new Dictionary<string, Dictionary<string, ExchangeBlockItemInfo>>(StringComparer.OrdinalIgnoreCase);
        if (client is not null)
        {
            foreach (var lt in listTypes)
            {
                var live = await client.ListBlockedSendersAsync(lt, ct);
                liveByType[lt] = live.GroupBy(i => i.Value.Trim(), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            }
        }

        var desiredActive = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in entries)
        {
            var lt = ExchangeDomainLoader.NormalizeListType(e.ListType);
            var key = $"{lt}:{e.Value}";
            var liveMap = liveByType.GetValueOrDefault(lt);
            ExchangeBlockItemInfo? cur = null;
            var existsLive = liveMap is not null && liveMap.TryGetValue(e.Value, out cur);

            if (e.Remove)
            {
                if (client is null || existsLive)
                    plan.Items.Add(new("ExchangeBlockDomain", key, e.Value, PlanOperation.Delete, client is null ? $"Unblock {e.EntryType} in Exchange TABL ({lt})" : "Remove existing Exchange TABL block entry", e.SourcePath));
                else
                    plan.Items.Add(new("ExchangeBlockDomain", key, e.Value, PlanOperation.Unchanged, "Already absent from Exchange TABL", e.SourcePath));
                continue;
            }

            desiredActive.Add(key);
            if (existsLive)
            {
                plan.Items.Add(new("ExchangeBlockDomain", key, e.Value, options.Force ? PlanOperation.Update : PlanOperation.Unchanged,
                    options.Force ? "Force re-block in Exchange TABL" : $"Already blocked in Exchange TABL{(cur?.ExpirationDate is { } exp ? $" (expires {exp.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)})" : " (no expiration)")}", e.SourcePath));
            }
            else
            {
                var expText = e.ExpirationDate.HasValue ? $"expires {e.ExpirationDate.Value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}" : "no expiration";
                plan.Items.Add(new("ExchangeBlockDomain", key, e.Value, PlanOperation.Create, $"Block {e.EntryType} in Exchange TABL ({lt}, {expText})", e.SourcePath));
            }
        }

        // Orphan / prune handling: only prune Drover-tracked entries from state unless PruneUnmanaged is explicitly set
        if (state is { ExchangeBlockedEntries.Count: > 0 })
        {
            foreach (var (lt, trackedValues) in state.ExchangeBlockedEntries)
            {
                var normLt = ExchangeDomainLoader.NormalizeListType(lt);
                if (!activeListTypes.Contains(normLt)) continue;
                var liveMap = liveByType.GetValueOrDefault(normLt);
                foreach (var val in trackedValues)
                {
                    var key = $"{normLt}:{val}";
                    if (desiredActive.Contains(key)) continue;
                    if (client is not null && (liveMap is null || !liveMap.ContainsKey(val))) continue;
                    plan.Items.Add(new("ExchangeBlockDomain", key, val, options.Prune ? PlanOperation.Delete : PlanOperation.Skip,
                        options.Prune ? "Removed from repo block list [will prune]" : "Removed from repo block list [pass --prune to unblock]"));
                }
            }
        }
        else if (options.Prune && options.PruneUnmanaged && client is not null)
        {
            foreach (var (lt, liveMap) in liveByType)
                foreach (var (val, item) in liveMap)
                {
                    if (item.SysManaged) continue;
                    var key = $"{lt}:{val}";
                    if (!desiredActive.Contains(key))
                        plan.Items.Add(new("ExchangeBlockDomain", key, val, PlanOperation.Delete, "Unmanaged live block entry [will prune via --prune-unmanaged]"));
                }
        }

        return plan;
    }

    public static async Task<DeploymentSummary> ApplyAsync(
        IReadOnlyList<ExchangeBlockEntry> entries,
        IExchangeOnlineClient? client,
        ExchangeSyncOptions? options = null,
        CancellationToken ct = default)
    {
        options ??= new ExchangeSyncOptions();
        if (options.MaxChanges is < 0)
            throw new ArgumentOutOfRangeException(nameof(options), $"MaxChanges must be a non-negative integer (got {options.MaxChanges.Value}).");
        var summary = new DeploymentSummary { DryRun = options.DryRun, StartedAt = DateTimeOffset.UtcNow };
        using var stateLock = options.DryRun ? null : StateLock.Acquire(options.StatePath);
        var state = !string.IsNullOrWhiteSpace(options.StatePath) ? ReconciliationEngine.LoadState(options.StatePath) : null;
        var plan = await BuildPlanAsync(entries, client, state, options, ct);

        if (!options.SkipValidation && !plan.Validation.IsValid)
        {
            foreach (var err in plan.Validation.Issues.Where(i => i.Severity == ValidationSeverity.Error))
                summary.Results.Add(new("ExchangeBlockDomain", err.Code, err.ResourceName, false, "Failed", err.Message));
            summary.CompletedAt = DateTimeOffset.UtcNow;
            return summary;
        }

        if (options.MaxChanges.HasValue && plan.TotalChangeCount > options.MaxChanges.Value)
            throw new InvalidOperationException($"Blast-radius guardrail triggered: Exchange plan contains {plan.TotalChangeCount} change(s), exceeding --max-changes {options.MaxChanges.Value}. Review the plan or raise --max-changes.");

        var entryLookup = entries.GroupBy(e => $"{ExchangeDomainLoader.NormalizeListType(e.ListType)}:{e.Value}", StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var toBlock = new List<ExchangeBlockEntry>();
        var toRemoveByType = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

        foreach (var item in plan.Items)
        {
            if (item.Operation is PlanOperation.Unchanged or PlanOperation.Skip)
            {
                summary.Results.Add(new("ExchangeBlockDomain", item.ResourceId, item.DisplayName, true, "Skipped", item.Reason));
            }
            else if (item.Operation is PlanOperation.Create or PlanOperation.Update)
            {
                if (entryLookup.TryGetValue(item.ResourceId, out var entry)) toBlock.Add(entry);
            }
            else if (item.Operation == PlanOperation.Delete)
            {
                var sep = item.ResourceId.IndexOf(':');
                var lt = sep > 0 ? item.ResourceId[..sep] : options.ListType;
                var val = sep > 0 ? item.ResourceId[(sep + 1)..] : item.DisplayName;
                if (!toRemoveByType.TryGetValue(lt, out var list)) toRemoveByType[lt] = list = [];
                list.Add(val);
            }
        }

        if (toBlock.Count > 0)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                if (!options.DryRun)
                {
                    if (client is null) throw new InvalidOperationException("Exchange Online client is required for live execution.");
                    await client.BlockSendersAsync(toBlock, ct);
                }
                foreach (var e in toBlock)
                {
                    var key = $"{ExchangeDomainLoader.NormalizeListType(e.ListType)}:{e.Value}";
                    summary.Results.Add(new("ExchangeBlockDomain", key, e.Value, true, options.DryRun ? "WouldBlock" : "Blocked", e.Notes, sw.Elapsed));
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                foreach (var e in toBlock)
                {
                    var key = $"{ExchangeDomainLoader.NormalizeListType(e.ListType)}:{e.Value}";
                    summary.Results.Add(new("ExchangeBlockDomain", key, e.Value, false, "Failed", ex.Message, sw.Elapsed));
                }
            }
        }

        foreach (var (lt, vals) in toRemoveByType)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                if (!options.DryRun)
                {
                    if (client is null) throw new InvalidOperationException("Exchange Online client is required for live execution.");
                    await client.RemoveBlockedSendersAsync(vals, lt, ct);
                }
                foreach (var v in vals)
                    summary.Results.Add(new("ExchangeBlockDomain", $"{lt}:{v}", v, true, options.DryRun ? "WouldUnblock" : "Unblocked", null, sw.Elapsed));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                foreach (var v in vals)
                    summary.Results.Add(new("ExchangeBlockDomain", $"{lt}:{v}", v, false, "Failed", ex.Message, sw.Elapsed));
            }
        }

        if (!options.DryRun && !string.IsNullOrWhiteSpace(options.StatePath) && summary.AllSucceeded)
        {
            state ??= new DroverStateManifest();
            if (client is not null && string.IsNullOrWhiteSpace(state.WorkspaceKey))
                state.WorkspaceKey = $"exchange/{client.Target.ResolvedTenantSegment}".ToLowerInvariant();
            var touchedTypes = entries.Select(e => ExchangeDomainLoader.NormalizeListType(e.ListType)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (touchedTypes.Count == 0) touchedTypes.Add(ExchangeDomainLoader.NormalizeListType(options.ListType));

            var unprunedByType = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in plan.Items.Where(i => i.Operation == PlanOperation.Skip))
            {
                var sep = item.ResourceId.IndexOf(':');
                var lt = sep > 0 ? ExchangeDomainLoader.NormalizeListType(item.ResourceId[..sep]) : ExchangeDomainLoader.NormalizeListType(options.ListType);
                var val = sep > 0 ? item.ResourceId[(sep + 1)..] : item.DisplayName;
                if (!unprunedByType.TryGetValue(lt, out var set)) unprunedByType[lt] = set = new(StringComparer.OrdinalIgnoreCase);
                set.Add(val);
            }

            foreach (var lt in touchedTypes)
            {
                var tracked = new HashSet<string>(
                    entries.Where(e => !e.Remove && ExchangeDomainLoader.NormalizeListType(e.ListType).Equals(lt, StringComparison.OrdinalIgnoreCase)).Select(x => x.Value),
                    StringComparer.OrdinalIgnoreCase);
                if (unprunedByType.TryGetValue(lt, out var kept))
                    foreach (var v in kept) tracked.Add(v);
                state.ExchangeBlockedEntries[lt] = tracked.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
            }
            ReconciliationEngine.SaveState(options.StatePath, state);
        }

        summary.CompletedAt = DateTimeOffset.UtcNow;
        return summary;
    }
}
