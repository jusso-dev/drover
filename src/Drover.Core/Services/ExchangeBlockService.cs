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

        static string KeyOf(ExchangeBlockEntry e) => $"{ExchangeDomainLoader.NormalizeListType(e.ListType)}:{e.Value}";
        try
        {
            var blockBatches = toBlock.GroupBy(e => ExchangeDomainLoader.NormalizeListType(e.ListType), StringComparer.OrdinalIgnoreCase).ToList();
            foreach (var group in blockBatches)
                await RunAsync(group.ToList(), e => e.Value, group.Key, true, (part, token) => client!.BlockSendersAsync(part, token), e => summary.Results.Add(new("ExchangeBlockDomain", KeyOf(e), e.Value, true, options.DryRun ? "WouldBlock" : "Blocked", e.Notes)));
            foreach (var (lt, vals) in toRemoveByType)
                await RunAsync(vals, v => v, lt, false, (part, token) => client!.RemoveBlockedSendersAsync(part, lt, token), v => summary.Results.Add(new("ExchangeBlockDomain", $"{lt}:{v}", v, true, options.DryRun ? "WouldUnblock" : "Unblocked")));
        }
        finally
        {
            // Also after a failure or when the run is stopped: what is done has to be known to a later --prune
            if (!options.DryRun && !string.IsNullOrWhiteSpace(options.StatePath) && client is not null) SaveState();
        }

        // Sends the entries in batches. Exchange refuses a whole batch for one entry it does not accept, so such a batch is split until only those are left.
        async Task RunAsync<T>(List<T> items, Func<T, string> value, string listType, bool block, Func<List<T>, CancellationToken, Task> send, Action<T> succeeded)
        {
            if (options.DryRun) { items.ForEach(succeeded); return; }
            var failed = new List<(T Item, string Message)>(); string? stopped = client is null ? "Exchange Online client is required for live execution." : null;
            async Task SendAsync(List<T> part)
            {
                if (stopped is not null) { failed.AddRange(part.Select(i => (i, stopped))); return; }
                try { await send(part, ct); part.ForEach(succeeded); }
                catch (ExchangeApiException ex) when (part.Count > 1 && (int)ex.StatusCode is >= 400 and < 500 and not (401 or 403 or 408 or 429))
                {
                    await SendAsync(part.GetRange(0, part.Count / 2)); await SendAsync(part.GetRange(part.Count / 2, part.Count - part.Count / 2));
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
                {
                    failed.AddRange(part.Select(i => (i, ex.Message)));
                    if (ex is ExchangeApiException { StatusCode: System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden }) stopped = ex.Message;
                }
            }
            for (var i = 0; i < items.Count; i += ExchangeOnlineRestClient.DefaultBatchSize) await SendAsync(items.GetRange(i, Math.Min(ExchangeOnlineRestClient.DefaultBatchSize, items.Count - i)));
            if (failed.Count == 0) return;

            // Part of a refused batch may have been carried out, and doing it again is refused as well, so look before calling it a failure
            HashSet<string>? live = null;
            if (stopped is null)
                try { live = (await client!.ListBlockedSendersAsync(listType, ct)).Select(i => i.Value.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase); }
                catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { }
            foreach (var (item, message) in failed)
                if (live is not null && live.Contains(value(item)) == block) succeeded(item);
                else summary.Results.Add(new("ExchangeBlockDomain", $"{listType}:{value(item)}", value(item), false, "Failed", message));
        }

        void SaveState()
        {
            state ??= new DroverStateManifest();
            if (string.IsNullOrWhiteSpace(state.WorkspaceKey)) state.WorkspaceKey = $"exchange/{client!.Target.ResolvedTenantSegment}".ToLowerInvariant();
            var touchedTypes = entries.Select(e => ExchangeDomainLoader.NormalizeListType(e.ListType)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (touchedTypes.Count == 0) touchedTypes.Add(ExchangeDomainLoader.NormalizeListType(options.ListType));
            var succeededKeys = summary.Results.Where(r => r.Succeeded).Select(r => r.ResourceId).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var lt in touchedTypes)
            {
                // Tracked before: until it is unblocked. New: once it is blocked
                var tracked = (state.ExchangeBlockedEntries.GetValueOrDefault(lt) ?? []).ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (var e in entries.Where(e => !e.Remove && KeyOf(e).StartsWith($"{lt}:", StringComparison.OrdinalIgnoreCase) && succeededKeys.Contains(KeyOf(e)))) tracked.Add(e.Value);
                foreach (var item in plan.Items.Where(i => i.ResourceId.StartsWith($"{lt}:", StringComparison.OrdinalIgnoreCase)))
                    if ((item.Operation == PlanOperation.Delete && succeededKeys.Contains(item.ResourceId)) || (item.Operation == PlanOperation.Unchanged && entryLookup.TryGetValue(item.ResourceId, out var gone) && gone.Remove)) tracked.Remove(item.ResourceId[(lt.Length + 1)..]);
                // No longer wanted and not live either, so there is nothing left to track
                var known = plan.Items.Select(i => i.ResourceId).ToHashSet(StringComparer.OrdinalIgnoreCase);
                tracked.RemoveWhere(v => !known.Contains($"{lt}:{v}"));
                state.ExchangeBlockedEntries[lt] = tracked.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
            }
            ReconciliationEngine.SaveState(options.StatePath!, state);
        }

        summary.CompletedAt = DateTimeOffset.UtcNow;
        return summary;
    }
}
