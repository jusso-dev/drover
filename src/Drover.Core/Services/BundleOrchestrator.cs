using System.Diagnostics;
using Drover.Core.Client;
using Drover.Core.Converters.Sigma;
using Drover.Core.Converters.Yara;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Validation;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace Drover.Core.Services;

public sealed class DeployOptions
{
    public bool DryRun { get; set; }
    public int MaxConcurrency { get; set; } = 4;
    public bool Force { get; set; }
    public bool Prune { get; set; }
    public DeploymentPlan? ReviewedPlan { get; set; }
    public string? StatePath { get; set; }
    public int? MaxChanges { get; set; }
    public bool SyncThreatIntelRevocations { get; set; }
    public bool SkipExistingEnabledAnalyticRules { get; set; }
}

public sealed class ExportOptions
{
    public bool EnabledOnly { get; set; }
    public bool AnalyticRulesOnly { get; set; }
}

public sealed class BundleOrchestrator
{
    private readonly SigmaToSentinelConverter _sigmaConverter = new();
    private readonly YaraToSentinelConverter _yaraConverter = new();
    private readonly ThreatIntelParser _tiParser = new();
    private readonly ContentValidator _validator = new();

    private static readonly IDeserializer YamlDeserializer = new DeserializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .IgnoreUnmatchedProperties()
        .Build();

    private static readonly ISerializer YamlSerializer = new SerializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .ConfigureDefaultValuesHandling(DefaultValuesHandling.OmitNull)
        .Build();

    public DroverManifest LoadManifest(string manifestPath)
    {
        var content = File.ReadAllText(manifestPath);
        return YamlDeserializer.Deserialize<DroverManifest>(content)
            ?? throw new InvalidOperationException($"Failed to parse Drover manifest '{manifestPath}'.");
    }

    public DroverBundle LoadBundleFromManifest(string manifestPath)
    {
        var fullManifestPath = Path.GetFullPath(manifestPath);
        var baseDir = Path.GetDirectoryName(fullManifestPath) ?? Directory.GetCurrentDirectory();
        var manifest = LoadManifest(fullManifestPath);
        return LoadBundle(manifest, baseDir);
    }

    public DroverBundle LoadBundle(DroverManifest manifest, string baseDir, WorkspaceOverlayConfig? overlay = null)
    {
        var bundle = new DroverBundle
        {
            Name = manifest.Name,
            ContentHubSolutions = [.. manifest.ContentHub]
        };

        // 1. Native Analytic Rules
        foreach (var pathSpec in manifest.AnalyticRules)
        {
            foreach (var file in ResolveFiles(baseDir, pathSpec, ".yaml", ".yml", ".json"))
            {
                bundle.AnalyticRules.AddRange(ContentLoaders.LoadAnalyticRules(file));
            }
        }

        // 2. Sigma Rules -> Sentinel Analytic Rules
        foreach (var sigmaSrc in manifest.Sigma)
        {
            string? customMapping = null;
            if (!string.IsNullOrWhiteSpace(sigmaSrc.MappingFile))
            {
                var mapPath = Path.IsPathRooted(sigmaSrc.MappingFile)
                    ? sigmaSrc.MappingFile
                    : Path.Combine(baseDir, sigmaSrc.MappingFile);
                customMapping = File.ReadAllText(mapPath);
            }

            var opts = new SigmaConversionOptions
            {
                Profile = overlay?.SigmaProfile ?? sigmaSrc.Profile ?? manifest.Defaults.SigmaProfile,
                CustomMappingYaml = customMapping,
                Enabled = overlay?.EnableRules ?? sigmaSrc.Enabled ?? manifest.Defaults.EnableImportedRules,
                QueryFrequency = sigmaSrc.QueryFrequency ?? manifest.Defaults.QueryFrequency,
                QueryPeriod = sigmaSrc.QueryPeriod ?? manifest.Defaults.QueryPeriod,
                NamePrefix = sigmaSrc.NamePrefix
            };

            foreach (var file in ResolveFiles(baseDir, sigmaSrc.Path, ".yaml", ".yml"))
            {
                bundle.AnalyticRules.AddRange(_sigmaConverter.ConvertFile(file, opts));
            }
        }

        // 3. YARA Rules -> Sentinel Analytic Rules / Hunting Queries + optional TI hashes
        foreach (var yaraSrc in manifest.Yara)
        {
            var opts = new YaraConversionOptions
            {
                TargetMode = yaraSrc.TargetMode ?? manifest.Defaults.YaraTargetMode,
                OutputKind = yaraSrc.OutputKind,
                ExtractThreatIntel = yaraSrc.ExtractThreatIntel,
                Enabled = overlay?.EnableRules ?? yaraSrc.Enabled ?? manifest.Defaults.EnableImportedRules,
                QueryFrequency = yaraSrc.QueryFrequency ?? manifest.Defaults.QueryFrequency,
                QueryPeriod = yaraSrc.QueryPeriod ?? manifest.Defaults.QueryPeriod,
                NamePrefix = yaraSrc.NamePrefix
            };

            foreach (var file in ResolveFiles(baseDir, yaraSrc.Path, ".yar", ".yara"))
            {
                var res = _yaraConverter.ConvertFile(file, opts);
                bundle.AnalyticRules.AddRange(res.AnalyticRules);
                bundle.HuntingQueries.AddRange(res.HuntingQueries);
                if (yaraSrc.ExtractThreatIntel)
                {
                    bundle.ThreatIntelIndicators.AddRange(res.ExtractedIndicators);
                }
            }
        }

        // 4. Hunting Queries
        foreach (var pathSpec in manifest.HuntingQueries)
        {
            foreach (var file in ResolveFiles(baseDir, pathSpec, ".yaml", ".yml", ".json", ".kql"))
            {
                bundle.HuntingQueries.AddRange(ContentLoaders.LoadHuntingQueries(file));
            }
        }

        // 5. Threat Intel Feeds (File or TAXII 2.1)
        foreach (var tiSrc in manifest.ThreatIntel)
        {
            var feedName = tiSrc.FeedName ?? tiSrc.Source ?? tiSrc.CollectionUrl ?? tiSrc.Path;
            var opts = new ThreatIntelParseOptions
            {
                Format = tiSrc.Format,
                Source = tiSrc.Source ?? manifest.Defaults.ThreatIntelSource,
                TlpLevel = tiSrc.TlpLevel ?? manifest.Defaults.ThreatIntelTlp,
                DefaultConfidence = tiSrc.Confidence ?? manifest.Defaults.ThreatIntelConfidence,
                DefaultValidDays = tiSrc.ValidDays ?? manifest.Defaults.ThreatIntelValidDays,
                DefaultLabels = [.. tiSrc.Labels],
                FeedName = feedName
            };

            if (tiSrc.Type.Equals("Taxii", StringComparison.OrdinalIgnoreCase))
            {
                if (string.IsNullOrWhiteSpace(tiSrc.CollectionUrl))
                {
                    bundle.LoadWarnings.Add("TAXII 2.1 threatIntel source is missing collectionUrl.");
                    continue;
                }

                try
                {
                    using var taxii = new TaxiiClient();
                    var pulled = taxii.PullCollectionAsync(tiSrc, opts).GetAwaiter().GetResult();
                    bundle.ThreatIntelIndicators.AddRange(pulled);
                }
                catch (Exception ex)
                {
                    bundle.LoadWarnings.Add($"TAXII 2.1 pull from '{tiSrc.CollectionUrl}' failed: {ex.Message}");
                }
            }
            else
            {
                foreach (var file in ResolveFiles(baseDir, tiSrc.Path, ".json", ".csv", ".txt", ".stix", ".ioc"))
                {
                    bundle.ThreatIntelIndicators.AddRange(_tiParser.ParseFile(file, opts));
                }
            }
        }

        // 6. Watchlists (with optional per-tenant CSV override)
        foreach (var wlSrc in manifest.Watchlists)
        {
            var effectivePath = wlSrc.Path;
            if (overlay?.WatchlistPathOverrides is not null &&
                overlay.WatchlistPathOverrides.TryGetValue(wlSrc.Alias, out var overridePath) &&
                !string.IsNullOrWhiteSpace(overridePath))
            {
                effectivePath = overridePath;
            }

            var resolved = Path.IsPathRooted(effectivePath) ? effectivePath : Path.Combine(baseDir, effectivePath);
            if (!File.Exists(resolved))
            {
                bundle.LoadWarnings.Add($"Watchlist file not found: {resolved}");
                continue;
            }
            bundle.Watchlists.Add(ContentLoaders.LoadWatchlist(wlSrc, resolved));
        }

        // 7. Automation Rules
        foreach (var pathSpec in manifest.AutomationRules)
        {
            foreach (var file in ResolveFiles(baseDir, pathSpec, ".yaml", ".yml", ".json"))
            {
                bundle.AutomationRules.Add(ContentLoaders.LoadAutomationRule(file));
            }
        }

        // 8. Workbooks
        foreach (var pathSpec in manifest.Workbooks)
        {
            foreach (var file in ResolveFiles(baseDir, pathSpec, ".json"))
            {
                bundle.Workbooks.Add(ContentLoaders.LoadWorkbook(file));
            }
        }

        // 9. KQL / ASIM Parsers
        foreach (var pathSpec in manifest.Parsers)
        {
            foreach (var file in ResolveFiles(baseDir, pathSpec, ".yaml", ".yml", ".kql"))
            {
                bundle.Parsers.Add(ContentLoaders.LoadParser(file));
            }
        }

        // Apply per-workspace rule overlays (exclusions, severity overrides, enable overrides)
        if (overlay is not null)
        {
            ApplyWorkspaceOverlay(bundle, overlay);
        }

        return bundle;
    }

    private static void ApplyWorkspaceOverlay(DroverBundle bundle, WorkspaceOverlayConfig overlay)
    {
        if (overlay.ExcludeRules.Count > 0)
        {
            bundle.AnalyticRules.RemoveAll(r =>
                overlay.ExcludeRules.Any(ex =>
                    r.DisplayName.Contains(ex, StringComparison.OrdinalIgnoreCase) ||
                    r.ResolveRuleId().Equals(ex, StringComparison.OrdinalIgnoreCase)));
        }

        foreach (var rule in bundle.AnalyticRules)
        {
            if (overlay.EnableRules.HasValue)
            {
                rule.Enabled = overlay.EnableRules.Value;
            }
            if (!string.IsNullOrWhiteSpace(overlay.SeverityOverride))
            {
                rule.Severity = SentinelPayloadBuilder.NormalizeSeverity(overlay.SeverityOverride);
            }
            if (overlay.RuleSeverityOverrides.TryGetValue(rule.DisplayName, out var sevOv) ||
                overlay.RuleSeverityOverrides.TryGetValue(rule.ResolveRuleId(), out sevOv))
            {
                rule.Severity = SentinelPayloadBuilder.NormalizeSeverity(sevOv);
            }
            if (overlay.RuleEnableOverrides.TryGetValue(rule.DisplayName, out var enOv) ||
                overlay.RuleEnableOverrides.TryGetValue(rule.ResolveRuleId(), out enOv))
            {
                rule.Enabled = enOv;
            }
        }
    }

    public Task<DeploymentPlan> BuildPlanAsync(
        DroverBundle bundle,
        ISentinelClient? client = null,
        CancellationToken ct = default) =>
        BuildPlanAsync(bundle, client, state: null, includeOrphans: false, skipExistingEnabledAnalyticRules: false, ct);

    public Task<DeploymentPlan> BuildPlanAsync(
        DroverBundle bundle,
        ISentinelClient? client,
        DroverStateManifest? state,
        bool includeOrphans,
        CancellationToken ct = default) =>
        BuildPlanAsync(bundle, client, state, includeOrphans, skipExistingEnabledAnalyticRules: false, ct);

    public async Task<DeploymentPlan> BuildPlanAsync(
        DroverBundle bundle,
        ISentinelClient? client,
        DroverStateManifest? state,
        bool includeOrphans,
        bool skipExistingEnabledAnalyticRules,
        CancellationToken ct = default)
    {
        var plan = new DeploymentPlan
        {
            OfflineMode = client is null,
            WorkspaceName = client?.Target.WorkspaceName,
            Validation = _validator.ValidateBundle(bundle)
        };

        Dictionary<string, AnalyticRuleDefinition> existingRules = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, HuntingQueryDefinition> existingHunts = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, KqlParserDefinition> existingParsers = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, AutomationRuleDefinition> existingAuto = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, WatchlistMetadataInfo> existingWatchlists = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, WorkbookDefinition> existingWorkbooks = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, ContentHubPackageInfo> installedPackages = new(StringComparer.OrdinalIgnoreCase);
        List<PlanItem> templateDriftItems = [];

        if (client is not null)
        {
            var rulesTask = client.ListAnalyticRulesAsync(ct);
            var huntsTask = client.ListHuntingQueriesAsync(ct);
            var parsersTask = client.ListParsersAsync(ct);
            var autoTask = client.ListAutomationRulesAsync(ct);
            var wlTask = client.ListWatchlistsAsync(ct);
            var wbTask = client.ListWorkbooksAsync(ct);
            var pkgTask = client.ListInstalledContentHubPackagesAsync(ct);

            await Task.WhenAll(rulesTask, huntsTask, parsersTask, autoTask, wlTask, wbTask, pkgTask);

            foreach (var r in rulesTask.Result) existingRules[r.Id] = r;
            foreach (var h in huntsTask.Result) existingHunts[h.Id] = h;
            foreach (var p in parsersTask.Result) existingParsers[p.Id] = p;
            foreach (var a in autoTask.Result) existingAuto[a.Id] = a;
            foreach (var w in wlTask.Result) existingWatchlists[w.Alias] = w;
            foreach (var wb in wbTask.Result) existingWorkbooks[wb.Id] = wb;
            foreach (var pkg in pkgTask.Result) installedPackages[pkg.ContentId] = pkg;

            // Fallback to ListWatchlistAliasesAsync if custom mock only implemented ListWatchlistAliasesAsync
            if (existingWatchlists.Count == 0)
            {
                var aliases = await client.ListWatchlistAliasesAsync(ct);
                foreach (var al in aliases)
                {
                    existingWatchlists[al] = new WatchlistMetadataInfo { Alias = al };
                }
            }

            // Detect Content Hub template drift on deployed workspace rules
            try
            {
                var hubService = new ContentHubService(client);
                templateDriftItems = await hubService.DetectTemplateDriftAsync(rulesTask.Result, ct);
            }
            catch
            {
                // Ignore if mock client or workspace does not support contentTemplates expansion
            }
        }

        // Content Hub Solutions
        foreach (var sol in bundle.ContentHubSolutions)
        {
            if (installedPackages.TryGetValue(sol.ContentId, out var inst))
            {
                var needsUpdate = !string.IsNullOrWhiteSpace(sol.Version) &&
                                  !string.Equals(sol.Version, inst.Version, StringComparison.OrdinalIgnoreCase);
                plan.Items.Add(new PlanItem(
                    "ContentHubSolution", sol.ContentId, sol.DisplayName ?? inst.DisplayName,
                    needsUpdate ? PlanOperation.Update : PlanOperation.Unchanged,
                    needsUpdate ? $"Upgrade {inst.Version} -> {sol.Version}" : $"Installed ({inst.Version})"));
            }
            else
            {
                plan.Items.Add(new PlanItem(
                    "ContentHubSolution", sol.ContentId, sol.DisplayName ?? sol.ContentId,
                    PlanOperation.Create, "Install Content Hub solution"));
            }
        }

        plan.Items.AddRange(templateDriftItems);

        // Analytic Rules (canonical field-level diff + Kind replace detection + optional skip existing enabled)
        var existingEnabledNames = existingRules.Values
            .Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.DisplayName))
            .Select(r => r.DisplayName.Trim())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var rule in bundle.AnalyticRules)
        {
            var id = rule.ResolveRuleId();
            if (existingRules.TryGetValue(id, out var current))
            {
                if (skipExistingEnabledAnalyticRules && current.Enabled)
                {
                    plan.Items.Add(new PlanItem(
                        "AnalyticRule", id, rule.DisplayName,
                        PlanOperation.Skip, "Already enabled in workspace (skipped via --skip-existing-enabled)",
                        rule.SourcePath));
                    continue;
                }

                var diff = ReconciliationEngine.DiffAnalyticRule(current, rule);
                plan.Items.Add(new PlanItem(
                    "AnalyticRule", id, rule.DisplayName,
                    diff.Operation, diff.Reason, rule.SourcePath));
            }
            else if (skipExistingEnabledAnalyticRules &&
                     !string.IsNullOrWhiteSpace(rule.DisplayName) &&
                     existingEnabledNames.Contains(rule.DisplayName.Trim()))
            {
                plan.Items.Add(new PlanItem(
                    "AnalyticRule", id, rule.DisplayName,
                    PlanOperation.Skip, "Matching rule name already enabled in workspace (skipped via --skip-existing-enabled)",
                    rule.SourcePath));
            }
            else
            {
                plan.Items.Add(new PlanItem(
                    "AnalyticRule", id, rule.DisplayName,
                    PlanOperation.Create, $"New {rule.SourceFormat ?? "Scheduled"} analytic rule",
                    rule.SourcePath));
            }
        }

        // Hunting Queries (canonical diff)
        foreach (var hunt in bundle.HuntingQueries)
        {
            var id = hunt.ResolveSearchId();
            if (existingHunts.TryGetValue(id, out var current))
            {
                var diff = ReconciliationEngine.DiffHuntingQuery(current, hunt);
                plan.Items.Add(new PlanItem(
                    "HuntingQuery", id, hunt.DisplayName,
                    diff.Operation, diff.Reason, hunt.SourcePath));
            }
            else
            {
                plan.Items.Add(new PlanItem(
                    "HuntingQuery", id, hunt.DisplayName,
                    PlanOperation.Create, "New hunting query",
                    hunt.SourcePath));
            }
        }

        // KQL Parsers (canonical diff)
        foreach (var parser in bundle.Parsers)
        {
            var id = parser.ResolveSearchId();
            if (existingParsers.TryGetValue(id, out var current))
            {
                var diff = ReconciliationEngine.DiffParser(current, parser);
                plan.Items.Add(new PlanItem("KqlParser", id, parser.FunctionAlias, diff.Operation, diff.Reason, parser.SourcePath));
            }
            else
            {
                plan.Items.Add(new PlanItem("KqlParser", id, parser.FunctionAlias, PlanOperation.Create, "New KQL parser function", parser.SourcePath));
            }
        }

        // Watchlists (including immutable itemsSearchKey Replace detection)
        foreach (var wl in bundle.Watchlists)
        {
            if (existingWatchlists.TryGetValue(wl.Alias, out var current))
            {
                var diff = ReconciliationEngine.DiffWatchlist(current, wl);
                plan.Items.Add(new PlanItem("Watchlist", wl.Alias, wl.DisplayName, diff.Operation, diff.Reason, wl.SourcePath));
            }
            else
            {
                plan.Items.Add(new PlanItem("Watchlist", wl.Alias, wl.DisplayName, PlanOperation.Create, $"Create with rawContent CSV ({wl.Items.Count} item(s))", wl.SourcePath));
            }
        }

        // Automation Rules (canonical diff across conditions/actions/order/enabled)
        foreach (var auto in bundle.AutomationRules)
        {
            var id = auto.ResolveRuleId();
            if (existingAuto.TryGetValue(id, out var current))
            {
                var diff = ReconciliationEngine.DiffAutomationRule(current, auto);
                plan.Items.Add(new PlanItem("AutomationRule", id, auto.DisplayName, diff.Operation, diff.Reason, auto.SourcePath));
            }
            else
            {
                plan.Items.Add(new PlanItem("AutomationRule", id, auto.DisplayName, PlanOperation.Create, $"New automation rule (Order {auto.Order})", auto.SourcePath));
            }
        }

        // Workbooks (canonical diff against existing workspace workbooks)
        foreach (var wb in bundle.Workbooks)
        {
            var id = wb.ResolveWorkbookId();
            if (existingWorkbooks.TryGetValue(id, out var current))
            {
                var diff = ReconciliationEngine.DiffWorkbook(current, wb, client!.Target);
                plan.Items.Add(new PlanItem("Workbook", id, wb.DisplayName, diff.Operation, diff.Reason, wb.SourcePath));
            }
            else
            {
                plan.Items.Add(new PlanItem("Workbook", id, wb.DisplayName, PlanOperation.Create, "New Sentinel workbook", wb.SourcePath));
            }
        }

        // Threat Intelligence
        if (bundle.ThreatIntelIndicators.Count > 0)
        {
            var batches = (int)Math.Ceiling(bundle.ThreatIntelIndicators.Count / 100.0);
            plan.Items.Add(new PlanItem(
                "ThreatIntel",
                $"batch-{bundle.ThreatIntelIndicators.Count}",
                $"{bundle.ThreatIntelIndicators.Count} STIX 2.1 indicator(s)",
                PlanOperation.Upload,
                $"Upload in {batches} batch(es) of up to 100"));
        }

        // Orphan & Rename Detection from State Manifest
        if (state is not null && state.Resources.Count > 0)
        {
            var desiredSet = BuildDesiredKeySet(bundle);
            var desiredByPath = BuildDesiredSourcePathMap(bundle);

            foreach (var tracked in state.Resources)
            {
                var key = $"{tracked.ResourceType}:{tracked.ResourceId}";
                if (desiredSet.Contains(key)) continue;

                var isRenamed = !string.IsNullOrWhiteSpace(tracked.SourcePath) &&
                                desiredByPath.ContainsKey($"{tracked.ResourceType}:{tracked.SourcePath}");
                var reason = isRenamed
                    ? "Renamed resource (old ID replaced by new ID in bundle)"
                    : "Orphaned resource (removed from bundle)";

                plan.Items.Add(new PlanItem(
                    tracked.ResourceType,
                    tracked.ResourceId,
                    tracked.DisplayName,
                    includeOrphans ? PlanOperation.Delete : PlanOperation.Skip,
                    includeOrphans ? $"{reason} [will prune]" : $"{reason} [pass --prune to remove]",
                    tracked.SourcePath));
            }
        }

        return plan;
    }

    public Task<DeploymentSummary> DeployBundleAsync(
        DroverBundle bundle,
        ISentinelClient client,
        bool dryRun = false,
        int maxConcurrency = 4,
        CancellationToken ct = default) =>
        DeployBundleAsync(bundle, client, new DeployOptions { DryRun = dryRun, MaxConcurrency = maxConcurrency, Force = true }, ct);

    public async Task<DeploymentSummary> DeployBundleAsync(
        DroverBundle bundle,
        ISentinelClient client,
        DeployOptions options,
        CancellationToken ct = default)
    {
        var summary = new DeploymentSummary
        {
            DryRun = options.DryRun,
            StartedAt = DateTimeOffset.UtcNow
        };

        var state = !string.IsNullOrWhiteSpace(options.StatePath)
            ? ReconciliationEngine.LoadState(options.StatePath)
            : null;

        // Build or reuse reviewed plan to drive apply (skipping Unchanged unless Force == true)
        DeploymentPlan? plan = options.ReviewedPlan;
        if (plan is null && (!options.Force || options.Prune || options.MaxChanges.HasValue || options.SkipExistingEnabledAnalyticRules))
        {
            plan = await BuildPlanAsync(bundle, client, state, options.Prune, options.SkipExistingEnabledAnalyticRules, ct);
        }

        // If SkipExistingEnabledAnalyticRules is enabled alongside Force or ReviewedPlan, still fetch live enabled rules
        // so existing enabled analytic rules are never overwritten or disabled.
        HashSet<string>? existingEnabledRuleIds = null;
        HashSet<string>? existingEnabledRuleNames = null;
        if (options.SkipExistingEnabledAnalyticRules && bundle.AnalyticRules.Count > 0 && client.Target.IsConfigured)
        {
            var liveRules = await client.ListAnalyticRulesAsync(ct);
            existingEnabledRuleIds = liveRules
                .Where(r => r.Enabled)
                .Select(r => r.ResolveRuleId())
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            existingEnabledRuleNames = liveRules
                .Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.DisplayName))
                .Select(r => r.DisplayName.Trim())
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        if (options.MaxChanges.HasValue && plan is not null)
        {
            var plannedChanges = plan.TotalChangeCount;
            if (plannedChanges > options.MaxChanges.Value)
            {
                throw new InvalidOperationException(
                    $"Blast-radius guardrail triggered: plan contains {plannedChanges} change(s), exceeding --max-changes {options.MaxChanges.Value}. Review the plan or raise --max-changes.");
            }
        }

        var opLookup = plan?.Items
            .GroupBy(i => $"{i.ResourceType}:{i.ResourceId}", StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().Operation, StringComparer.OrdinalIgnoreCase);

        bool ShouldSkip(string resourceType, string resourceId, out PlanOperation op)
        {
            op = PlanOperation.Update;
            if (options.Force || opLookup is null) return false;
            if (opLookup.TryGetValue($"{resourceType}:{resourceId}", out op))
            {
                return op == PlanOperation.Unchanged || op == PlanOperation.Skip;
            }
            return false;
        }

        var hubService = new ContentHubService(client);
        using var sem = new SemaphoreSlim(Math.Max(1, options.MaxConcurrency));
        var lockObj = new object();

        void AddResult(ItemDeploymentResult r)
        {
            lock (lockObj) summary.Results.Add(r);
        }

        // 1. Content Hub solutions first
        foreach (var sol in bundle.ContentHubSolutions)
        {
            ct.ThrowIfCancellationRequested();
            if (ShouldSkip("ContentHubSolution", sol.ContentId, out _))
            {
                AddResult(new ItemDeploymentResult("ContentHubSolution", sol.ContentId, sol.DisplayName ?? sol.ContentId, true, "Skipped", "In sync"));
                continue;
            }

            var sw = Stopwatch.StartNew();
            try
            {
                if (!options.DryRun)
                {
                    await client.InstallContentHubSolutionAsync(sol.ContentId, sol.Version, ct);
                    if (sol.DeployAnalyticRuleTemplates)
                    {
                        var templateRules = await hubService.ExtractAnalyticRulesFromTemplatesAsync(sol, ct);
                        foreach (var tr in templateRules)
                        {
                            await client.UpsertAnalyticRuleAsync(tr, ct);
                            AddResult(new ItemDeploymentResult("ContentHubAnalyticRule", tr.ResolveRuleId(), tr.DisplayName, true, "Upserted", null, sw.Elapsed));
                        }
                    }
                }
                AddResult(new ItemDeploymentResult("ContentHubSolution", sol.ContentId, sol.DisplayName ?? sol.ContentId, true, options.DryRun ? "WouldInstall" : "Installed", null, sw.Elapsed));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                AddResult(new ItemDeploymentResult("ContentHubSolution", sol.ContentId, sol.DisplayName ?? sol.ContentId, false, "Failed", ex.Message, sw.Elapsed));
            }
        }

        // 2. Parsers
        await RunParallelAsync(bundle.Parsers, sem, async (parser, token) =>
        {
            var id = parser.ResolveSearchId();
            if (ShouldSkip("KqlParser", id, out _))
            {
                AddResult(new ItemDeploymentResult("KqlParser", id, parser.FunctionAlias, true, "Skipped", "In sync"));
                return;
            }

            var sw = Stopwatch.StartNew();
            try
            {
                if (!options.DryRun) await client.UpsertParserAsync(parser, token);
                AddResult(new ItemDeploymentResult("KqlParser", id, parser.FunctionAlias, true, options.DryRun ? "WouldUpsert" : "Upserted", null, sw.Elapsed));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                AddResult(new ItemDeploymentResult("KqlParser", id, parser.FunctionAlias, false, "Failed", ex.Message, sw.Elapsed));
            }
        }, ct);

        // 3. Watchlists
        await RunParallelAsync(bundle.Watchlists, sem, async (wl, token) =>
        {
            if (ShouldSkip("Watchlist", wl.Alias, out var op))
            {
                AddResult(new ItemDeploymentResult("Watchlist", wl.Alias, wl.DisplayName, true, "Skipped", "In sync"));
                return;
            }

            var sw = Stopwatch.StartNew();
            try
            {
                if (!options.DryRun)
                {
                    if (op == PlanOperation.Replace)
                    {
                        await client.DeleteWatchlistAsync(wl.Alias, token);
                    }
                    await client.UpsertWatchlistAsync(wl, token);
                }
                var action = options.DryRun
                    ? (op == PlanOperation.Replace ? "WouldReplace" : "WouldUpsert")
                    : (op == PlanOperation.Replace ? $"Replaced ({wl.Items.Count} items)" : $"Upserted ({wl.Items.Count} items)");
                AddResult(new ItemDeploymentResult("Watchlist", wl.Alias, wl.DisplayName, true, action, null, sw.Elapsed));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                AddResult(new ItemDeploymentResult("Watchlist", wl.Alias, wl.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
            }
        }, ct);

        // 4. Analytic Rules
        await RunParallelAsync(bundle.AnalyticRules, sem, async (rule, token) =>
        {
            var id = rule.ResolveRuleId();
            if (options.SkipExistingEnabledAnalyticRules &&
                ((existingEnabledRuleIds is not null && existingEnabledRuleIds.Contains(id)) ||
                 (existingEnabledRuleNames is not null && !string.IsNullOrWhiteSpace(rule.DisplayName) && existingEnabledRuleNames.Contains(rule.DisplayName.Trim()))))
            {
                AddResult(new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, true, "Skipped", "Already enabled in workspace"));
                return;
            }

            if (ShouldSkip("AnalyticRule", id, out var op))
            {
                AddResult(new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, true, "Skipped", op == PlanOperation.Skip ? "Already enabled in workspace" : "In sync"));
                return;
            }

            var sw = Stopwatch.StartNew();
            try
            {
                if (!options.DryRun)
                {
                    if (op == PlanOperation.Replace)
                    {
                        await client.DeleteAnalyticRuleAsync(id, token);
                    }
                    await client.UpsertAnalyticRuleAsync(rule, token);
                }
                var action = options.DryRun
                    ? (op == PlanOperation.Replace ? "WouldReplace" : "WouldUpsert")
                    : (op == PlanOperation.Replace ? "Replaced" : "Upserted");
                AddResult(new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, true, action, null, sw.Elapsed));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                AddResult(new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
            }
        }, ct);

        // 5. Hunting Queries
        await RunParallelAsync(bundle.HuntingQueries, sem, async (hunt, token) =>
        {
            var id = hunt.ResolveSearchId();
            if (ShouldSkip("HuntingQuery", id, out _))
            {
                AddResult(new ItemDeploymentResult("HuntingQuery", id, hunt.DisplayName, true, "Skipped", "In sync"));
                return;
            }

            var sw = Stopwatch.StartNew();
            try
            {
                if (!options.DryRun) await client.UpsertHuntingQueryAsync(hunt, token);
                AddResult(new ItemDeploymentResult("HuntingQuery", id, hunt.DisplayName, true, options.DryRun ? "WouldUpsert" : "Upserted", null, sw.Elapsed));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                AddResult(new ItemDeploymentResult("HuntingQuery", id, hunt.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
            }
        }, ct);

        // 6. Automation Rules
        await RunParallelAsync(bundle.AutomationRules, sem, async (auto, token) =>
        {
            var id = auto.ResolveRuleId();
            if (ShouldSkip("AutomationRule", id, out _))
            {
                AddResult(new ItemDeploymentResult("AutomationRule", id, auto.DisplayName, true, "Skipped", "In sync"));
                return;
            }

            var sw = Stopwatch.StartNew();
            try
            {
                if (!options.DryRun) await client.UpsertAutomationRuleAsync(auto, token);
                AddResult(new ItemDeploymentResult("AutomationRule", id, auto.DisplayName, true, options.DryRun ? "WouldUpsert" : "Upserted", null, sw.Elapsed));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                AddResult(new ItemDeploymentResult("AutomationRule", id, auto.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
            }
        }, ct);

        // 7. Workbooks
        await RunParallelAsync(bundle.Workbooks, sem, async (wb, token) =>
        {
            var id = wb.ResolveWorkbookId();
            if (ShouldSkip("Workbook", id, out _))
            {
                AddResult(new ItemDeploymentResult("Workbook", id, wb.DisplayName, true, "Skipped", "In sync"));
                return;
            }

            var sw = Stopwatch.StartNew();
            try
            {
                if (!options.DryRun) await client.UpsertWorkbookAsync(wb, token);
                AddResult(new ItemDeploymentResult("Workbook", id, wb.DisplayName, true, options.DryRun ? "WouldUpsert" : "Upserted", null, sw.Elapsed));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                AddResult(new ItemDeploymentResult("Workbook", id, wb.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
            }
        }, ct);

        // 8. Threat Intelligence (with feed-diff revocation sync + resumable batch checkpoints)
        var allTiIndicators = new List<ThreatIntelIndicator>(bundle.ThreatIntelIndicators);
        if (options.SyncThreatIntelRevocations && state is not null)
        {
            var revocations = BuildFeedRevocations(bundle.ThreatIntelIndicators, state);
            allTiIndicators.AddRange(revocations);
        }

        if (allTiIndicators.Count > 0)
        {
            var sw = Stopwatch.StartNew();
            var feedKey = $"bundle:{bundle.Name}:ti";
            var startBatch = 0;
            if (state is not null &&
                state.UploadCheckpoints.TryGetValue(feedKey, out var cp) &&
                cp.TotalCount == allTiIndicators.Count &&
                cp.LastCompletedBatchIndex >= 0)
            {
                startBatch = cp.LastCompletedBatchIndex + 1;
            }

            try
            {
                int count;
                if (options.DryRun)
                {
                    count = allTiIndicators.Count;
                }
                else if (client is SentinelRestClient restClient && state is not null && !string.IsNullOrWhiteSpace(options.StatePath))
                {
                    count = await restClient.UploadThreatIntelIndicatorsWithCheckpointAsync(
                        allTiIndicators,
                        null,
                        startBatch,
                        (batchIdx, uploadedSoFar) =>
                        {
                            state.UploadCheckpoints[feedKey] = new ThreatIntelUploadCheckpoint
                            {
                                FeedKey = feedKey,
                                LastCompletedBatchIndex = batchIdx,
                                UploadedCount = uploadedSoFar,
                                TotalCount = allTiIndicators.Count,
                                UpdatedAt = DateTimeOffset.UtcNow
                            };
                            ReconciliationEngine.SaveState(options.StatePath!, state);
                        },
                        ct);
                    state.UploadCheckpoints.Remove(feedKey);
                }
                else
                {
                    count = await client.UploadThreatIntelIndicatorsAsync(allTiIndicators, null, ct);
                }

                AddResult(new ItemDeploymentResult(
                    "ThreatIntel", "stix-upload", $"{count} indicator(s)", true,
                    options.DryRun ? "WouldUpload" : "Uploaded", null, sw.Elapsed));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                AddResult(new ItemDeploymentResult(
                    "ThreatIntel", "stix-upload", $"{allTiIndicators.Count} indicator(s)", false,
                    "Failed", ex.Message, sw.Elapsed));
            }
        }

        // 9. Opt-in Prune of orphaned / renamed resources
        if (options.Prune && plan is not null)
        {
            var toDelete = plan.Items.Where(i => i.Operation == PlanOperation.Delete).ToList();
            foreach (var item in toDelete)
            {
                ct.ThrowIfCancellationRequested();
                var sw = Stopwatch.StartNew();
                try
                {
                    if (!options.DryRun)
                    {
                        await DeleteResourceAsync(client, item.ResourceType, item.ResourceId, ct);
                    }
                    AddResult(new ItemDeploymentResult(item.ResourceType, item.ResourceId, item.DisplayName, true, options.DryRun ? "WouldDelete" : "Deleted", item.Reason, sw.Elapsed));
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    AddResult(new ItemDeploymentResult(item.ResourceType, item.ResourceId, item.DisplayName, false, "DeleteFailed", ex.Message, sw.Elapsed));
                }
            }
        }

        // Persist updated state manifest on live apply
        if (!options.DryRun && !string.IsNullOrWhiteSpace(options.StatePath))
        {
            var updatedState = BuildUpdatedState(bundle, client.Target, state);
            ReconciliationEngine.SaveState(options.StatePath, updatedState);
        }

        summary.CompletedAt = DateTimeOffset.UtcNow;
        return summary;
    }

    public static List<ThreatIntelIndicator> BuildFeedRevocations(
        List<ThreatIntelIndicator> currentIndicators,
        DroverStateManifest state)
    {
        var revocations = new List<ThreatIntelIndicator>();
        var currentByFeed = currentIndicators
            .Where(i => !string.IsNullOrWhiteSpace(i.FeedName) && !i.Revoked)
            .GroupBy(i => i.FeedName!, StringComparer.OrdinalIgnoreCase);

        foreach (var group in currentByFeed)
        {
            var feedName = group.Key;
            var currentPatterns = group.Select(i => i.Pattern).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (state.ThreatIntelFeeds.TryGetValue(feedName, out var previousPatterns))
            {
                foreach (var removedPattern in previousPatterns)
                {
                    if (!currentPatterns.Contains(removedPattern))
                    {
                        revocations.Add(new ThreatIntelIndicator
                        {
                            Pattern = removedPattern,
                            RawValue = removedPattern,
                            Name = $"[Revoked] {removedPattern}",
                            Description = $"Automatically revoked by Drover after removal from managed feed '{feedName}'.",
                            Revoked = true,
                            Confidence = 0,
                            Source = feedName,
                            FeedName = feedName,
                            IndicatorKind = "revocation",
                            ValidFrom = DateTimeOffset.UtcNow,
                            ValidUntil = DateTimeOffset.UtcNow.AddDays(1)
                        });
                    }
                }
            }
        }

        return revocations;
    }

    private static async Task DeleteResourceAsync(ISentinelClient client, string resourceType, string resourceId, CancellationToken ct)
    {
        switch (resourceType)
        {
            case "AnalyticRule":
                await client.DeleteAnalyticRuleAsync(resourceId, ct);
                break;
            case "HuntingQuery":
            case "KqlParser":
                await client.DeleteSavedSearchAsync(resourceId, ct);
                break;
            case "Watchlist":
                await client.DeleteWatchlistAsync(resourceId, ct);
                break;
            case "AutomationRule":
                await client.DeleteAutomationRuleAsync(resourceId, ct);
                break;
            case "Workbook":
                await client.DeleteWorkbookAsync(resourceId, ct);
                break;
        }
    }

    private static DroverStateManifest BuildUpdatedState(DroverBundle bundle, SentinelWorkspaceTarget target, DroverStateManifest? previous)
    {
        var state = previous ?? new DroverStateManifest();
        state.WorkspaceKey = ReconciliationEngine.BuildWorkspaceKey(target);
        state.UpdatedAt = DateTimeOffset.UtcNow;
        state.Resources.Clear();

        foreach (var r in bundle.AnalyticRules)
            state.Resources.Add(new TrackedResourceEntry { ResourceType = "AnalyticRule", ResourceId = r.ResolveRuleId(), DisplayName = r.DisplayName, SourcePath = r.SourcePath });
        foreach (var h in bundle.HuntingQueries)
            state.Resources.Add(new TrackedResourceEntry { ResourceType = "HuntingQuery", ResourceId = h.ResolveSearchId(), DisplayName = h.DisplayName, SourcePath = h.SourcePath });
        foreach (var p in bundle.Parsers)
            state.Resources.Add(new TrackedResourceEntry { ResourceType = "KqlParser", ResourceId = p.ResolveSearchId(), DisplayName = p.FunctionAlias, SourcePath = p.SourcePath });
        foreach (var w in bundle.Watchlists)
            state.Resources.Add(new TrackedResourceEntry { ResourceType = "Watchlist", ResourceId = w.Alias, DisplayName = w.DisplayName, SourcePath = w.SourcePath });
        foreach (var a in bundle.AutomationRules)
            state.Resources.Add(new TrackedResourceEntry { ResourceType = "AutomationRule", ResourceId = a.ResolveRuleId(), DisplayName = a.DisplayName, SourcePath = a.SourcePath });
        foreach (var wb in bundle.Workbooks)
            state.Resources.Add(new TrackedResourceEntry { ResourceType = "Workbook", ResourceId = wb.ResolveWorkbookId(), DisplayName = wb.DisplayName, SourcePath = wb.SourcePath });

        foreach (var feedGroup in bundle.ThreatIntelIndicators
                     .Where(i => !string.IsNullOrWhiteSpace(i.FeedName) && !i.Revoked)
                     .GroupBy(i => i.FeedName!, StringComparer.OrdinalIgnoreCase))
        {
            state.ThreatIntelFeeds[feedGroup.Key] = feedGroup
                .Select(i => i.Pattern)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        return state;
    }

    private static HashSet<string> BuildDesiredKeySet(DroverBundle bundle)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in bundle.AnalyticRules) set.Add($"AnalyticRule:{r.ResolveRuleId()}");
        foreach (var h in bundle.HuntingQueries) set.Add($"HuntingQuery:{h.ResolveSearchId()}");
        foreach (var p in bundle.Parsers) set.Add($"KqlParser:{p.ResolveSearchId()}");
        foreach (var w in bundle.Watchlists) set.Add($"Watchlist:{w.Alias}");
        foreach (var a in bundle.AutomationRules) set.Add($"AutomationRule:{a.ResolveRuleId()}");
        foreach (var wb in bundle.Workbooks) set.Add($"Workbook:{wb.ResolveWorkbookId()}");
        return set;
    }

    private static Dictionary<string, string> BuildDesiredSourcePathMap(DroverBundle bundle)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in bundle.AnalyticRules) if (!string.IsNullOrWhiteSpace(r.SourcePath)) map[$"AnalyticRule:{r.SourcePath}"] = r.ResolveRuleId();
        foreach (var h in bundle.HuntingQueries) if (!string.IsNullOrWhiteSpace(h.SourcePath)) map[$"HuntingQuery:{h.SourcePath}"] = h.ResolveSearchId();
        foreach (var p in bundle.Parsers) if (!string.IsNullOrWhiteSpace(p.SourcePath)) map[$"KqlParser:{p.SourcePath}"] = p.ResolveSearchId();
        foreach (var w in bundle.Watchlists) if (!string.IsNullOrWhiteSpace(w.SourcePath)) map[$"Watchlist:{w.SourcePath}"] = w.Alias;
        foreach (var a in bundle.AutomationRules) if (!string.IsNullOrWhiteSpace(a.SourcePath)) map[$"AutomationRule:{a.SourcePath}"] = a.ResolveRuleId();
        foreach (var wb in bundle.Workbooks) if (!string.IsNullOrWhiteSpace(wb.SourcePath)) map[$"Workbook:{wb.SourcePath}"] = wb.ResolveWorkbookId();
        return map;
    }

    public Task<string> ExportWorkspaceBundleAsync(
        ISentinelClient client,
        string outputDirectory,
        CancellationToken ct = default) =>
        ExportWorkspaceBundleAsync(client, outputDirectory, new ExportOptions(), ct);

    public async Task<string> ExportWorkspaceBundleAsync(
        ISentinelClient client,
        string outputDirectory,
        ExportOptions options,
        CancellationToken ct = default)
    {
        Directory.CreateDirectory(outputDirectory);
        var rulesDir = Path.Combine(outputDirectory, "analytic-rules");
        Directory.CreateDirectory(rulesDir);

        var rules = await client.ListAnalyticRulesAsync(ct);
        if (options.EnabledOnly)
        {
            rules = rules.Where(r => r.Enabled).ToList();
        }

        foreach (var r in rules)
        {
            var shortId = r.ResolveRuleId()[..8];
            var fileName = $"{SanitizeFileName(r.DisplayName)}-{shortId}.yaml";
            await File.WriteAllTextAsync(Path.Combine(rulesDir, fileName), YamlSerializer.Serialize(r), ct);
        }

        List<HuntingQueryDefinition> hunts = [];
        List<KqlParserDefinition> parsers = [];
        List<AutomationRuleDefinition> autos = [];
        List<WorkbookDefinition> workbooks = [];
        List<ContentHubPackageInfo> installed = [];

        if (!options.AnalyticRulesOnly)
        {
            var huntsDir = Path.Combine(outputDirectory, "hunting-queries");
            var parsersDir = Path.Combine(outputDirectory, "parsers");
            var autoDir = Path.Combine(outputDirectory, "automation-rules");
            var wbDir = Path.Combine(outputDirectory, "workbooks");

            Directory.CreateDirectory(huntsDir);
            Directory.CreateDirectory(parsersDir);
            Directory.CreateDirectory(autoDir);
            Directory.CreateDirectory(wbDir);

            hunts = await client.ListHuntingQueriesAsync(ct);
            foreach (var h in hunts)
            {
                var shortId = DeterministicGuid.FromString(h.ResolveSearchId()).ToString("N")[..8];
                var fileName = $"{SanitizeFileName(h.DisplayName)}-{shortId}.yaml";
                await File.WriteAllTextAsync(Path.Combine(huntsDir, fileName), YamlSerializer.Serialize(h), ct);
            }

            parsers = await client.ListParsersAsync(ct);
            foreach (var p in parsers)
            {
                var shortId = DeterministicGuid.FromString(p.ResolveSearchId()).ToString("N")[..8];
                var fileName = $"{SanitizeFileName(p.FunctionAlias)}-{shortId}.yaml";
                await File.WriteAllTextAsync(Path.Combine(parsersDir, fileName), YamlSerializer.Serialize(p), ct);
            }

            autos = await client.ListAutomationRulesAsync(ct);
            if (options.EnabledOnly)
            {
                autos = autos.Where(a => a.Enabled).ToList();
            }
            foreach (var a in autos)
            {
                var shortId = a.ResolveRuleId()[..8];
                var fileName = $"{SanitizeFileName(a.DisplayName)}-{shortId}.yaml";
                await File.WriteAllTextAsync(Path.Combine(autoDir, fileName), YamlSerializer.Serialize(a), ct);
            }

            workbooks = await client.ListWorkbooksAsync(ct);
            foreach (var wb in workbooks)
            {
                var shortId = wb.ResolveWorkbookId()[..8];
                var fileName = $"{SanitizeFileName(wb.DisplayName)}-{shortId}.json";
                await File.WriteAllTextAsync(Path.Combine(wbDir, fileName), wb.SerializedData, ct);
            }

            installed = await client.ListInstalledContentHubPackagesAsync(ct);
        }

        var manifest = new DroverManifest
        {
            Name = $"{client.Target.WorkspaceName}-export",
            Description = $"Exported from Sentinel workspace '{client.Target.WorkspaceName}' on {DateTimeOffset.UtcNow:yyyy-MM-dd}{(options.EnabledOnly ? " (enabled rules only)" : string.Empty)}.",
            Workspace = new ManifestWorkspaceConfig
            {
                SubscriptionId = client.Target.SubscriptionId,
                ResourceGroupName = client.Target.ResourceGroupName,
                WorkspaceName = client.Target.WorkspaceName,
                Location = client.Target.Location
            },
            ContentHub = installed.Select(p => new ContentHubSolutionSpec
            {
                ContentId = p.ContentId,
                DisplayName = p.DisplayName,
                Version = p.Version
            }).ToList(),
            AnalyticRules = rules.Count > 0 ? ["./analytic-rules"] : [],
            HuntingQueries = hunts.Count > 0 ? ["./hunting-queries"] : [],
            Parsers = parsers.Count > 0 ? ["./parsers"] : [],
            AutomationRules = autos.Count > 0 ? ["./automation-rules"] : [],
            Workbooks = workbooks.Count > 0 ? ["./workbooks"] : []
        };

        var manifestPath = Path.Combine(outputDirectory, "drover.yaml");
        await File.WriteAllTextAsync(manifestPath, YamlSerializer.Serialize(manifest), ct);
        return manifestPath;
    }

    public static List<string> ResolveFiles(string baseDir, string pathSpec, params string[] extensions)
    {
        if (string.IsNullOrWhiteSpace(pathSpec)) return [];

        var hasGlob = pathSpec.Contains('*') || pathSpec.Contains('?');
        if (!hasGlob)
        {
            var full = Path.GetFullPath(Path.IsPathRooted(pathSpec) ? pathSpec : Path.Combine(baseDir, pathSpec));

            if (File.Exists(full))
            {
                return [full];
            }

            if (Directory.Exists(full))
            {
                var extSet = new HashSet<string>(extensions, StringComparer.OrdinalIgnoreCase);
                return Directory.EnumerateFiles(full, "*.*", SearchOption.AllDirectories)
                    .Where(f => extSet.Count == 0 || extSet.Contains(Path.GetExtension(f)))
                    .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                    .ToList();
            }

            return [];
        }

        // Normalize separators and split into rooted prefix + glob pattern
        var combined = Path.IsPathRooted(pathSpec) ? pathSpec : Path.Combine(baseDir, pathSpec);
        var normalized = combined.Replace('\\', '/');
        var firstWildcardIdx = normalized.IndexOfAny(['*', '?']);
        var prefixEnd = normalized.LastIndexOf('/', firstWildcardIdx);

        string searchRoot;
        string relativeGlob;
        if (prefixEnd < 0)
        {
            searchRoot = Path.GetFullPath(baseDir);
            relativeGlob = normalized;
        }
        else if (prefixEnd == 0)
        {
            searchRoot = "/";
            relativeGlob = normalized[1..];
        }
        else
        {
            var rawRoot = normalized[..prefixEnd];
            // Handle Windows drive letter root like "C:"
            if (rawRoot.Length == 2 && rawRoot[1] == ':') rawRoot += "/";
            searchRoot = Path.GetFullPath(rawRoot);
            relativeGlob = normalized[(prefixEnd + 1)..];
        }

        if (!Directory.Exists(searchRoot)) return [];

        // Fast path: single-level wildcard with no directory separators (preserves prior AllDirectories behavior for patterns like "dir/*.yaml")
        var regex = GlobToRegex(relativeGlob);
        var results = new List<string>();
        var isSingleSegment = !relativeGlob.Contains('/');

        foreach (var file in Directory.EnumerateFiles(searchRoot, "*.*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(searchRoot, file).Replace('\\', '/');
            var candidate = isSingleSegment ? Path.GetFileName(file) : rel;
            if (regex.IsMatch(candidate))
            {
                results.Add(Path.GetFullPath(file));
            }
        }

        return results.OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static System.Text.RegularExpressions.Regex GlobToRegex(string glob)
    {
        var sb = new System.Text.StringBuilder("^");
        for (var i = 0; i < glob.Length; i++)
        {
            if (glob[i] == '*')
            {
                if (i + 1 < glob.Length && glob[i + 1] == '*')
                {
                    // "**/" matches zero or more directory segments
                    if (i + 2 < glob.Length && glob[i + 2] == '/')
                    {
                        sb.Append("(?:.+/)?");
                        i += 2;
                    }
                    else
                    {
                        sb.Append(".*");
                        i++;
                    }
                }
                else
                {
                    sb.Append("[^/]*");
                }
            }
            else if (glob[i] == '?')
            {
                sb.Append("[^/]");
            }
            else
            {
                sb.Append(System.Text.RegularExpressions.Regex.Escape(glob[i].ToString()));
            }
        }
        sb.Append('$');
        return new System.Text.RegularExpressions.Regex(
            sb.ToString(),
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);
    }

    private static async Task RunParallelAsync<T>(IEnumerable<T> items, SemaphoreSlim sem, Func<T, CancellationToken, Task> work, CancellationToken ct)
    {
        var tasks = items.Select(async item =>
        {
            await sem.WaitAsync(ct);
            try
            {
                ct.ThrowIfCancellationRequested();
                await work(item, ct);
            }
            finally
            {
                sem.Release();
            }
        });

        await Task.WhenAll(tasks);
    }

    private static string SanitizeFileName(string name)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var cleaned = new string(name.Select(c => invalid.Contains(c) || c == ' ' ? '-' : c).ToArray());
        return string.IsNullOrWhiteSpace(cleaned) ? "item" : cleaned.Trim('-').ToLowerInvariant();
    }
}
