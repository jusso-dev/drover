using System.Buffers;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Converters.Sigma;
using Drover.Core.Converters.Yara;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

/// <summary>A deployment was stopped before it finished. Running it again carries on with what is left.</summary>
public sealed class DeploymentStoppedException(DeploymentSummary summary, CancellationToken ct) : OperationCanceledException(Describe(summary), ct)
{
    public DeploymentSummary Summary { get; } = summary;
    private static string Describe(DeploymentSummary s)
    {
        var done = s.Results.Count(r => r.Succeeded && r.Action != "Skipped"); var failed = s.Results.Count(r => !r.Succeeded);
        return $"The deployment was stopped before it finished: {done} change(s) made{(failed > 0 ? $", {failed} failed" : "")}. Run it again to do the rest.";
    }
}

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
    public bool SkipValidation { get; set; }
    public bool RequireConfirmationForDestructive { get; set; }
    /// <summary>Updates rules that are switched on in the workspace without switching them off.</summary>
    public bool KeepEnabled { get; set; }
    /// <summary>Forces all Sentinel analytic rules and Defender detections in the bundle to arrive switched off (applied before <see cref="KeepEnabled"/>).</summary>
    public bool DisableRules { get; set; }
    /// <summary>Optional Microsoft Graph client for deploying and pruning Defender XDR custom detections.</summary>
    public IDefenderClient? DefenderClient { get; set; }
}

public sealed class ExportOptions
{
    public bool EnabledOnly { get; set; } public bool AnalyticRulesOnly { get; set; }
    /// <summary>Replace a drover.yaml in the folder even when it is not simply an earlier export.</summary>
    public bool ReplaceManifest { get; set; }
    /// <summary>Filled in by the export: what it left out, and files in the folder that it did not write.</summary>
    public List<string> Warnings { get; } = [];
}

public sealed class BundleOrchestrator
{
    // Windows' rules everywhere: an export made on Linux or macOS has to check out there too
    private static readonly SearchValues<char> InvalidFileChars = SearchValues.Create([.. Enumerable.Range(0, 32).Select(i => (char)i), .. "<>:\"/\\|?*' "]);
    private readonly SigmaToSentinelConverter _sigma = new();
    private readonly YaraToSentinelConverter _yara = new();
    private readonly ThreatIntelParser _ti = new();
    private readonly ContentValidator _validator = new();

    public DroverManifest LoadManifest(string manifestPath)
    {
        try
        {
            var yaml = File.ReadAllText(manifestPath);
            var manifest = DroverInternal.YamlCamel.Deserialize<DroverManifest>(yaml) ?? throw new InvalidDataException($"Failed to parse Drover manifest '{manifestPath}': file is empty.");
            foreach (var (section, blank) in new[] { ("contentHub", manifest.ContentHub.Any(e => e is null)), ("sigma", manifest.Sigma.Any(e => e is null)), ("yara", manifest.Yara.Any(e => e is null)), ("threatIntel", manifest.ThreatIntel.Any(e => e is null)),
                ("watchlists", manifest.Watchlists.Any(e => e is null)), ("exchangeBlockedDomains", manifest.ExchangeBlockedDomains.Any(e => e is null)) })
                if (blank) throw new InvalidDataException($"Failed to parse Drover manifest '{manifestPath}': each entry in '{section}' needs settings, as in '- path: ./folder'.");
            ManifestKeys.Check(yaml, manifest);
            return manifest;
        }
        catch (Exception ex) when (ex is not InvalidDataException and not IOException and not UnauthorizedAccessException)
        {
            throw new InvalidDataException($"Failed to parse Drover manifest '{manifestPath}': {ex.Message}", ex);
        }
    }

    public DroverBundle LoadBundleFromManifest(string manifestPath)
    {
        var full = Path.GetFullPath(manifestPath);
        return LoadBundle(LoadManifest(full), Path.GetDirectoryName(full) ?? Directory.GetCurrentDirectory());
    }

    /// <summary>
    /// What deploying each rule would do to a workspace: the operation, the fields it changes, and a rule there with the same template or
    /// title under another ID, which would then exist twice. Points each rule at the copy that is live, also under an earlier ID.
    /// </summary>
    public static List<(AnalyticRuleDefinition Rule, PlanOperation Operation, string Changes, AnalyticRuleDefinition? Twin)> CompareWithLive(List<AnalyticRuleDefinition> rules, List<AnalyticRuleDefinition> live, SentinelWorkspaceTarget target)
    {
        DeployedNames.Adopt(rules, DeployedNames.MarkLive(live, target), target, "AnalyticRule", r => r.DisplayName, r => r.SourcePath);
        var byName = live.GroupBy(DeployedNames.LiveName, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        return rules.Select(rule =>
        {
            if (byName.TryGetValue(rule.ResolveRuleId(), out var there))
            {
                var (operation, _, changes) = ReconciliationEngine.DiffAnalyticRule(there, rule);
                return (rule, operation, string.Join(", ", (changes ?? []).Select(c => c.Field)), (AnalyticRuleDefinition?)null);
            }
            bool Same(string? a, string? b) => !string.IsNullOrWhiteSpace(a) && string.Equals(a.Trim(), b?.Trim(), StringComparison.OrdinalIgnoreCase);
            return (rule, PlanOperation.Create, "", live.FirstOrDefault(l => Same(l.AlertRuleTemplateName, rule.AlertRuleTemplateName) || Same(l.DisplayName, rule.DisplayName)));
        }).ToList();
    }

    /// <summary>Forces every Sentinel analytic rule and Defender XDR custom detection in the bundle to be switched off.</summary>
    public static void DisableRules(DroverBundle bundle)
    {
        foreach (var r in bundle.AnalyticRules) r.Enabled = false;
        foreach (var d in bundle.DefenderDetections) d.Status = DefenderDetectionDefinition.StatusDisabled;
    }

    /// <summary>Leaves each rule that is switched on in the workspace or Defender XDR tenant switched on, while the rest of it is updated.</summary>
    public static async Task KeepEnabledAsync(DroverBundle bundle, ISentinelClient? client, CancellationToken ct = default, IDefenderClient? defenderClient = null)
    {
        if (client is { Target.IsConfigured: true } && bundle.AnalyticRules.Any(r => !r.Enabled))
        {
            var live = DeployedNames.MarkLive(await client.ListAnalyticRulesAsync(ct), client.Target);
            DeployedNames.Adopt(bundle.AnalyticRules, live, client.Target, "AnalyticRule", r => r.DisplayName, r => r.SourcePath);
            var on = live.Where(r => r.Enabled).Select(DeployedNames.LiveName).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var r in bundle.AnalyticRules) if (!r.Enabled && on.Contains(r.ResolveRuleId())) r.Enabled = true;
        }
        if (defenderClient is not null && bundle.DefenderDetections.Any(d => !d.IsEnabled))
        {
            var liveDef = await defenderClient.ListDetectionRulesAsync(ct);
            var onDef = liveDef.Where(d => d.IsEnabled).Select(d => d.ResolveRuleId()).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var d in bundle.DefenderDetections) if (!d.IsEnabled && onDef.Contains(d.ResolveRuleId())) d.Status = DefenderDetectionDefinition.StatusEnabled;
        }
    }

    /// <summary>
    /// The live rules a repo does not hold. Counts every rule the manifest leads to, also those a skip list or one workspace's own settings
    /// leave out, and every ID an earlier release may have deployed one under: each of those is in the repo already.
    /// </summary>
    public List<AnalyticRuleDefinition> FindUnmanagedRules(DroverManifest manifest, string baseDir, List<AnalyticRuleDefinition> live, SentinelWorkspaceTarget target)
    {
        var skipLists = manifest.SkipLists;
        DroverBundle all;
        try { manifest.SkipLists = []; all = LoadBundle(manifest, baseDir); }
        finally { manifest.SkipLists = skipLists; }
        DeployedNames.Adopt(all.AnalyticRules, DeployedNames.MarkLive(live, target), target, "AnalyticRule", r => r.DisplayName, r => r.SourcePath);
        var held = all.AnalyticRules.SelectMany(r => r.KnownIds()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return live.Where(r => !held.Contains(DeployedNames.LiveName(r))).ToList();
    }

    /// <summary>Loads the bundle as one workspace gets it: with that workspace's own settings when the manifest's 'targets' list has any.</summary>
    public DroverBundle LoadBundleFor(DroverManifest manifest, string baseDir, SentinelWorkspaceTarget? workspace, out string? note)
    {
        (var target, note) = MultiWorkspaceOrchestrator.FindTarget(manifest, workspace);
        return LoadBundle(manifest, baseDir, target?.Overlays);
    }

    public DroverBundle LoadBundle(DroverManifest manifest, string baseDir, WorkspaceOverlayConfig? overlay = null)
    {
        var bundle = new DroverBundle { Name = manifest.Name, ContentHubSolutions = [.. manifest.ContentHub] };
        bundle.LoadWarnings.AddRange(manifest.Warnings);
        if (manifest.HasUnknownSection) bundle.UnresolvedContent.Add("*");
        void Unreadable(string folder, string then, string section, params string[] types)
        {
            bundle.LoadWarnings.Add($"'{Path.GetRelativePath(baseDir, folder)}' was left out, because it cannot be read or links back to a folder above it. {then}.");
            bundle.UnresolvedContent.UnionWith(types);
            // It may hold the own files of what a package has switched off
            if (section == "analyticRules") bundle.UnusedRuleIds.Add("*");
            if (section == "huntingQueries") bundle.UnusedHuntNames.Add("*");
        }
        // A folder that is there but empty is a choice. A path that leads nowhere is more likely a mistake, and must not look like removed content.
        List<string> Find(string section, string spec, string[] types, params string[] extensions)
        {
            var files = ResolveFiles(baseDir, spec, extensions, d => Unreadable(d, "Deployed content of this type is not pruned until it can be", section, types));
            if (files.Count == 0 && (string.IsNullOrWhiteSpace(spec) || !Directory.Exists(Path.GetFullPath(Path.IsPathRooted(spec) ? spec : Path.Combine(baseDir, spec)))))
            {
                bundle.LoadWarnings.Add($"No files matched '{spec}' in '{section}'. Deployed content of this type is not pruned until the path is corrected or the entry is removed.");
                bundle.UnresolvedContent.UnionWith(types);
            }
            return files;
        }
        // Two entries can lead to the same file, which is only read once
        var nothingIn = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Lost(string type, string file)
        {
            if (nothingIn.Add($"lost {type}:{file}")) bundle.LoadWarnings.Add($"'{Path.GetRelativePath(baseDir, file)}' holds content without a query, or a function. Deployed content of this type is not pruned until it is corrected or removed.");
            bundle.UnresolvedContent.Add(type);
        }
        // A folder can hold other files as well. A file that is named itself and holds nothing is more likely a mistake.
        void Nothing(string spec, List<string> files, string what, string type)
        {
            if (files.Count == 0) return;
            if (File.Exists(Path.GetFullPath(Path.IsPathRooted(spec) ? spec : Path.Combine(baseDir, spec))))
            {
                bundle.LoadWarnings.Add($"No {what} were found in '{spec}'. Deployed content of this type is not pruned until the file is corrected or the entry is removed.");
                bundle.UnresolvedContent.Add(type);
            }
            else bundle.LoadWarnings.Add($"{files.Count} file(s) in '{spec}' hold no {what}, for example '{Path.GetFileName(files[0])}'.");
        }
        void NoRule(string file, string what, params string[] types)
        {
            bundle.LoadWarnings.Add($"Not everything in '{Path.GetRelativePath(baseDir, file)}' is {what}. Deployed content of this type is not pruned until it is corrected or removed.");
            bundle.UnresolvedContent.UnionWith(types);
        }
        var seenAnalyticRuleFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in manifest.AnalyticRules)
        {
            var without = new List<string>();
            foreach (var f in Find("analyticRules", p, ["AnalyticRule"], ".yaml", ".yml", ".json"))
            {
                if (seenAnalyticRuleFiles.Add(Path.GetFullPath(f)))
                    bundle.AnalyticRules.AddRange(ContentLoaders.LoadDeployableAnalyticRules(f, bundle.LoadWarnings.Add, x => nothingIn.Add($"AnalyticRule:{Path.GetFullPath(x)}"), id => bundle.UnusedRuleIds.Add(id), () => Lost("AnalyticRule", f)));
                if (nothingIn.Contains($"AnalyticRule:{Path.GetFullPath(f)}")) without.Add(f);
            }
            Nothing(p, without, "analytic rules", "AnalyticRule");
        }
        var seenDefenderFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in manifest.DefenderDetections)
        {
            var without = new List<string>();
            foreach (var f in Find("defenderDetections", p, ["DefenderDetection"], ".json", ".yaml", ".yml"))
            {
                if (seenDefenderFiles.Add(Path.GetFullPath(f)))
                    bundle.DefenderDetections.AddRange(DefenderDetectionLoader.LoadFile(f, bundle.LoadWarnings.Add, x => nothingIn.Add($"DefenderDetection:{Path.GetFullPath(x)}"), () => bundle.UnresolvedContent.Add("DefenderDetection"), containmentRoot: baseDir));
                if (nothingIn.Contains($"DefenderDetection:{Path.GetFullPath(f)}")) without.Add(f);
            }
            Nothing(p, without, "Defender XDR custom detections", "DefenderDetection");
        }
        if (manifest.Defender?.DisableRules == true)
            foreach (var d in bundle.DefenderDetections) d.Status = DefenderDetectionDefinition.StatusDisabled;
        foreach (var src in manifest.Sigma)
        {
            var opts = new SigmaConversionOptions { Profile = overlay?.SigmaProfile ?? src.Profile ?? manifest.Defaults.SigmaProfile, CustomMappingYaml = !string.IsNullOrWhiteSpace(src.MappingFile) ? File.ReadAllText(Path.IsPathRooted(src.MappingFile) ? src.MappingFile : Path.Combine(baseDir, src.MappingFile)) : null, Enabled = overlay?.EnableRules ?? src.Enabled ?? manifest.Defaults.EnableImportedRules, QueryFrequency = src.QueryFrequency ?? manifest.Defaults.QueryFrequency, QueryPeriod = src.QueryPeriod ?? manifest.Defaults.QueryPeriod, NamePrefix = src.NamePrefix };
            foreach (var f in Find("sigma", src.Path, ["AnalyticRule"], ".yaml", ".yml"))
            {
                // More likely a mistake than a removed rule
                var without = false; opts.OnSkipped = _ => without = true;
                var found = _sigma.ConvertFile(f, opts); bundle.AnalyticRules.AddRange(found);
                if (without || found.Count == 0) NoRule(f, "a Sigma rule with a 'detection'", "AnalyticRule");
            }
        }
        foreach (var src in manifest.Yara)
        {
            var opts = new YaraConversionOptions { TargetMode = src.TargetMode ?? manifest.Defaults.YaraTargetMode, OutputKind = src.OutputKind, ExtractThreatIntel = src.ExtractThreatIntel, Enabled = overlay?.EnableRules ?? src.Enabled ?? manifest.Defaults.EnableImportedRules, QueryFrequency = src.QueryFrequency ?? manifest.Defaults.QueryFrequency, QueryPeriod = src.QueryPeriod ?? manifest.Defaults.QueryPeriod, NamePrefix = src.NamePrefix };
            foreach (var f in Find("yara", src.Path, ["AnalyticRule", "HuntingQuery"], ".yar", ".yara")) { var res = _yara.ConvertFile(f, opts); bundle.AnalyticRules.AddRange(res.AnalyticRules); bundle.HuntingQueries.AddRange(res.HuntingQueries); if (res.AnalyticRules.Count + res.HuntingQueries.Count == 0) NoRule(f, "a YARA rule", "AnalyticRule", "HuntingQuery"); if (src.ExtractThreatIntel) bundle.ThreatIntelIndicators.AddRange(res.ExtractedIndicators); }
        }
        var seenHuntingFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in manifest.HuntingQueries)
        {
            var without = new List<string>();
            foreach (var f in Find("huntingQueries", p, ["HuntingQuery"], ".yaml", ".yml", ".json", ".kql"))
            {
                if (Path.GetExtension(f).Equals(".kql", StringComparison.OrdinalIgnoreCase) && string.IsNullOrWhiteSpace(File.ReadAllText(f)))
                {
                    // More likely damaged than retired, and what it held before may still be deployed
                    if (seenHuntingFiles.Add(Path.GetFullPath(f))) bundle.LoadWarnings.Add($"'{Path.GetRelativePath(baseDir, f)}' is empty. Deployed content of this type is not pruned until the file is corrected or removed.");
                    bundle.UnresolvedContent.Add("HuntingQuery"); bundle.UnusedHuntNames.Add("*");
                    continue;
                }
                if (seenHuntingFiles.Add(Path.GetFullPath(f)))
                    bundle.HuntingQueries.AddRange(ContentLoaders.LoadDeployableHuntingQueries(f, bundle.LoadWarnings.Add, x => nothingIn.Add($"HuntingQuery:{Path.GetFullPath(x)}"), name => bundle.UnusedHuntNames.Add(name), () => Lost("HuntingQuery", f),
                        () => bundle.UnresolvedContent.Add("KqlParser"))); // It may be a parser that was moved here
                if (nothingIn.Contains($"HuntingQuery:{Path.GetFullPath(f)}")) without.Add(f);
            }
            Nothing(p, without, "hunting queries", "HuntingQuery");
        }
        LeaveOutPackageCopies(bundle);
        foreach (var src in manifest.ThreatIntel)
        {
            var opts = new ThreatIntelParseOptions { Warn = bundle.LoadWarnings.Add, Format = src.Format, Source = src.Source ?? manifest.Defaults.ThreatIntelSource, TlpLevel = src.TlpLevel ?? manifest.Defaults.ThreatIntelTlp, DefaultConfidence = src.Confidence ?? manifest.Defaults.ThreatIntelConfidence, DefaultValidDays = src.ValidDays ?? manifest.Defaults.ThreatIntelValidDays, DefaultLabels = [.. src.Labels], FeedName = src.FeedName ?? src.Source ?? src.CollectionUrl ?? src.Path };
            if (src.Type.Equals("Taxii", StringComparison.OrdinalIgnoreCase))
            {
                bundle.HasLiveThreatFeeds = true;
                if (string.IsNullOrWhiteSpace(src.CollectionUrl)) { bundle.LoadWarnings.Add("TAXII 2.1 threatIntel source is missing collectionUrl."); bundle.UnavailableThreatFeeds.Add(opts.FeedName); continue; }
                try { using var taxii = new TaxiiClient(); bundle.ThreatIntelIndicators.AddRange(taxii.PullCollectionAsync(src, opts).GetAwaiter().GetResult()); }
                catch (Exception ex) { bundle.LoadWarnings.Add($"TAXII 2.1 pull from '{SecretScrubber.Scrub(src.CollectionUrl)}' failed: {SecretScrubber.Scrub(ex.Message)}"); bundle.UnavailableThreatFeeds.Add(opts.FeedName); }
            }
            else
            {
                var files = ResolveFiles(baseDir, src.Path, [".json", ".csv", ".txt", ".stix", ".ioc"], d => { Unreadable(d, "Nothing its feed sent before is revoked", "threatIntel"); bundle.UnavailableThreatFeeds.Add(opts.FeedName); });
                if (files.Count == 0) { bundle.LoadWarnings.Add($"No threat intelligence files matched '{src.Path}'."); bundle.UnavailableThreatFeeds.Add(opts.FeedName); }
                foreach (var f in files)
                {
                    var found = _ti.ParseFile(f, opts);
                    if (found.Count == 0 && !ThreatIntelParser.IsEmptyFeed(File.ReadAllText(f), f)) { bundle.LoadWarnings.Add($"No indicators were recognised in '{f}', so nothing its feed sent before is revoked."); bundle.UnavailableThreatFeeds.Add(opts.FeedName); }
                    bundle.ThreatIntelIndicators.AddRange(found);
                }
            }
        }
        foreach (var wl in manifest.Watchlists)
        {
            var eff = overlay?.WatchlistPathOverrides.TryGetValue(wl.Alias, out var ov) == true && !string.IsNullOrWhiteSpace(ov) ? ov : wl.Path;
            var hasGlob = eff.Contains('*') || eff.Contains('?');
            var resolved = hasGlob ? "" : Path.GetFullPath(Path.IsPathRooted(eff) ? eff : Path.Combine(baseDir, eff));
            if (hasGlob || Directory.Exists(resolved))
            {
                var files = ResolveFiles(baseDir, eff, [".csv", ".json", ".yaml", ".yml"], d => Unreadable(d, "Deployed content of this type is not pruned until it can be", "watchlists", "Watchlist"));
                if (files.Count == 0) { bundle.LoadWarnings.Add($"No watchlist files matched '{eff}'."); bundle.UnresolvedContent.Add("Watchlist"); continue; }
                var inFolder = ContentLoaders.LoadWatchlistsFromFiles(files, wl, bundle.LoadWarnings.Add, null, () => bundle.UnresolvedContent.Add("Watchlist"));
                if (inFolder.Count == 0) bundle.UnresolvedContent.Add("Watchlist");
                bundle.Watchlists.AddRange(inFolder);
            }
            else if (!File.Exists(resolved)) { bundle.LoadWarnings.Add($"Watchlist file not found: {resolved}"); bundle.UnresolvedContent.Add("Watchlist"); continue; }
            else
            {
                // The file can be the settings for a data file, or have them next to it
                var found = ContentLoaders.LoadWatchlistsFromFiles([resolved], wl, bundle.LoadWarnings.Add, null, () => bundle.UnresolvedContent.Add("Watchlist"));
                if (found.Count == 0) { if (!bundle.LoadWarnings.Any(w => w.Contains(resolved, StringComparison.Ordinal))) bundle.LoadWarnings.Add($"No watchlist was found in '{resolved}'."); bundle.UnresolvedContent.Add("Watchlist"); }
                bundle.Watchlists.AddRange(found);
            }
        }
        foreach (var ex in manifest.ExchangeBlockedDomains)
        {
            var exOpts = new ExchangeDomainParseOptions { ListType = ex.ListType, DefaultNotes = ex.Notes, DefaultExpirationDays = ex.NoExpiration ? null : ex.ExpirationDays, NoExpiration = ex.NoExpiration };
            var files = ResolveFiles(baseDir, ex.Path, [".txt", ".list", ".domains", ".csv", ".yaml", ".yml", ".json", ".stix"], d => Unreadable(d, "Nothing blocked before is unblocked", "exchangeBlockedDomains", "ExchangeBlockDomain"));
            if (files.Count == 0) { bundle.LoadWarnings.Add($"No Exchange block-domain files matched '{ex.Path}'."); bundle.UnresolvedContent.Add("ExchangeBlockDomain"); continue; }
            foreach (var f in files)
            {
                var found = ExchangeDomainLoader.LoadFile(f, exOpts);
                if (found.Count == 0 && !ExchangeDomainLoader.IsEmptyList(File.ReadAllText(f), Path.GetExtension(f))) { bundle.LoadWarnings.Add($"No block list entries were recognised in '{f}', so nothing blocked before is unblocked."); bundle.UnresolvedContent.Add("ExchangeBlockDomain"); }
                bundle.ExchangeBlockedDomains.AddRange(found);
            }
        }
        if (bundle.ExchangeBlockedDomains.Count > 1)
            bundle.ExchangeBlockedDomains = ExchangeDomainLoader.Deduplicate(bundle.ExchangeBlockedDomains);
        var seenAutoFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in manifest.AutomationRules)
            foreach (var f in Find("automationRules", p, ["AutomationRule"], ".yaml", ".yml", ".json"))
                if (seenAutoFiles.Add(Path.GetFullPath(f)))
                    bundle.AutomationRules.AddRange(ContentLoaders.LoadAutomationRules(f));
        var seenWorkbookFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in manifest.Workbooks)
            foreach (var f in Find("workbooks", p, ["Workbook"], ".json"))
                if (seenWorkbookFiles.Add(Path.GetFullPath(f)))
                    bundle.Workbooks.AddRange(ContentLoaders.LoadWorkbooks(f));
        var seenParserFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in manifest.Parsers)
            foreach (var f in Find("parsers", p, ["KqlParser"], ".yaml", ".yml", ".kql"))
                if (seenParserFiles.Add(Path.GetFullPath(f)))
                    bundle.Parsers.Add(ContentLoaders.LoadParser(f));
        string Rooted(string f) => Path.IsPathRooted(f) ? f : Path.Combine(baseDir, f);
        var tuningFiles = manifest.Overlays.Concat(overlay?.Overlays ?? []).Select(Rooted).ToList();
        if (tuningFiles.Count > 0)
        {
            bundle.Overlays = OverlayService.LoadFiles(tuningFiles);
            bundle.LoadWarnings.AddRange(bundle.Overlays.Warnings);
            bundle.OverlayResults = OverlayService.Apply(bundle.AnalyticRules, bundle.Overlays);
            foreach (var r in bundle.OverlayResults.Where(r => r.Problem is not null)) bundle.LoadWarnings.Add($"Overlay '{r.OverlayKey}' ({r.DisplayName}): {r.Problem}");
        }
        foreach (var sl in manifest.SkipLists.Select(Rooted))
        {
            if (!File.Exists(sl)) { bundle.LoadWarnings.Add($"Skip list not found: {sl}"); continue; }
            var skip = Drover.Core.Validation.UpstreamContentChecker.LoadSkipList(sl);
            foreach (var r in bundle.AnalyticRules.Where(r => r.KnownIds().Any(skip.Contains) || skip.Contains(r.AlertRuleTemplateName ?? "")).ToList())
            { bundle.AnalyticRules.Remove(r); bundle.LoadWarnings.Add($"Skipped '{r.DisplayName}' ({r.ResolveRuleId()}): listed in {Path.GetFileName(sl)}."); }
        }
        if (overlay is not null) ApplyWorkspaceOverlay(bundle, overlay);
        return bundle;
    }

    /// <summary>
    /// A solution folder has its content as files and again in its package, with the rules switched off and other IDs for the hunting
    /// queries. The files count, whatever the order they were read in.
    /// </summary>
    public static void LeaveOutPackageCopies(DroverBundle bundle)
    {
        if (!bundle.AnalyticRules.Any(r => r.FromPackage) && !bundle.HuntingQueries.Any(h => h.FromPackage)) return;
        var rules = bundle.AnalyticRules.Where(r => !r.FromPackage).Select(r => r.ResolveRuleId()).Concat(bundle.UnusedRuleIds).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var hunts = bundle.HuntingQueries.Where(h => !h.FromPackage).Select(h => h.DisplayName).Concat(bundle.UnusedHuntNames).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var n = bundle.AnalyticRules.RemoveAll(r => r.FromPackage && (rules.Contains(r.ResolveRuleId()) || rules.Contains("*"))) + bundle.HuntingQueries.RemoveAll(h => h.FromPackage && (hunts.Contains(h.DisplayName) || hunts.Contains("*")));
        if (n > 0) bundle.LoadWarnings.Add($"{n} item(s) in solution packages were left out, because their own files are here as well{(rules.Contains("*") || hunts.Contains("*") ? " or may be in what could not be read" : "")}.");
    }

    internal static void ApplyWorkspaceOverlay(DroverBundle bundle, WorkspaceOverlayConfig overlay)
    {
        if (overlay.ExcludeRules.Count > 0)
        {
            var exSet = new HashSet<string>(overlay.ExcludeRules, StringComparer.OrdinalIgnoreCase);
            bundle.AnalyticRules.RemoveAll(r => r.KnownIds().Any(exSet.Contains) || overlay.ExcludeRules.Any(ex => r.DisplayName.Contains(ex, StringComparison.OrdinalIgnoreCase)));
        }
        foreach (var r in bundle.AnalyticRules)
        {
            var rid = (overlay.RuleSeverityOverrides.Count > 0 || overlay.RuleEnableOverrides.Count > 0) ? r.ResolveRuleId() : "";
            if (overlay.EnableRules.HasValue) r.Enabled = overlay.EnableRules.Value;
            if (!string.IsNullOrWhiteSpace(overlay.SeverityOverride)) r.Severity = SentinelPayloadBuilder.NormalizeSeverity(overlay.SeverityOverride);
            if (overlay.RuleSeverityOverrides.TryGetValue(r.DisplayName, out var s) || overlay.RuleSeverityOverrides.TryGetValue(rid, out s)) r.Severity = SentinelPayloadBuilder.NormalizeSeverity(s);
            if (overlay.RuleEnableOverrides.TryGetValue(r.DisplayName, out var e) || overlay.RuleEnableOverrides.TryGetValue(rid, out e)) r.Enabled = e;
        }
    }

    public Task<DeploymentPlan> BuildPlanAsync(DroverBundle bundle, ISentinelClient? client = null, CancellationToken ct = default) => BuildPlanAsync(bundle, client, null, false, false, ct, null);
    public Task<DeploymentPlan> BuildPlanAsync(DroverBundle bundle, ISentinelClient? client, DroverStateManifest? state, bool includeOrphans, CancellationToken ct = default) => BuildPlanAsync(bundle, client, state, includeOrphans, false, ct, null);
    public Task<DeploymentPlan> BuildPlanAsync(DroverBundle bundle, ISentinelClient? client, DroverStateManifest? state, bool includeOrphans, bool skipExistingEnabledAnalyticRules, CancellationToken ct = default) =>
        BuildPlanAsync(bundle, client, state, includeOrphans, skipExistingEnabledAnalyticRules, ct, null);
    public async Task<DeploymentPlan> BuildPlanAsync(DroverBundle bundle, ISentinelClient? client, DroverStateManifest? state, bool includeOrphans, bool skipExistingEnabledAnalyticRules, CancellationToken ct, IDefenderClient? defenderClient) =>
        (await BuildPlanInternalAsync(bundle, client, state, includeOrphans, skipExistingEnabledAnalyticRules, ct, defenderClient)).Plan;

    private async Task<(DeploymentPlan Plan, List<AnalyticRuleDefinition>? LiveRules, List<DefenderDetectionDefinition>? LiveDefender)> BuildPlanInternalAsync(DroverBundle bundle, ISentinelClient? client, DroverStateManifest? state, bool includeOrphans, bool skipExistingEnabled, CancellationToken ct, IDefenderClient? defenderClient = null)
    {
        var liveSentinel = client is { Target.IsConfigured: true } ? client : null;
        if (liveSentinel is not null) ReconciliationEngine.EnsureStateMatches(state, liveSentinel.Target);
        var defenderKey = defenderClient is not null ? await defenderClient.ResolveTenantKeyAsync(ct) : null;
        if (defenderClient is not null) ReconciliationEngine.EnsureStateMatchesDefender(state, defenderClient.Target, defenderKey);
        var plan = new DeploymentPlan { OfflineMode = liveSentinel is null && defenderClient is null, WorkspaceName = liveSentinel?.Target.WorkspaceName ?? defenderClient?.Target.DisplayTarget, Validation = _validator.ValidateBundle(bundle) };
        Dictionary<string, AnalyticRuleDefinition> exRules = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, DefenderDetectionDefinition> exDefender = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, HuntingQueryDefinition> exHunts = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, KqlParserDefinition> exParsers = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, AutomationRuleDefinition> exAuto = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, WatchlistMetadataInfo> exWls = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, WorkbookDefinition> exWbs = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, ContentHubPackageInfo> installed = new(StringComparer.OrdinalIgnoreCase);
        List<AnalyticRuleDefinition>? liveRules = null; List<DefenderDetectionDefinition>? liveDefender = null; List<PlanItem> templateDrift = [];

        var hasSentinelContent = bundle.AnalyticRules.Count > 0 || bundle.HuntingQueries.Count > 0 || bundle.Parsers.Count > 0 || bundle.Watchlists.Count > 0 || bundle.AutomationRules.Count > 0 || bundle.Workbooks.Count > 0 || bundle.ContentHubSolutions.Count > 0 || (state?.Resources.Any(r => !r.ResourceType.Equals("DefenderDetection", StringComparison.OrdinalIgnoreCase)) == true);
        if (liveSentinel is not null && (hasSentinelContent || defenderClient is null))
        {
            var rulesT = liveSentinel.ListAnalyticRulesAsync(ct); var autoT = liveSentinel.ListAutomationRulesAsync(ct); var wlT = liveSentinel.ListWatchlistsAsync(ct);
            var wbT = liveSentinel.ListWorkbooksAsync(ct); var pkgT = liveSentinel.ListInstalledContentHubPackagesAsync(ct);
            var ssT = liveSentinel is SentinelRestClient rc ? rc.ListSavedSearchesSplitAsync(ct) : FetchSavedSearchesSeparateAsync(liveSentinel, ct);
            await Task.WhenAll(rulesT, ssT, autoT, wlT, wbT, pkgT);
            liveRules = rulesT.Result;
            var duplicates = new List<DuplicateDeployment>();
            DeployedNames.Adopt(bundle.AnalyticRules, DeployedNames.MarkLive(liveRules, liveSentinel.Target), liveSentinel.Target, "AnalyticRule", r => r.DisplayName, r => r.SourcePath, duplicates);
            DeployedNames.Adopt(bundle.HuntingQueries, DeployedNames.MarkLive(ssT.Result.Hunts, liveSentinel.Target), liveSentinel.Target, "HuntingQuery", h => h.DisplayName, h => h.SourcePath, duplicates);
            DeployedNames.Adopt(bundle.Parsers, DeployedNames.MarkLive(ssT.Result.Parsers, liveSentinel.Target), liveSentinel.Target, "KqlParser", p => p.FunctionAlias, p => p.SourcePath, duplicates);
            DeployedNames.Adopt(bundle.AutomationRules, DeployedNames.MarkLive(autoT.Result, liveSentinel.Target), liveSentinel.Target, "AutomationRule", a => a.DisplayName, a => a.SourcePath, duplicates);
            DeployedNames.Adopt(bundle.Workbooks, DeployedNames.MarkLive(wbT.Result, liveSentinel.Target), liveSentinel.Target, "Workbook", w => w.DisplayName, w => w.SourcePath, duplicates);
            foreach (var d in duplicates)
                plan.Validation.Issues.Add(new(ValidationSeverity.Warning, "DR-ID-001", d.ResourceType, d.DisplayName, $"Two copies are live: '{d.Current}' and '{d.Legacy}', the ID older PowerShell releases used. Drover manages the first; delete the second if you no longer need it.", d.SourcePath));
            foreach (var r in liveRules) { if (!string.IsNullOrWhiteSpace(r.Id)) exRules[r.Id] = r; exRules[r.ResolveRuleId()] = r; }
            foreach (var h in ssT.Result.Hunts) { if (!string.IsNullOrWhiteSpace(h.Id)) exHunts[h.Id] = h; exHunts[h.ResolveSearchId()] = h; }
            foreach (var p in ssT.Result.Parsers) { if (!string.IsNullOrWhiteSpace(p.Id)) exParsers[p.Id] = p; exParsers[p.ResolveSearchId()] = p; }
            foreach (var a in autoT.Result) { if (!string.IsNullOrWhiteSpace(a.Id)) exAuto[a.Id] = a; exAuto[a.ResolveRuleId()] = a; }
            foreach (var w in wlT.Result) exWls[w.Alias] = w;
            foreach (var wb in wbT.Result) { if (!string.IsNullOrWhiteSpace(wb.Id)) exWbs[wb.Id] = wb; exWbs[wb.ResolveWorkbookId()] = wb; }
            foreach (var pkg in pkgT.Result) installed[pkg.ContentId] = pkg;
            if (exWls.Count == 0) foreach (var al in await liveSentinel.ListWatchlistAliasesAsync(ct)) exWls[al] = new() { Alias = al };
            try { templateDrift = await new ContentHubService(liveSentinel).DetectTemplateDriftAsync(liveRules, ct); } catch (Exception ex) when (ex is not OperationCanceledException) { }
        }
        else DeployedNames.Clear(bundle);

        var hasDefenderState = state?.Resources.Any(r => r.ResourceType.Equals("DefenderDetection", StringComparison.OrdinalIgnoreCase)) == true;
        if (defenderClient is not null && (bundle.DefenderDetections.Count > 0 || hasDefenderState))
        {
            // Never swallow permission or transport errors: an unreadable tenant must never look empty.
            liveDefender = await defenderClient.ListDetectionRulesAsync(ct);
            foreach (var d in liveDefender)
            {
                if (!string.IsNullOrWhiteSpace(d.Id)) exDefender[d.Id] = d;
                exDefender[d.ResolveRuleId()] = d;
            }
        }

        List<ContentHubPackageInfo>? catalogue = null;
        foreach (var sol in bundle.ContentHubSolutions)
        {
            var inst = installed.GetValueOrDefault(sol.ContentId);
            var (operation, reason) = SolutionVersions.Decide(sol.Version, inst?.Version, null);
            if (liveSentinel is not null && operation != PlanOperation.Unchanged)
            {
                try { catalogue ??= await liveSentinel.ListContentHubCatalogAsync(null, ct); } catch (Exception ex) when (ex is not OperationCanceledException) { catalogue = []; }
                (operation, reason) = SolutionVersions.Decide(sol.Version, inst?.Version, await SolutionVersions.OfferedAsync(liveSentinel, sol.ContentId, ct, catalogue));
            }
            plan.Items.Add(new("ContentHubSolution", sol.ContentId, sol.DisplayName ?? inst?.DisplayName ?? sol.ContentId, operation, reason));
        }
        plan.Items.AddRange(templateDrift);

        var enabledNames = exRules.Values.Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.DisplayName)).Select(r => r.DisplayName.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var r in bundle.AnalyticRules)
        {
            var id = r.ResolveRuleId();
            if (exRules.TryGetValue(id, out var cur))
            {
                if (skipExistingEnabled && cur.Enabled) { plan.Items.Add(new("AnalyticRule", id, r.DisplayName, PlanOperation.Skip, "Already enabled in workspace (skipped via --skip-existing-enabled)", r.SourcePath)); continue; }
                var d = ReconciliationEngine.DiffAnalyticRule(cur, r); plan.Items.Add(new("AnalyticRule", id, r.DisplayName, d.Operation, OverlayNote(r, d.Reason), r.SourcePath, d.Changes));
            }
            else if (skipExistingEnabled && !string.IsNullOrWhiteSpace(r.DisplayName) && enabledNames.Contains(r.DisplayName.Trim()))
                plan.Items.Add(new("AnalyticRule", id, r.DisplayName, PlanOperation.Skip, "Matching rule name already enabled in workspace (skipped via --skip-existing-enabled)", r.SourcePath));
            else plan.Items.Add(new("AnalyticRule", id, r.DisplayName, PlanOperation.Create, OverlayNote(r, $"New {r.SourceFormat ?? "Scheduled"} analytic rule"), r.SourcePath));
        }

        var enabledDefenderNames = exDefender.Values.Where(d => d.IsEnabled && !string.IsNullOrWhiteSpace(d.DisplayName)).Select(d => d.DisplayName.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var liveDefenderByName = exDefender.Values.Where(d => !string.IsNullOrWhiteSpace(d.DisplayName)).GroupBy(d => d.DisplayName.Trim(), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        foreach (var d in bundle.DefenderDetections)
        {
            var id = d.ResolveRuleId();
            if (exDefender.TryGetValue(id, out var cur))
            {
                if (skipExistingEnabled && cur.IsEnabled)
                {
                    plan.Items.Add(new("DefenderDetection", id, d.DisplayName, PlanOperation.Skip, "Already enabled in Defender XDR (skipped via --skip-existing-enabled)", d.SourcePath));
                    continue;
                }
                var diff = ReconciliationEngine.DiffDefenderDetection(cur, d);
                plan.Items.Add(new("DefenderDetection", id, d.DisplayName, diff.Operation, diff.Reason, d.SourcePath, diff.Changes));
            }
            else if (skipExistingEnabled && !string.IsNullOrWhiteSpace(d.DisplayName) && enabledDefenderNames.Contains(d.DisplayName.Trim()))
            {
                plan.Items.Add(new("DefenderDetection", id, d.DisplayName, PlanOperation.Skip, "Matching Defender detection name already enabled in tenant (skipped via --skip-existing-enabled)", d.SourcePath));
            }
            else
            {
                var twinNote = !string.IsNullOrWhiteSpace(d.DisplayName) && liveDefenderByName.TryGetValue(d.DisplayName.Trim(), out var twin)
                    ? $" (note: tenant already has '{twin.DisplayName}' under id '{twin.ResolveRuleId()}')"
                    : "";
                plan.Items.Add(new("DefenderDetection", id, d.DisplayName, PlanOperation.Create, $"New Defender XDR custom detection ({d.Status}, {d.Frequency ?? "?"}){twinNote}", d.SourcePath));
            }
        }

        PlanResources(plan, bundle.HuntingQueries, exHunts, "HuntingQuery", h => h.ResolveSearchId(), h => h.DisplayName, h => h.SourcePath, ReconciliationEngine.DiffHuntingQuery, _ => "New hunting query");
        PlanResources(plan, bundle.Parsers, exParsers, "KqlParser", p => p.ResolveSearchId(), p => p.FunctionAlias, p => p.SourcePath, ReconciliationEngine.DiffParser, _ => "New KQL parser function");
        PlanResources(plan, bundle.Watchlists, exWls, "Watchlist", w => w.Alias, w => w.DisplayName, w => w.SourcePath, ReconciliationEngine.DiffWatchlist, w => $"Create with rawContent CSV ({w.Items.Count} item(s))");
        if (liveSentinel is not null) await PlanWatchlistRowsAsync(plan, bundle.Watchlists, liveSentinel, ct);
        PlanResources(plan, bundle.AutomationRules, exAuto, "AutomationRule", a => a.ResolveRuleId(), a => a.DisplayName, a => a.SourcePath, ReconciliationEngine.DiffAutomationRule, a => $"New automation rule (Order {a.Order})");
        PlanResources(plan, bundle.Workbooks, exWbs, "Workbook", wb => wb.ResolveWorkbookId(), wb => wb.DisplayName, wb => wb.SourcePath, (c, d) => ReconciliationEngine.DiffWorkbook(c, d, liveSentinel!.Target), _ => "New Sentinel workbook");

        if (bundle.ThreatIntelIndicators.Count > 0)
            plan.Items.Add(new("ThreatIntel", $"batch-{bundle.ThreatIntelIndicators.Count}", $"{bundle.ThreatIntelIndicators.Count} STIX 2.1 indicator(s)", PlanOperation.Upload, $"Upload in {(bundle.ThreatIntelIndicators.Count + 99) / 100} batch(es) of up to 100"));

        string? LiveDigest(string type, string id)
        {
            var body = type switch
            {
                "AnalyticRule" => exRules.TryGetValue(id, out var r) ? SentinelPayloadBuilder.BuildAnalyticRulePayload(r) : null,
                "DefenderDetection" => exDefender.TryGetValue(id, out var d) ? ReconciliationEngine.CanonicalizeDefenderBody(d) : null,
                "HuntingQuery" => exHunts.TryGetValue(id, out var h) ? SentinelPayloadBuilder.BuildHuntingQueryPayload(h) : null,
                "KqlParser" => exParsers.TryGetValue(id, out var p) ? SentinelPayloadBuilder.BuildKqlParserPayload(p) : null,
                "AutomationRule" => exAuto.TryGetValue(id, out var a) ? SentinelPayloadBuilder.BuildAutomationRulePayload(a) : null,
                "Watchlist" => exWls.TryGetValue(id, out var w) ? System.Text.Json.JsonSerializer.SerializeToNode(new { w.DisplayName, w.Description, w.ItemsSearchKey, w.Labels }) : null,
                "Workbook" => exWbs.TryGetValue(id, out var wb) ? System.Text.Json.JsonSerializer.SerializeToNode(new { wb.DisplayName, wb.Category, wb.SerializedData }) : null,
                _ => null
            };
            return body is null ? null : ReconciliationEngine.ComputeSha256Hex(ReconciliationEngine.CanonicalizeNode(body));
        }

        if (state is { Resources.Count: > 0 })
        {
            var desiredKeys = new HashSet<string>(DeployedNames.StateKeys(bundle), StringComparer.OrdinalIgnoreCase); var desiredPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var e in EnumerateTracked(bundle)) { desiredKeys.Add($"{e.ResourceType}:{e.ResourceId}"); if (!string.IsNullOrWhiteSpace(e.SourcePath)) desiredPaths.Add($"{e.ResourceType}:{e.SourcePath}"); }
            // Both are saved searches, so deleting the one would delete the other
            foreach (var k in desiredKeys.ToList())
                if (k.StartsWith("KqlParser:", StringComparison.OrdinalIgnoreCase)) desiredKeys.Add($"HuntingQuery:{k[10..]}");
                else if (k.StartsWith("HuntingQuery:", StringComparison.OrdinalIgnoreCase)) desiredKeys.Add($"KqlParser:{k[13..]}");
            var seenOrphans = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var t in state.Resources)
            {
                var key = $"{t.ResourceType}:{t.ResourceId}";
                if (desiredKeys.Contains(key) || !seenOrphans.Add(key)) continue;
                var reason = !string.IsNullOrWhiteSpace(t.SourcePath) && desiredPaths.Contains($"{t.ResourceType}:{t.SourcePath}") ? "Renamed resource (old ID replaced by new ID in bundle)" : "Orphaned resource (removed from bundle)";
                if (includeOrphans && bundle.KeepsUntracked(t.ResourceType)) plan.Items.Add(new(t.ResourceType, t.ResourceId, t.DisplayName, PlanOperation.Skip, "Kept: not in the bundle, but the manifest names content that was not found (see the warnings)", t.SourcePath));
                else plan.Items.Add(new(t.ResourceType, t.ResourceId, t.DisplayName, includeOrphans ? PlanOperation.Delete : PlanOperation.Skip, includeOrphans ? $"{reason} [will prune]" : $"{reason} [pass --prune to remove]", t.SourcePath) { LiveDigest = includeOrphans ? LiveDigest(t.ResourceType, t.ResourceId) : null });
            }
        }
        return (plan, liveRules, liveDefender);
    }

    /// <summary>
    /// Says how many rows each watchlist update would add, change and delete. Counts only: rows often name people, and plans are
    /// posted to pull requests.
    /// </summary>
    private static async Task PlanWatchlistRowsAsync(DeploymentPlan plan, List<WatchlistDefinition> watchlists, ISentinelClient client, CancellationToken ct)
    {
        foreach (var wl in watchlists.Where(w => w.Items.Count > 0))
        {
            var at = plan.Items.FindIndex(i => i.ResourceType == "Watchlist" && i.Operation == PlanOperation.Update && i.ResourceId.Equals(wl.Alias, StringComparison.OrdinalIgnoreCase));
            if (at < 0) continue;
            var item = plan.Items[at]; var settings = item.Changes?.Where(c => c.Field != "items").ToList() ?? [];
            string rows;
            try
            {
                var (_, puts, deletes, changed) = SentinelRestClient.CompareWatchlistRows(wl, await client.ListRawResourcesAsync(RawResourceKinds.WatchlistItems(wl.Alias), ct));
                if (puts.Count == 0 && deletes.Count == 0)
                {
                    plan.Items[at] = settings.Count == 0 ? item with { Operation = PlanOperation.Unchanged, Reason = "In sync", Changes = null }
                        : item with { Reason = $"Changed: {string.Join(", ", settings.Select(c => c.Field))}", Changes = settings };
                    continue;
                }
                rows = $"Rows: {puts.Count - changed} to add, {changed} to change, {deletes.Count} to delete";
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { rows = $"Rows: {wl.Items.Count} in the repo; the live rows could not be read, so changes and deletions are unknown"; }
            var reason = settings.Count == 0 ? rows : $"Changed: {string.Join(", ", settings.Select(c => c.Field))}. {rows}";
            plan.Items[at] = item with { Reason = reason, Changes = [.. settings, new("items", "workspace", rows)] };
        }
    }

    private static string OverlayNote(AnalyticRuleDefinition r, string reason) => r.Metadata.TryGetValue(OverlayService.MetadataKey, out var k) ? $"{reason} [overlay: {k}]" : reason;

    private static async Task<(List<HuntingQueryDefinition> Hunts, List<KqlParserDefinition> Parsers)> FetchSavedSearchesSeparateAsync(ISentinelClient c, CancellationToken ct) { var h = c.ListHuntingQueriesAsync(ct); var p = c.ListParsersAsync(ct); await Task.WhenAll(h, p); return (h.Result, p.Result); }

    private static void PlanResources<TD, TE>(DeploymentPlan plan, List<TD> items, Dictionary<string, TE> existing, string type, Func<TD, string> idFn, Func<TD, string> nameFn, Func<TD, string?> pathFn, Func<TE, TD, DiffResult> diffFn, Func<TD, string> createReason)
    {
        foreach (var item in items)
        {
            var id = idFn(item);
            if (existing.TryGetValue(id, out var cur)) { var d = diffFn(cur, item); plan.Items.Add(new(type, id, nameFn(item), d.Operation, d.Reason, pathFn(item), d.Changes)); }
            else plan.Items.Add(new(type, id, nameFn(item), PlanOperation.Create, createReason(item), pathFn(item)));
        }
    }

    public Task<DeploymentSummary> DeployBundleAsync(DroverBundle bundle, ISentinelClient client, bool dryRun = false, int maxConcurrency = 4, CancellationToken ct = default) =>
        DeployBundleAsync(bundle, client, new DeployOptions { DryRun = dryRun, MaxConcurrency = maxConcurrency, Force = true }, ct);

    public async Task<DeploymentSummary> DeployBundleAsync(DroverBundle bundle, ISentinelClient client, DeployOptions options, CancellationToken ct = default)
    {
        if (options.MaxChanges is < 0)
            throw new ArgumentOutOfRangeException(nameof(options), $"MaxChanges must be a non-negative integer (got {options.MaxChanges.Value}).");
        var summary = new DeploymentSummary { DryRun = options.DryRun, StartedAt = DateTimeOffset.UtcNow };
        using var stateLock = options.DryRun ? null : StateLock.Acquire(options.StatePath);
        var state = !string.IsNullOrWhiteSpace(options.StatePath) ? ReconciliationEngine.LoadState(options.StatePath) : null;
        var liveSentinel = client is { Target.IsConfigured: true } ? client : null;
        var defenderClient = options.DefenderClient;
        if (liveSentinel is not null) ReconciliationEngine.EnsureStateMatches(state, liveSentinel.Target);
        var defenderKey = defenderClient is not null ? await defenderClient.ResolveTenantKeyAsync(ct) : null;
        if (defenderClient is not null) ReconciliationEngine.EnsureStateMatchesDefender(state, defenderClient.Target, defenderKey);
        DeploymentPlan? plan = options.ReviewedPlan; List<AnalyticRuleDefinition>? liveRules = null; List<DefenderDetectionDefinition>? liveDefender = null;
        if (plan is null && (!options.Force || options.Prune || options.MaxChanges.HasValue || options.SkipExistingEnabledAnalyticRules))
            (plan, liveRules, liveDefender) = await BuildPlanInternalAsync(bundle, liveSentinel, state, options.Prune, options.SkipExistingEnabledAnalyticRules, ct, defenderClient);
        else
        {
            if (liveSentinel is not null) await DeployedNames.AdoptAsync(bundle, liveSentinel, ct);
            if (!options.DryRun && defenderClient is not null && bundle.DefenderDetections.Count > 0)
                liveDefender = await defenderClient.ListDetectionRulesAsync(ct);
        }

        HashSet<string>? enabledIds = null, enabledNames = null;
        if (options.SkipExistingEnabledAnalyticRules && bundle.AnalyticRules.Count > 0 && liveSentinel is not null)
        {
            liveRules ??= await liveSentinel.ListAnalyticRulesAsync(ct);
            enabledIds = liveRules.Where(r => r.Enabled).Select(r => r.ResolveRuleId()).ToHashSet(StringComparer.OrdinalIgnoreCase);
            enabledNames = liveRules.Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.DisplayName)).Select(r => r.DisplayName.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }
        Dictionary<string, DefenderDetectionDefinition>? liveDefenderById = null;
        HashSet<string>? enabledDefenderIds = null, enabledDefenderNames = null;
        if (defenderClient is not null && bundle.DefenderDetections.Count > 0 && (liveDefender is not null || !options.DryRun || options.SkipExistingEnabledAnalyticRules))
        {
            liveDefender ??= await defenderClient.ListDetectionRulesAsync(ct);
            liveDefenderById = liveDefender.GroupBy(d => d.ResolveRuleId(), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            if (options.SkipExistingEnabledAnalyticRules)
            {
                enabledDefenderIds = liveDefender.Where(d => d.IsEnabled).Select(d => d.ResolveRuleId()).ToHashSet(StringComparer.OrdinalIgnoreCase);
                enabledDefenderNames = liveDefender.Where(d => d.IsEnabled && !string.IsNullOrWhiteSpace(d.DisplayName)).Select(d => d.DisplayName.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
            }
        }
        if (options.MaxChanges.HasValue && plan is not null && plan.TotalChangeCount > options.MaxChanges.Value)
            throw new InvalidOperationException($"Blast-radius guardrail triggered: plan contains {plan.TotalChangeCount} change(s), exceeding --max-changes {options.MaxChanges.Value}. Review the plan or raise --max-changes.");

        var opLookup = plan?.Items.GroupBy(i => $"{i.ResourceType}:{i.ResourceId}", StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First().Operation, StringComparer.OrdinalIgnoreCase);
        bool ShouldSkip(string type, string id, out PlanOperation op) { op = PlanOperation.Update; return !options.Force && opLookup is not null && opLookup.TryGetValue($"{type}:{id}", out op) && op is PlanOperation.Unchanged or PlanOperation.Skip; }

        var hub = new ContentHubService(client); var gate = new Lock();
        void AddResult(ItemDeploymentResult r) { lock (gate) summary.Results.Add(r); }
        var attempted = new HashSet<string>(StringComparer.OrdinalIgnoreCase); var tiSucceeded = true; var tiFinished = bundle.ThreatIntelIndicators.Count == 0;
        string LiveKind(AnalyticRuleDefinition r) => plan?.Items.FirstOrDefault(i => i.ResourceType == "AnalyticRule" && i.ResourceId.Equals(r.ResolveRuleId(), StringComparison.OrdinalIgnoreCase))?.Changes?.FirstOrDefault(c => c.Field == "kind")?.Before ?? "different";
        try
        {
            var pOpts = new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, options.MaxConcurrency), CancellationToken = ct };

            foreach (var sol in bundle.ContentHubSolutions)
            {
                ct.ThrowIfCancellationRequested();
                // Says which version, because it may not be the one asked for. A forced deployment has no plan to take it from
                var reason = plan?.Items.FirstOrDefault(i => i.ResourceType == "ContentHubSolution" && i.ResourceId.Equals(sol.ContentId, StringComparison.OrdinalIgnoreCase))?.Reason
                    ?? SolutionVersions.Decide(sol.Version, null, await SolutionVersions.OfferedAsync(client, sol.ContentId, ct)).Reason;
                if (ShouldSkip("ContentHubSolution", sol.ContentId, out _)) { AddResult(new("ContentHubSolution", sol.ContentId, sol.DisplayName ?? sol.ContentId, true, "Skipped", reason)); continue; }
                var sw = Stopwatch.StartNew();
                try
                {
                    if (!options.DryRun)
                    {
                        await client.InstallContentHubSolutionAsync(sol.ContentId, sol.Version, ct);
                        if (sol.DeployAnalyticRuleTemplates)
                            foreach (var r in await hub.DeployTemplateRulesAsync(sol, ct: ct))
                                // The solution counts as installed from now on, so another deployment does not come back to its rules
                                AddResult(r.Succeeded ? r : r with { Message = $"{r.Message} To try again, install the solution '{sol.ContentId}' with its rules; deploying this bundle again does not." });
                    }
                    var missing = options.DryRun && reason == SolutionVersions.NotOffered;
                    AddResult(new("ContentHubSolution", sol.ContentId, sol.DisplayName ?? sol.ContentId, !missing, missing ? "Failed" : options.DryRun ? "WouldInstall" : "Installed", reason, sw.Elapsed));
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { AddResult(new("ContentHubSolution", sol.ContentId, sol.DisplayName ?? sol.ContentId, false, "Failed", SecretScrubber.Scrub(ex.Message), sw.Elapsed)); }
            }

            async Task DeployBatchAsync<T>(IEnumerable<T> items, string type, Func<T, string> idFn, Func<T, string> nameFn, Func<T, PlanOperation, CancellationToken, Task> exec, Func<T, PlanOperation, string>? okAction = null, Func<T, string, string?>? skipReason = null, Func<T, PlanOperation, string?>? refusal = null) =>
                await Parallel.ForEachAsync(items, pOpts, async (item, token) =>
                {
                    var id = idFn(item); var name = nameFn(item);
                    if (skipReason?.Invoke(item, id) is { } sr) { AddResult(new(type, id, name, true, "Skipped", sr)); return; }
                    if (ShouldSkip(type, id, out var op)) { AddResult(new(type, id, name, true, "Skipped", op == PlanOperation.Skip ? "Already enabled in workspace" : "In sync")); return; }
                    if (refusal?.Invoke(item, op) is { } why) { AddResult(new(type, id, name, false, "Failed", why)); return; }
                    var sw = Stopwatch.StartNew();
                    lock (gate) attempted.Add($"{type}:{id}");
                    try
                    {
                        if (!options.DryRun) await exec(item, op, token);
                        AddResult(new(type, id, name, true, okAction?.Invoke(item, op) ?? (options.DryRun ? (op == PlanOperation.Replace ? "WouldReplace" : "WouldUpsert") : (op == PlanOperation.Replace ? "Replaced" : "Upserted")), null, sw.Elapsed));
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException) { AddResult(new(type, id, name, false, "Failed", SecretScrubber.Scrub(ex.Message), sw.Elapsed)); }
                });

            await DeployBatchAsync(bundle.Parsers, "KqlParser", p => p.ResolveSearchId(), p => p.FunctionAlias, (p, _, t) => client.UpsertParserAsync(p, t));
            await DeployBatchAsync(bundle.Watchlists, "Watchlist", w => w.Alias, w => w.DisplayName, (w, _, t) => client.UpsertWatchlistAsync(w, t), (w, op) => options.DryRun ? (op == PlanOperation.Replace ? "WouldReplace" : "WouldUpsert") : (op == PlanOperation.Replace ? $"Replaced ({w.Items.Count} items)" : $"Upserted ({w.Items.Count} items)"));
            await DeployBatchAsync(bundle.AnalyticRules, "AnalyticRule", r => r.ResolveRuleId(), r => r.DisplayName, (r, _, t) => client.UpsertAnalyticRuleAsync(r, t), refusal: (r, op) => op == PlanOperation.Replace ? ReconciliationEngine.KindChangeRefused(LiveKind(r), r.Kind) : null, skipReason: (r, id) => options.SkipExistingEnabledAnalyticRules && ((enabledIds?.Contains(id) == true) || (!string.IsNullOrWhiteSpace(r.DisplayName) && enabledNames?.Contains(r.DisplayName.Trim()) == true)) ? "Already enabled in workspace" : null);
            await DeployBatchAsync(bundle.DefenderDetections, "DefenderDetection", d => d.ResolveRuleId(), d => d.DisplayName, async (d, _, t) =>
            {
                if (defenderClient is null)
                    throw new InvalidOperationException("Defender XDR tenant is not configured. Provide --tenant / DEFENDER_TENANT_ID / AZURE_TENANT_ID (or --graph-token / GRAPH_ACCESS_TOKEN) or configure defender in drover.yaml.");
                var id = d.ResolveRuleId();
                if (liveDefenderById is not null && liveDefenderById.TryGetValue(id, out var existing))
                    await defenderClient.UpdateDetectionRuleAsync(id, d, existing, t);
                else
                    await defenderClient.CreateDetectionRuleAsync(d, t);
            }, skipReason: (d, id) => options.SkipExistingEnabledAnalyticRules && ((enabledDefenderIds?.Contains(id) == true) || (!string.IsNullOrWhiteSpace(d.DisplayName) && enabledDefenderNames?.Contains(d.DisplayName.Trim()) == true)) ? "Already enabled in Defender XDR" : null);
            await DeployBatchAsync(bundle.HuntingQueries, "HuntingQuery", h => h.ResolveSearchId(), h => h.DisplayName, (h, _, t) => client.UpsertHuntingQueryAsync(h, t));
            await DeployBatchAsync(bundle.AutomationRules, "AutomationRule", a => a.ResolveRuleId(), a => a.DisplayName, (a, _, t) => client.UpsertAutomationRuleAsync(a, t));
            await DeployBatchAsync(bundle.Workbooks, "Workbook", wb => wb.ResolveWorkbookId(), wb => wb.DisplayName, (wb, _, t) => client.UpsertWorkbookAsync(wb, t));

            var allTi = new List<ThreatIntelIndicator>(bundle.ThreatIntelIndicators);
            if (options.SyncThreatIntelRevocations && state is not null) allTi.AddRange(BuildFeedRevocations(bundle.ThreatIntelIndicators, state, bundle.UnavailableThreatFeeds));
            if (allTi.Count > 0)
            {
                var sw = Stopwatch.StartNew(); var feedKey = $"bundle:{bundle.Name}:ti";
                var tiHash = ReconciliationEngine.ComputeSha256Hex(string.Join('\n', allTi.Select(i => System.Text.Json.JsonSerializer.Serialize(new { i.Pattern, i.Revoked, i.Confidence, i.TlpLevel, i.Source, i.Name, i.Description, i.Labels }))));
                // Only a recent upload of the same content is carried on with: what an older one sent may have expired by now
                var done = state is not null && state.UploadCheckpoints.TryGetValue(feedKey, out var cp) && cp.TotalCount == allTi.Count && cp.ContentHash == tiHash && cp.LastCompletedBatchIndex >= 0 && cp.UpdatedAt > DateTimeOffset.UtcNow.AddDays(-1) ? cp : null;
                var startBatch = done is null ? 0 : done.LastCompletedBatchIndex + 1; var before = done?.UploadedCount ?? 0;
                try
                {
                    int count;
                    if (options.DryRun) count = allTi.Count;
                    else if (client is SentinelRestClient rc && state is not null && !string.IsNullOrWhiteSpace(options.StatePath))
                    {
                        count = before + await rc.UploadThreatIntelIndicatorsWithCheckpointAsync(allTi, null, startBatch, (bIdx, soFar) => { state.UploadCheckpoints[feedKey] = new() { FeedKey = feedKey, LastCompletedBatchIndex = bIdx, UploadedCount = before + soFar, TotalCount = allTi.Count, ContentHash = tiHash, UpdatedAt = DateTimeOffset.UtcNow }; ReconciliationEngine.SaveState(options.StatePath!, state); }, ct);
                        state.UploadCheckpoints.Remove(feedKey);
                    }
                    else count = await client.UploadThreatIntelIndicatorsAsync(allTi, null, ct);
                    AddResult(new("ThreatIntel", "stix-upload", $"{count} indicator(s)", true, options.DryRun ? "WouldUpload" : "Uploaded", null, sw.Elapsed));
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { tiSucceeded = false; AddResult(new("ThreatIntel", "stix-upload", $"{allTi.Count} indicator(s)", false, "Failed", SecretScrubber.Scrub(ex.Message), sw.Elapsed)); }
            }

            tiFinished = true;
            var failedTypes = summary.Results.Where(r => !r.Succeeded).Select(r => r.ResourceType).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (options.Prune && plan is not null)
                foreach (var item in plan.Items.Where(i => i.Operation == PlanOperation.Delete))
                {
                    ct.ThrowIfCancellationRequested(); var sw = Stopwatch.StartNew();
                    // What failed may be the renamed copy of this one, so deleting it could leave neither in place
                    if (failedTypes.Contains(item.ResourceType))
                    {
                        AddResult(new(item.ResourceType, item.ResourceId, item.DisplayName, false, "DeleteFailed", $"Kept, because another {item.ResourceType} in this deployment failed. Fix that and deploy again to remove it.", sw.Elapsed));
                        continue;
                    }
                    try { if (!options.DryRun) await DeleteResourceAsync(client, defenderClient, item.ResourceType, item.ResourceId, ct); AddResult(new(item.ResourceType, item.ResourceId, item.DisplayName, true, options.DryRun ? "WouldDelete" : "Deleted", item.Reason, sw.Elapsed)); }
                    catch (Exception ex) when (ex is not OperationCanceledException) { AddResult(new(item.ResourceType, item.ResourceId, item.DisplayName, false, "DeleteFailed", SecretScrubber.Scrub(ex.Message), sw.Elapsed)); }
                }

        }
        catch (OperationCanceledException) when (!options.DryRun)
        {
            // Record what was done, so that nothing already deployed is left untracked
            if (!string.IsNullOrWhiteSpace(options.StatePath)) ReconciliationEngine.SaveState(options.StatePath, BuildUpdatedState(bundle, client.Target, defenderKey, state, summary, tiSucceeded && tiFinished, options.Prune, attempted));
            throw new DeploymentStoppedException(summary, ct);
        }

        if (!options.DryRun && !string.IsNullOrWhiteSpace(options.StatePath))
            ReconciliationEngine.SaveState(options.StatePath, BuildUpdatedState(bundle, client.Target, defenderKey, state, summary, tiSucceeded, options.Prune));
        if (plan?.SwitchedOff.Select(i => $"{i.ResourceType}:{i.ResourceId}").ToHashSet(StringComparer.OrdinalIgnoreCase) is { Count: > 0 } off)
            for (var i = 0; i < summary.Results.Count; i++)
                if (summary.Results[i] is { ResourceType: "AnalyticRule" or "DefenderDetection", Succeeded: true, Message: null } r && off.Contains($"{r.ResourceType}:{r.ResourceId}"))
                {
                    var where = r.ResourceType == "DefenderDetection" ? "Defender XDR" : "the workspace";
                    summary.Results[i] = r with { Message = options.DryRun ? $"would be switched off: it is on in {where}" : $"switched off: it was on in {where}" };
                }
        summary.CompletedAt = DateTimeOffset.UtcNow;
        return summary;
    }

    public static List<ThreatIntelIndicator> BuildFeedRevocations(List<ThreatIntelIndicator> currentIndicators, DroverStateManifest state, IReadOnlySet<string>? unavailableFeeds = null)
    {
        var revocations = new List<ThreatIntelIndicator>();
        var currentByFeed = currentIndicators.Where(i => !string.IsNullOrWhiteSpace(i.FeedName) && !i.Revoked).GroupBy(i => i.FeedName!, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Select(i => i.Pattern).ToHashSet(StringComparer.OrdinalIgnoreCase), StringComparer.OrdinalIgnoreCase);
        var now = DateTimeOffset.UtcNow; var until = now.AddDays(1);
        foreach (var (feedName, prevPatterns) in state.ThreatIntelFeeds)
        {
            if (unavailableFeeds?.Contains(feedName) == true) continue;
            currentByFeed.TryGetValue(feedName, out var curPatterns);
            foreach (var pat in prevPatterns)
                if (curPatterns is null || !curPatterns.Contains(pat))
                    revocations.Add(new(now, until) { Id = state.ThreatIntelIds.GetValueOrDefault(pat, ""), Pattern = pat, RawValue = pat, Name = $"[Revoked] {pat}", Description = $"Automatically revoked by Drover after removal from managed feed '{feedName}'.", Revoked = true, Confidence = 0, Source = feedName, FeedName = feedName, IndicatorKind = "revocation" });
        }
        return revocations;
    }

    private static Task DeleteResourceAsync(ISentinelClient c, IDefenderClient? defenderClient, string type, string id, CancellationToken ct)
    {
        var safeId = DroverInternal.ValidateResourceId(id, type);
        return type switch
        {
            "AnalyticRule" => c.DeleteAnalyticRuleAsync(safeId, ct), "HuntingQuery" or "KqlParser" => c.DeleteSavedSearchAsync(safeId, ct),
            "Watchlist" => c.DeleteWatchlistAsync(safeId, ct), "AutomationRule" => c.DeleteAutomationRuleAsync(safeId, ct), "Workbook" => c.DeleteWorkbookAsync(safeId, ct),
            "DefenderDetection" => defenderClient is not null ? defenderClient.DeleteDetectionRuleAsync(safeId, ct) : throw new InvalidOperationException("Cannot delete Defender XDR custom detection: Defender tenant is not configured. Provide --tenant / DEFENDER_TENANT_ID / AZURE_TENANT_ID or --graph-token / GRAPH_ACCESS_TOKEN."),
            _ => Task.CompletedTask
        };
    }

    private static IEnumerable<TrackedResourceEntry> EnumerateTracked(DroverBundle b)
    {
        foreach (var r in b.AnalyticRules) yield return new() { ResourceType = "AnalyticRule", ResourceId = r.ResolveRuleId(), DisplayName = r.DisplayName, SourcePath = r.SourcePath };
        foreach (var d in b.DefenderDetections) yield return new() { ResourceType = "DefenderDetection", ResourceId = d.ResolveRuleId(), DisplayName = d.DisplayName, SourcePath = d.SourcePath };
        foreach (var h in b.HuntingQueries) yield return new() { ResourceType = "HuntingQuery", ResourceId = h.ResolveSearchId(), DisplayName = h.DisplayName, SourcePath = h.SourcePath };
        foreach (var p in b.Parsers) yield return new() { ResourceType = "KqlParser", ResourceId = p.ResolveSearchId(), DisplayName = p.FunctionAlias, SourcePath = p.SourcePath };
        foreach (var w in b.Watchlists) yield return new() { ResourceType = "Watchlist", ResourceId = w.Alias, DisplayName = w.DisplayName, SourcePath = w.SourcePath };
        foreach (var a in b.AutomationRules) yield return new() { ResourceType = "AutomationRule", ResourceId = a.ResolveRuleId(), DisplayName = a.DisplayName, SourcePath = a.SourcePath };
        foreach (var wb in b.Workbooks) yield return new() { ResourceType = "Workbook", ResourceId = wb.ResolveWorkbookId(), DisplayName = wb.DisplayName, SourcePath = wb.SourcePath };
    }

    private static DroverStateManifest BuildUpdatedState(DroverBundle bundle, SentinelWorkspaceTarget target, string? defenderTenantKey, DroverStateManifest? previous, DeploymentSummary summary, bool tiSucceeded, bool pruned = false, IReadOnlySet<string>? attempted = null)
    {
        var state = previous ?? new DroverStateManifest();
        if (target.IsConfigured) state.WorkspaceKey = ReconciliationEngine.BuildWorkspaceKey(target);
        else if (string.IsNullOrWhiteSpace(state.WorkspaceKey) && !string.IsNullOrWhiteSpace(defenderTenantKey)) state.WorkspaceKey = defenderTenantKey;
        if (!string.IsNullOrWhiteSpace(defenderTenantKey)) state.DefenderTenantKey = defenderTenantKey;
        state.UpdatedAt = DateTimeOffset.UtcNow;
        var failedUpserts = summary.Results.Where(r => !r.Succeeded && r.Action == "Failed").Select(r => $"{r.ResourceType}:{r.ResourceId}").ToHashSet(StringComparer.OrdinalIgnoreCase);
        var failedDeletes = summary.Results.Where(r => !r.Succeeded && r.Action == "DeleteFailed").Select(r => $"{r.ResourceType}:{r.ResourceId}").ToHashSet(StringComparer.OrdinalIgnoreCase);
        var prevMap = new Dictionary<string, TrackedResourceEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in state.Resources) prevMap[$"{r.ResourceType}:{r.ResourceId}"] = r;
        var next = new List<TrackedResourceEntry>(); var nextKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in EnumerateTracked(bundle)) { var k = $"{e.ResourceType}:{e.ResourceId}"; if ((failedUpserts.Contains(k) || attempted?.Contains(k) == false) && !prevMap.ContainsKey(k)) continue; if (nextKeys.Add(k)) next.Add(e); }
        // A run that was stopped may not have got to the deletions
        if (attempted is not null)
        {
            var deleted = summary.Results.Where(r => r.Succeeded && r.Action == "Deleted").Select(r => $"{r.ResourceType}:{r.ResourceId}").ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var (k, old) in prevMap) if (!deleted.Contains(k) && nextKeys.Add(k)) next.Add(old);
        }
        else foreach (var (k, old) in prevMap) if ((!pruned || failedDeletes.Contains(k) || bundle.KeepsUntracked(old.ResourceType)) && nextKeys.Add(k)) next.Add(old);
        state.Resources = next;
        if (tiSucceeded)
        {
            var curFeeds = bundle.ThreatIntelIndicators.Where(i => !string.IsNullOrWhiteSpace(i.FeedName) && !i.Revoked).GroupBy(i => i.FeedName!, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Select(i => i.Pattern).Distinct(StringComparer.OrdinalIgnoreCase).ToList(), StringComparer.OrdinalIgnoreCase);
            foreach (var k in state.ThreatIntelFeeds.Keys.ToList()) if (!curFeeds.ContainsKey(k) && !bundle.UnavailableThreatFeeds.Contains(k)) state.ThreatIntelFeeds[k] = [];
            foreach (var (k, v) in curFeeds) if (!bundle.UnavailableThreatFeeds.Contains(k)) state.ThreatIntelFeeds[k] = v;
            foreach (var i in bundle.ThreatIntelIndicators)
                if (i.ResolveStixId() is { } stixId && stixId != new ThreatIntelIndicator { Pattern = i.Pattern }.ResolveStixId()) state.ThreatIntelIds[i.Pattern] = stixId;
            var tracked = state.ThreatIntelFeeds.Values.SelectMany(x => x).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var k in state.ThreatIntelIds.Keys.Where(k => !tracked.Contains(k)).ToList()) state.ThreatIntelIds.Remove(k);
        }
        return state;
    }

    public Task<string> ExportWorkspaceBundleAsync(ISentinelClient client, string outputDirectory, CancellationToken ct = default) => ExportWorkspaceBundleAsync(client, outputDirectory, new ExportOptions(), ct);

    public async Task<string> ExportWorkspaceBundleAsync(ISentinelClient client, string outputDirectory, ExportOptions options, CancellationToken ct = default)
    {
        var manifestPath = Path.Combine(outputDirectory, "drover.yaml");
        var earlier = options.ReplaceManifest || !File.Exists(manifestPath) ? ExportedManifest.Unchanged : CheckExportedManifest(await File.ReadAllTextAsync(manifestPath, ct));
        if (earlier == ExportedManifest.Edited)
            throw new InvalidOperationException($"'{manifestPath}' was written or changed by hand, and this export would replace it. Export to another folder, or replace it with --force (-Force in PowerShell).");
        if (earlier == ExportedManifest.Unknown)
            options.Warnings.Add("The drover.yaml here came from an earlier version of Drover, which left no checksum, so small changes made to it by hand could not be seen. It was replaced.");
        Directory.CreateDirectory(outputDirectory);
        var rules = await client.ListAnalyticRulesAsync(ct);
        if (options.EnabledOnly) rules = rules.Where(r => r.Enabled).ToList();
        await ExportItemsAsync(Path.Combine(outputDirectory, "analytic-rules"), rules, r => $"{SanitizeFileName(r.DisplayName)}-{ShortId(r.ResolveRuleId())}.yaml", r => DroverInternal.YamlCamelSerializer.Serialize(r), r => r.ResolveRuleId(), options.Warnings, ct);

        List<HuntingQueryDefinition> hunts = []; List<KqlParserDefinition> parsers = []; List<AutomationRuleDefinition> autos = []; List<WorkbookDefinition> wbs = []; List<ContentHubPackageInfo> installed = [];
        var watchlistSources = new List<WatchlistSourceConfig>();
        if (!options.AnalyticRulesOnly)
        {
            var ssT = client is SentinelRestClient rc ? rc.ListSavedSearchesSplitAsync(ct) : FetchSavedSearchesSeparateAsync(client, ct);
            var autoT = client.ListAutomationRulesAsync(ct); var wbT = client.ListWorkbooksAsync(ct); var pkgT = client.ListInstalledContentHubPackagesAsync(ct);
            await Task.WhenAll(ssT, autoT, wbT, pkgT);
            (hunts, parsers) = ssT.Result; autos = options.EnabledOnly ? autoT.Result.Where(a => a.Enabled).ToList() : autoT.Result; wbs = wbT.Result; installed = pkgT.Result;
            await ExportItemsAsync(Path.Combine(outputDirectory, "hunting-queries"), hunts, h => $"{SanitizeFileName(h.DisplayName)}-{DeterministicGuid.FromString(h.ResolveSearchId()).ToString("N")[..8]}.yaml", h => DroverInternal.YamlCamelSerializer.Serialize(h), h => h.ResolveSearchId(), options.Warnings, ct);
            await ExportItemsAsync(Path.Combine(outputDirectory, "parsers"), parsers, p => $"{SanitizeFileName(p.FunctionAlias)}-{DeterministicGuid.FromString(p.ResolveSearchId()).ToString("N")[..8]}.yaml", p => DroverInternal.YamlCamelSerializer.Serialize(p), p => p.ResolveSearchId(), options.Warnings, ct);
            await ExportItemsAsync(Path.Combine(outputDirectory, "automation-rules"), autos, a => $"{SanitizeFileName(a.DisplayName)}-{ShortId(a.ResolveRuleId())}.yaml", a => DroverInternal.YamlCamelSerializer.Serialize(a), a => a.ResolveRuleId(), options.Warnings, ct);
            var wlDir = Path.Combine(outputDirectory, "watchlists");
            var seenWlFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var wl in await client.ListWatchlistsAsync(ct))
            {
                var items = await client.ListWatchlistItemsAsync(wl.Alias, ct);
                if (items.Count == 0) // an empty CSV cannot be loaded again
                {
                    options.Warnings.Add($"Watchlist '{wl.Alias}' has no rows, so it was not exported. A backup does include it.");
                    continue;
                }
                var def = new WatchlistDefinition { Alias = wl.Alias, ItemsSearchKey = wl.ItemsSearchKey, Items = items.Select(i => new Dictionary<string, object?>(i.Where(kv => !kv.Key.StartsWith('_')), StringComparer.OrdinalIgnoreCase)).ToList() };
                Directory.CreateDirectory(wlDir);
                var stem = SanitizeFileName(wl.Alias);
                var file = seenWlFiles.Add($"{stem}.csv") ? $"{stem}.csv" : $"{stem}-{DeterministicGuid.FromString(wl.Alias).ToString("N")[..8]}.csv";
                await File.WriteAllTextAsync(Path.Combine(wlDir, file), SentinelPayloadBuilder.SerializeWatchlistToCsv(def), ct);
                watchlistSources.Add(new() { Path = $"./watchlists/{file}", Alias = wl.Alias, DisplayName = wl.DisplayName, Description = wl.Description ?? "", ItemsSearchKey = wl.ItemsSearchKey, Provider = string.IsNullOrWhiteSpace(wl.Provider) ? null : wl.Provider, Labels = wl.Labels });
            }
            await ExportItemsAsync(Path.Combine(outputDirectory, "workbooks"), wbs, wb => $"{SanitizeFileName(wb.DisplayName)}-{ShortId(wb.ResolveWorkbookId())}.json", wb => { var env = SentinelPayloadBuilder.BuildWorkbookPayload(wb, client.Target); env["name"] = wb.ResolveWorkbookId(); return env.ToJsonString(DroverInternal.JsonIndented); }, wb => wb.ResolveWorkbookId(), options.Warnings, ct);
        }

        await File.WriteAllTextAsync(manifestPath, WithChecksum(DroverInternal.YamlCamelSerializer.Serialize(new DroverManifest
        {
            Name = $"{client.Target.WorkspaceName}-export",
            Description = $"Exported from Sentinel workspace '{client.Target.WorkspaceName}' on {DateTimeOffset.UtcNow.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture)}{(options.EnabledOnly ? " (enabled rules only)" : "")}.",
            Workspace = new() { SubscriptionId = client.Target.SubscriptionId, ResourceGroupName = client.Target.ResourceGroupName, WorkspaceName = client.Target.WorkspaceName, Location = client.Target.Location, Cloud = SentinelWorkspaceTarget.ResolveCloudName(client.Target.ManagementEndpoint) },
            ContentHub = installed.Select(p => new ContentHubSolutionSpec { ContentId = p.ContentId, DisplayName = p.DisplayName, Version = p.Version }).ToList(),
            AnalyticRules = rules.Count > 0 ? ["./analytic-rules"] : [], HuntingQueries = hunts.Count > 0 ? ["./hunting-queries"] : [],
            Parsers = parsers.Count > 0 ? ["./parsers"] : [], AutomationRules = autos.Count > 0 ? ["./automation-rules"] : [], Workbooks = wbs.Count > 0 ? ["./workbooks"] : [],
            Watchlists = watchlistSources
        })), ct);
        return manifestPath;
    }

    /// <summary>
    /// What exports wrote before they had a checksum, as "path=value" for each setting. Anything else in a manifest is somebody's work, such as
    /// overlays or rollout targets. The PowerShell module has the same list.
    /// </summary>
    private static readonly Regex ExportedSetting = new("""
        ^(?:(?:apiVersion|workspace\.\w+|contentHub\.(?:contentId|displayName|version)|watchlists\.(?!path=)\w+)=.*
        |name=.*-export|description=Exported\ from\ Sentinel\ workspace\ .*|contentHub\.\w+=false|watchlists\.path=\./watchlists/.*
        |analyticRules=\./analytic-rules|huntingQueries=\./hunting-queries|parsers=\./parsers|automationRules=\./automation-rules|workbooks=\./workbooks
        |defaults\.(?:sigmaProfile=SentinelNative|yaraTargetMode=DefenderXDR|enableImportedRules=true|queryFrequency=PT1H|queryPeriod=PT1H|threatIntelSource=Drover
        |threatIntelTlp=TLP:AMBER|threatIntelConfidence=75|threatIntelValidDays=90|maxConcurrency=4))$
        """, RegexOptions.IgnorePatternWhitespace | RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.CultureInvariant);

    /// <summary>Unknown is an export from before the checksum, that looks unchanged.</summary>
    internal enum ExportedManifest { Unchanged, Unknown, Edited }

    private static readonly Regex ChecksumLine = new(@"\A# Exported by Drover \(sha256 (?<sum>[0-9a-f]{64})\)[^\n]*\n", RegexOptions.CultureInvariant);

    /// <summary>The PowerShell module writes and reads the same line.</summary>
    internal static string WithChecksum(string yaml) => $"# Exported by Drover (sha256 {ManifestChecksum(yaml)}). Once this file is edited, an export stops instead of replacing it.\n{yaml}";

    private static string ManifestChecksum(string yaml) =>
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(yaml.Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd('\n'))));

    internal static ExportedManifest CheckExportedManifest(string yaml)
    {
        if (string.IsNullOrWhiteSpace(yaml)) return ExportedManifest.Unchanged;
        var text = yaml.Replace("\r\n", "\n", StringComparison.Ordinal);
        if (ChecksumLine.Match(text) is { Success: true } line)
            return line.Groups["sum"].Value == ManifestChecksum(text[line.Length..]) ? ExportedManifest.Unchanged : ExportedManifest.Edited;
        return LooksExported(text) ? ExportedManifest.Unknown : ExportedManifest.Edited;
    }

    private static bool LooksExported(string yaml)
    {
        if (yaml.Contains('#')) return false;
        object? root;
        try { root = DroverInternal.YamlRaw.Deserialize<object>(yaml); }
        catch (YamlDotNet.Core.YamlException) { return false; }
        var settings = Settings("", root).ToList();
        return settings.Any(s => s.StartsWith("name=", StringComparison.OrdinalIgnoreCase)) && settings.All(s => ExportedSetting.IsMatch(s));

        static IEnumerable<string> Settings(string path, object? value) => value switch
        {
            System.Collections.IDictionary map => map.Keys.Cast<object>().SelectMany(k => Settings(path.Length == 0 ? $"{k}" : $"{path}.{k}", map[k])),
            System.Collections.IList list => list.Cast<object?>().SelectMany(v => Settings(path, v)),
            null or "" => [],
            _ => [$"{path}={value}"]
        };
    }

    /// <summary>
    /// Writes one file per item. The manifest deploys whole folders, so a file left by an earlier export would bring back what has been
    /// deleted since: those are reported, not removed, because they may be someone's own.
    /// </summary>
    private static async Task ExportItemsAsync<T>(string dir, List<T> items, Func<T, string> nameFn, Func<T, string> serFn, Func<T, string> idFn, List<string> warnings, CancellationToken ct)
    {
        Directory.CreateDirectory(dir);
        var written = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in items)
        {
            var file = nameFn(item);
            // Same title and same start of the ID
            if (!written.Add(file)) written.Add(file = $"{Path.GetFileNameWithoutExtension(file)}-{DeterministicGuid.FromString(idFn(item)).ToString("N")[..8]}{Path.GetExtension(file)}");
            await File.WriteAllTextAsync(Path.Combine(dir, file), serFn(item), ct);
        }
        if (items.Count == 0) return;
        string[] read = [".yaml", ".yml", ".json", ".kql"];
        var old = Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories).Select(f => Path.GetRelativePath(dir, f)).Where(f => read.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase) && !written.Contains(f)).Order(StringComparer.OrdinalIgnoreCase).ToList();
        if (old.Count > 0)
            warnings.Add($"{old.Count} file(s) in '{Path.GetFileName(dir)}' are not part of this export, for example '{old[0]}'. The exported manifest deploys the whole folder, so they would be deployed too. Remove them, or export to an empty folder.");
    }

    public static List<string> ResolveFiles(string baseDir, string pathSpec, params string[] extensions) => ResolveFiles(baseDir, pathSpec, extensions, null);

    /// <param name="onUnreadable">Called with each folder that cannot be read, because what it holds is missing from the result.</param>
    public static List<string> ResolveFiles(string baseDir, string pathSpec, string[] extensions, Action<string>? onUnreadable)
    {
        if (string.IsNullOrWhiteSpace(pathSpec)) return [];
        // Skip the '?' in Win32 device prefixes (\\?\C:\..., \\.\...) so it is not treated as a wildcard.
        var devPrefix = pathSpec.StartsWith(@"\\?\", StringComparison.Ordinal) || pathSpec.StartsWith(@"\\.\", StringComparison.Ordinal) || pathSpec.StartsWith("//?/", StringComparison.Ordinal) ? 4 : 0;
        if (pathSpec.IndexOfAny(['*', '?'], devPrefix) < 0)
        {
            var full = Path.GetFullPath(Path.IsPathRooted(pathSpec) ? pathSpec : Path.Combine(baseDir, pathSpec));
            if (File.Exists(full)) return [full];
            if (!Directory.Exists(full)) return [];
            var extSet = new HashSet<string>(extensions, StringComparer.OrdinalIgnoreCase);
            return FilesIn(full, true, false, onUnreadable)
                .Where(f => (extSet.Count == 0 || extSet.Contains(Path.GetExtension(f))))
                .OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToList();
        }
        var normalized = (Path.IsPathRooted(pathSpec) ? pathSpec : Path.Combine(baseDir, pathSpec)).Replace('\\', '/');
        var prefixEnd = normalized.LastIndexOf('/', normalized.IndexOfAny(['*', '?'], devPrefix));
        string searchRoot, relGlob;
        if (prefixEnd < 0) { searchRoot = Path.GetFullPath(baseDir); relGlob = normalized; }
        else if (prefixEnd == 0) { searchRoot = "/"; relGlob = normalized[1..]; }
        else { var raw = normalized[..prefixEnd]; searchRoot = Path.GetFullPath(raw.Length == 2 && raw[1] == ':' ? raw + "/" : raw); relGlob = normalized[(prefixEnd + 1)..]; }
        if (!Directory.Exists(searchRoot)) return [];

        var isSingleSeg = !relGlob.Contains('/');
        var regex = GlobToRegex(relGlob);
        var results = new List<string>();
        foreach (var file in FilesIn(searchRoot, !(isSingleSeg && !relGlob.Contains("**", StringComparison.Ordinal)), relGlob.Split('/')[..^1].Any(s => s != "**"), onUnreadable))
            if (regex.IsMatch(isSingleSeg ? Path.GetFileName(file) : Path.GetRelativePath(searchRoot, file).Replace('\\', '/'))) results.Add(Path.GetFullPath(file));
        return results.OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// The files in a folder, also in hidden and linked ones, but not those of git and the "._" files macOS adds on some drives. The PowerShell
    /// module has the same function: what one tool deploys and the other does not see would be pruned.
    /// </summary>
    /// <param name="namesFolders">Whether the pattern is about folders by name. A link back can then have a name that nothing else here has.</param>
    private static List<string> FilesIn(string root, bool recurse, bool namesFolders, Action<string>? onUnreadable)
    {
        var found = new List<string>();
        void Read(string folder, string real, List<string> above)
        {
            string[] files, folders;
            // One folder that cannot be read, common on Windows, does not stop the rest
            try { files = Directory.GetFiles(folder); folders = recurse ? Directory.GetDirectories(folder) : []; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { onUnreadable?.Invoke(folder); return; }
            // A link to nothing, or to a folder that may not be opened, is among the files
            if (recurse) foreach (var f in files) if (LeadsNowhere(f)) onUnreadable?.Invoke(f);
            found.AddRange(files.Where(f => !Path.GetFileName(f).StartsWith("._", StringComparison.Ordinal)));
            above = [.. above, real];
            foreach (var next in folders)
            {
                var name = Path.GetFileName(next);
                if (name.Equals(".git", StringComparison.OrdinalIgnoreCase)) continue;
                // A link back to a folder this one is in would go on for ever
                var place = RealPlace(Path.Combine(real, name));
                if (!above.Contains(place, OperatingSystem.IsLinux() ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase)) Read(next, place, above);
                else if (namesFolders) onUnreadable?.Invoke(next);
            }
        }
        Read(root, RealPlace(root), []);
        return found;
    }

    private static bool LeadsNowhere(string file)
    {
        try { return File.ResolveLinkTarget(file, true) is { } target && !File.Exists(target.FullName); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return true; } // Links that lead to each other
    }

    private static string RealPlace(string folder)
    {
        try { return Path.TrimEndingDirectorySeparator(Directory.ResolveLinkTarget(folder, true)?.FullName ?? folder); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return Path.TrimEndingDirectorySeparator(folder); }
    }

    private static Regex GlobToRegex(string glob)
    {
        var sb = new StringBuilder(glob.Length * 2 + 2).Append('^');
        for (var i = 0; i < glob.Length; i++)
        {
            if (glob[i] == '*') { if (i + 1 < glob.Length && glob[i + 1] == '*') { if (i + 2 < glob.Length && glob[i + 2] == '/') { sb.Append("(?:.+/)?"); i += 2; } else { sb.Append(".*"); i++; } } else sb.Append("[^/]*"); }
            else if (glob[i] == '?') sb.Append("[^/]");
            else sb.Append(Regex.Escape(glob[i].ToString()));
        }
        return new Regex(sb.Append('$').ToString(), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
    }

    private static string ShortId(string id)
    {
        var safe = SanitizeFileName(id);
        return safe.Length <= 8 ? safe : safe[..8];
    }

    public static string SafeFileName(string name) => SanitizeFileName(name);

    private static string SanitizeFileName(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "item";
        var buf = new char[name.Length];
        for (var i = 0; i < name.Length; i++) buf[i] = InvalidFileChars.Contains(name[i]) ? '-' : char.ToLowerInvariant(name[i]);
        var s = new string(buf).Trim('-');
        return s.Length == 0 ? "item" : s;
    }
}
