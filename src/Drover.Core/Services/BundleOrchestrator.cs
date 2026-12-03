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

    public DroverBundle LoadBundle(DroverManifest manifest, string baseDir)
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
                Profile = sigmaSrc.Profile ?? manifest.Defaults.SigmaProfile,
                CustomMappingYaml = customMapping,
                Enabled = sigmaSrc.Enabled ?? manifest.Defaults.EnableImportedRules,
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
                Enabled = yaraSrc.Enabled ?? manifest.Defaults.EnableImportedRules,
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
                bundle.HuntingQueries.Add(ContentLoaders.LoadHuntingQuery(file));
            }
        }

        // 5. Threat Intel Feeds
        foreach (var tiSrc in manifest.ThreatIntel)
        {
            var opts = new ThreatIntelParseOptions
            {
                Format = tiSrc.Format,
                Source = tiSrc.Source ?? manifest.Defaults.ThreatIntelSource,
                TlpLevel = tiSrc.TlpLevel ?? manifest.Defaults.ThreatIntelTlp,
                DefaultConfidence = tiSrc.Confidence ?? manifest.Defaults.ThreatIntelConfidence,
                DefaultValidDays = tiSrc.ValidDays ?? manifest.Defaults.ThreatIntelValidDays,
                DefaultLabels = [.. tiSrc.Labels]
            };

            foreach (var file in ResolveFiles(baseDir, tiSrc.Path, ".json", ".csv", ".txt", ".stix", ".ioc"))
            {
                bundle.ThreatIntelIndicators.AddRange(_tiParser.ParseFile(file, opts));
            }
        }

        // 6. Watchlists
        foreach (var wlSrc in manifest.Watchlists)
        {
            var resolved = Path.IsPathRooted(wlSrc.Path) ? wlSrc.Path : Path.Combine(baseDir, wlSrc.Path);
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

        return bundle;
    }

    public async Task<DeploymentPlan> BuildPlanAsync(
        DroverBundle bundle,
        ISentinelClient? client = null,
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
        HashSet<string> existingWatchlists = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, ContentHubPackageInfo> installedPackages = new(StringComparer.OrdinalIgnoreCase);

        if (client is not null)
        {
            var rulesTask = client.ListAnalyticRulesAsync(ct);
            var huntsTask = client.ListHuntingQueriesAsync(ct);
            var parsersTask = client.ListParsersAsync(ct);
            var autoTask = client.ListAutomationRulesAsync(ct);
            var wlTask = client.ListWatchlistAliasesAsync(ct);
            var pkgTask = client.ListInstalledContentHubPackagesAsync(ct);

            await Task.WhenAll(rulesTask, huntsTask, parsersTask, autoTask, wlTask, pkgTask);

            foreach (var r in rulesTask.Result) existingRules[r.Id] = r;
            foreach (var h in huntsTask.Result) existingHunts[h.Id] = h;
            foreach (var p in parsersTask.Result) existingParsers[p.Id] = p;
            foreach (var a in autoTask.Result) existingAuto[a.Id] = a;
            foreach (var w in wlTask.Result) existingWatchlists.Add(w);
            foreach (var pkg in pkgTask.Result) installedPackages[pkg.ContentId] = pkg;
        }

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

        foreach (var rule in bundle.AnalyticRules)
        {
            var id = rule.ResolveRuleId();
            if (existingRules.TryGetValue(id, out var current))
            {
                var changed = !string.Equals(current.Query.Trim(), rule.Query.Trim(), StringComparison.Ordinal) ||
                              !string.Equals(current.Severity, rule.Severity, StringComparison.OrdinalIgnoreCase) ||
                              current.Enabled != rule.Enabled ||
                              !string.Equals(current.DisplayName, rule.DisplayName, StringComparison.Ordinal);
                plan.Items.Add(new PlanItem(
                    "AnalyticRule", id, rule.DisplayName,
                    changed ? PlanOperation.Update : PlanOperation.Unchanged,
                    changed ? "Rule definition differs from workspace" : "In sync",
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

        foreach (var hunt in bundle.HuntingQueries)
        {
            var id = hunt.ResolveSearchId();
            if (existingHunts.TryGetValue(id, out var current))
            {
                var changed = !string.Equals(current.Query.Trim(), hunt.Query.Trim(), StringComparison.Ordinal) ||
                              !string.Equals(current.DisplayName, hunt.DisplayName, StringComparison.Ordinal);
                plan.Items.Add(new PlanItem(
                    "HuntingQuery", id, hunt.DisplayName,
                    changed ? PlanOperation.Update : PlanOperation.Unchanged,
                    changed ? "Query modified" : "In sync",
                    hunt.SourcePath));
            }
            else
            {
                plan.Items.Add(new PlanItem(
                    "HuntingQuery", id, hunt.DisplayName,
                    PlanOperation.Create, "New hunting query",
                    hunt.SourcePath));
            }
        }

        foreach (var parser in bundle.Parsers)
        {
            var id = parser.ResolveSearchId();
            var op = existingParsers.ContainsKey(id) ? PlanOperation.Update : PlanOperation.Create;
            plan.Items.Add(new PlanItem("KqlParser", id, parser.FunctionAlias, op, "Upsert KQL parser function", parser.SourcePath));
        }

        foreach (var wl in bundle.Watchlists)
        {
            var op = existingWatchlists.Contains(wl.Alias) ? PlanOperation.Update : PlanOperation.Create;
            plan.Items.Add(new PlanItem("Watchlist", wl.Alias, wl.DisplayName, op, $"{wl.Items.Count} item(s)", wl.SourcePath));
        }

        foreach (var auto in bundle.AutomationRules)
        {
            var id = auto.ResolveRuleId();
            var op = existingAuto.ContainsKey(id) ? PlanOperation.Update : PlanOperation.Create;
            plan.Items.Add(new PlanItem("AutomationRule", id, auto.DisplayName, op, $"Order {auto.Order}", auto.SourcePath));
        }

        foreach (var wb in bundle.Workbooks)
        {
            plan.Items.Add(new PlanItem("Workbook", wb.ResolveWorkbookId(), wb.DisplayName, PlanOperation.Create, "Upsert Sentinel workbook", wb.SourcePath));
        }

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

        return plan;
    }

    public async Task<DeploymentSummary> DeployBundleAsync(
        DroverBundle bundle,
        ISentinelClient client,
        bool dryRun = false,
        int maxConcurrency = 4,
        CancellationToken ct = default)
    {
        var summary = new DeploymentSummary
        {
            DryRun = dryRun,
            StartedAt = DateTimeOffset.UtcNow
        };

        var hubService = new ContentHubService(client);
        using var sem = new SemaphoreSlim(Math.Max(1, maxConcurrency));
        var lockObj = new object();

        void AddResult(ItemDeploymentResult r)
        {
            lock (lockObj) summary.Results.Add(r);
        }

        // 1. Content Hub solutions first (sequential so templates are registered before rule deployment)
        foreach (var sol in bundle.ContentHubSolutions)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                if (!dryRun)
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
                AddResult(new ItemDeploymentResult("ContentHubSolution", sol.ContentId, sol.DisplayName ?? sol.ContentId, true, dryRun ? "WouldInstall" : "Installed", null, sw.Elapsed));
            }
            catch (Exception ex)
            {
                AddResult(new ItemDeploymentResult("ContentHubSolution", sol.ContentId, sol.DisplayName ?? sol.ContentId, false, "Failed", ex.Message, sw.Elapsed));
            }
        }

        // 2. Parsers before rules/hunts (rules may reference parser aliases)
        await RunParallelAsync(bundle.Parsers, sem, async parser =>
        {
            var sw = Stopwatch.StartNew();
            try
            {
                if (!dryRun) await client.UpsertParserAsync(parser, ct);
                AddResult(new ItemDeploymentResult("KqlParser", parser.ResolveSearchId(), parser.FunctionAlias, true, dryRun ? "WouldUpsert" : "Upserted", null, sw.Elapsed));
            }
            catch (Exception ex)
            {
                AddResult(new ItemDeploymentResult("KqlParser", parser.ResolveSearchId(), parser.FunctionAlias, false, "Failed", ex.Message, sw.Elapsed));
            }
        });

        // 3. Watchlists before analytic rules (rules may call _GetWatchlist)
        await RunParallelAsync(bundle.Watchlists, sem, async wl =>
        {
            var sw = Stopwatch.StartNew();
            try
            {
                if (!dryRun) await client.UpsertWatchlistAsync(wl, ct);
                AddResult(new ItemDeploymentResult("Watchlist", wl.Alias, wl.DisplayName, true, dryRun ? "WouldUpsert" : $"Upserted ({wl.Items.Count} items)", null, sw.Elapsed));
            }
            catch (Exception ex)
            {
                AddResult(new ItemDeploymentResult("Watchlist", wl.Alias, wl.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
            }
        });

        // 4. Analytic Rules
        await RunParallelAsync(bundle.AnalyticRules, sem, async rule =>
        {
            var sw = Stopwatch.StartNew();
            try
            {
                if (!dryRun) await client.UpsertAnalyticRuleAsync(rule, ct);
                AddResult(new ItemDeploymentResult("AnalyticRule", rule.ResolveRuleId(), rule.DisplayName, true, dryRun ? "WouldUpsert" : "Upserted", null, sw.Elapsed));
            }
            catch (Exception ex)
            {
                AddResult(new ItemDeploymentResult("AnalyticRule", rule.ResolveRuleId(), rule.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
            }
        });

        // 5. Hunting Queries
        await RunParallelAsync(bundle.HuntingQueries, sem, async hunt =>
        {
            var sw = Stopwatch.StartNew();
            try
            {
                if (!dryRun) await client.UpsertHuntingQueryAsync(hunt, ct);
                AddResult(new ItemDeploymentResult("HuntingQuery", hunt.ResolveSearchId(), hunt.DisplayName, true, dryRun ? "WouldUpsert" : "Upserted", null, sw.Elapsed));
            }
            catch (Exception ex)
            {
                AddResult(new ItemDeploymentResult("HuntingQuery", hunt.ResolveSearchId(), hunt.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
            }
        });

        // 6. Automation Rules
        await RunParallelAsync(bundle.AutomationRules, sem, async auto =>
        {
            var sw = Stopwatch.StartNew();
            try
            {
                if (!dryRun) await client.UpsertAutomationRuleAsync(auto, ct);
                AddResult(new ItemDeploymentResult("AutomationRule", auto.ResolveRuleId(), auto.DisplayName, true, dryRun ? "WouldUpsert" : "Upserted", null, sw.Elapsed));
            }
            catch (Exception ex)
            {
                AddResult(new ItemDeploymentResult("AutomationRule", auto.ResolveRuleId(), auto.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
            }
        });

        // 7. Workbooks
        await RunParallelAsync(bundle.Workbooks, sem, async wb =>
        {
            var sw = Stopwatch.StartNew();
            try
            {
                if (!dryRun) await client.UpsertWorkbookAsync(wb, ct);
                AddResult(new ItemDeploymentResult("Workbook", wb.ResolveWorkbookId(), wb.DisplayName, true, dryRun ? "WouldUpsert" : "Upserted", null, sw.Elapsed));
            }
            catch (Exception ex)
            {
                AddResult(new ItemDeploymentResult("Workbook", wb.ResolveWorkbookId(), wb.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
            }
        });

        // 8. Threat Intelligence (batched by client)
        if (bundle.ThreatIntelIndicators.Count > 0)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                var count = dryRun
                    ? bundle.ThreatIntelIndicators.Count
                    : await client.UploadThreatIntelIndicatorsAsync(bundle.ThreatIntelIndicators, null, ct);
                AddResult(new ItemDeploymentResult(
                    "ThreatIntel", "stix-upload", $"{count} indicator(s)", true,
                    dryRun ? "WouldUpload" : "Uploaded", null, sw.Elapsed));
            }
            catch (Exception ex)
            {
                AddResult(new ItemDeploymentResult(
                    "ThreatIntel", "stix-upload", $"{bundle.ThreatIntelIndicators.Count} indicator(s)", false,
                    "Failed", ex.Message, sw.Elapsed));
            }
        }

        summary.CompletedAt = DateTimeOffset.UtcNow;
        return summary;
    }

    public async Task<string> ExportWorkspaceBundleAsync(
        ISentinelClient client,
        string outputDirectory,
        CancellationToken ct = default)
    {
        Directory.CreateDirectory(outputDirectory);
        var rulesDir = Path.Combine(outputDirectory, "analytic-rules");
        var huntsDir = Path.Combine(outputDirectory, "hunting-queries");
        var parsersDir = Path.Combine(outputDirectory, "parsers");
        var autoDir = Path.Combine(outputDirectory, "automation-rules");

        Directory.CreateDirectory(rulesDir);
        Directory.CreateDirectory(huntsDir);
        Directory.CreateDirectory(parsersDir);
        Directory.CreateDirectory(autoDir);

        var rules = await client.ListAnalyticRulesAsync(ct);
        foreach (var r in rules)
        {
            var shortId = r.ResolveRuleId()[..8];
            var fileName = $"{SanitizeFileName(r.DisplayName)}-{shortId}.yaml";
            await File.WriteAllTextAsync(Path.Combine(rulesDir, fileName), YamlSerializer.Serialize(r), ct);
        }

        var hunts = await client.ListHuntingQueriesAsync(ct);
        foreach (var h in hunts)
        {
            var shortId = DeterministicGuid.FromString(h.ResolveSearchId()).ToString("N")[..8];
            var fileName = $"{SanitizeFileName(h.DisplayName)}-{shortId}.yaml";
            await File.WriteAllTextAsync(Path.Combine(huntsDir, fileName), YamlSerializer.Serialize(h), ct);
        }

        var parsers = await client.ListParsersAsync(ct);
        foreach (var p in parsers)
        {
            var shortId = DeterministicGuid.FromString(p.ResolveSearchId()).ToString("N")[..8];
            var fileName = $"{SanitizeFileName(p.FunctionAlias)}-{shortId}.yaml";
            await File.WriteAllTextAsync(Path.Combine(parsersDir, fileName), YamlSerializer.Serialize(p), ct);
        }

        var autos = await client.ListAutomationRulesAsync(ct);
        foreach (var a in autos)
        {
            var shortId = a.ResolveRuleId()[..8];
            var fileName = $"{SanitizeFileName(a.DisplayName)}-{shortId}.yaml";
            await File.WriteAllTextAsync(Path.Combine(autoDir, fileName), YamlSerializer.Serialize(a), ct);
        }

        var installed = await client.ListInstalledContentHubPackagesAsync(ct);

        var manifest = new DroverManifest
        {
            Name = $"{client.Target.WorkspaceName}-export",
            Description = $"Exported from Sentinel workspace '{client.Target.WorkspaceName}' on {DateTimeOffset.UtcNow:yyyy-MM-dd}.",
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
            AutomationRules = autos.Count > 0 ? ["./automation-rules"] : []
        };

        var manifestPath = Path.Combine(outputDirectory, "drover.yaml");
        await File.WriteAllTextAsync(manifestPath, YamlSerializer.Serialize(manifest), ct);
        return manifestPath;
    }

    public static List<string> ResolveFiles(string baseDir, string pathSpec, params string[] extensions)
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

        // Basic wildcard pattern support (e.g. ./rules/*.yaml)
        var dir = Path.GetDirectoryName(full);
        var pattern = Path.GetFileName(full);
        if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir) && !string.IsNullOrWhiteSpace(pattern))
        {
            return Directory.EnumerateFiles(dir, pattern, SearchOption.AllDirectories)
                .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        return [];
    }

    private static async Task RunParallelAsync<T>(IEnumerable<T> items, SemaphoreSlim sem, Func<T, Task> work)
    {
        var tasks = items.Select(async item =>
        {
            await sem.WaitAsync();
            try
            {
                await work(item);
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
