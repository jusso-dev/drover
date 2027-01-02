using Drover.Core.Client;
using Drover.Core.Services;

namespace Drover.Cli;

public static partial class Program
{
    internal static bool TryPrintCommandHelp(string command, TextWriter? output = null)
    {
        var text = GetCommandHelp(command);
        if (text is null) return false;
        (output ?? Console.Out).WriteLine(text);
        return true;
    }

    internal static string? GetCommandHelp(string command) => command.ToLowerInvariant() switch
    {
        "init" => """
            Usage: drover init [dir] [--discover] [--name <bundle>] [--dry-run] [--json]
              Scaffold a new Drover Sentinel bundle and drover.yaml manifest.
              If the folder already contains analytic rule YAML files and no manifest exists, rule folders are discovered automatically.
            """,
        "discover" => """
            Usage: drover discover [dir] [--manifest <drover.yaml>] [--add] [--name <bundle>] [--dry-run] [--json]
              Scan subfolders for deployable Sentinel analytic rule YAML files.
              Pass --add to add uncovered folders to drover.yaml (use --dry-run first to preview).
            """,
        "convert" => """
            Usage:
              drover convert sigma <path> [--profile SentinelNative|DefenderXDR|ASIM] [--mapping <file>] [--frequency PT1H] [--period PT1H] [--prefix <text>] [--disabled] [--out <dir>] [--format yaml|json] [--strict] [--json]
              drover convert yara  <path> [--mode DefenderXDR|SentinelNative] [--kind AnalyticRule|HuntingQuery] [--extract-ti] [--prefix <text>] [--disabled] [--out <dir>] [--strict] [--json]
              drover convert ti    <path> [--format Auto|Stix|Misp|Csv|Txt] [--source <name>] [--tlp TLP:AMBER] [--out <file>]
              Conversion warnings are written to stderr (or included in --json). Pass --strict to exit 2 when warnings occur.
            """,
        "validate" => """
            Usage: drover validate <drover.yaml> [--schema <schema.json>] [--test-query] [--redact-ti] [--redact-kql] [--junit <file.xml>] [--html <report.html>] [--ado] [--json]
              Validate Sentinel analytic rules, Defender XDR custom detections, KQL syntax/schema, STIX 2.1 threat intel patterns, watchlists, automation rules, workbooks and parsers.
              Exit 0 = valid, 2 = blocking validation errors or parse failure.
            """,
        "plan" => """
            Usage: drover plan <drover.yaml> [--offline] [--diff] [--state <file.json>] [--prune] [--disable-rules] [--skip-existing-enabled|--keep-enabled] [--plan-out <file.json>] [--targets-file <file.yaml>] [--canary <ws>] [--check-rbac] [--tenant <id>] [--graph-token <jwt>] [--graph-endpoint <url>] [--redact-ti] [--redact-kql] [--html <report.html>] [--junit <file.xml>] [--summary <file.md>] [--ado] [--pr-comment] [--json]
              Compute a read-only drift and deployment plan against a Sentinel workspace and/or Defender XDR tenant (or --offline).
              Pass --diff to show field-level and unified KQL diffs. Destructive Replace/Delete diffs are always shown.
              Pass --disable-rules to plan all Sentinel and Defender rules as switched off (combine with --keep-enabled to leave live enabled rules on).
              Pass --plan-out to save a SHA-256 / HMAC-signed plan artefact for review-gated apply.
              With --targets-file (or 'targets' in the manifest) every listed workspace is planned; --rg, --workspace and --plan-out are refused.
            """,
        "apply" => """
            Usage: drover apply <drover.yaml> [--dry-run] [--yes] [--diff] [--redact-ti] [--redact-kql] [--force] [--prune] [--disable-rules] [--skip-existing-enabled|--keep-enabled] [--skip-validation] [--state <file.json>] [--plan-in <file.json>] [--targets-file <file.yaml>] [--canary <ws>] [--max-changes <N>] [--check-rbac] [--sync-revocations] [--tenant <id>] [--graph-token <jwt>] [--graph-endpoint <url>] [--html <report.html>] [--summary <file.md>] [--ado] [--concurrency 4] [--json]
              Deploy a validated bundle to Microsoft Sentinel and/or Microsoft Defender XDR custom detections.
              Safety: if live apply detects destructive changes (Delete or Replace), or live rules it would switch off, without --yes or a
              verified --plan-in, Drover defaults to a safe dry-run preview, makes zero writes, and exits with code 6.
              --disable-rules forces all Sentinel and Defender rules to arrive switched off; combine with --keep-enabled to update live enabled rules and leave them on.
              --keep-enabled updates rules that are on in the workspace or Defender XDR and leaves them on. --skip-existing-enabled does not touch them.
              With --targets-file (or 'targets' in the manifest) every listed workspace is deployed to, canaries first; --rg, --workspace and --plan-in are refused.
            """,
        "import" => """
            Usage:
              drover import analytic-rules      <path-or-glob...> [--enable|--disable] [--skip-existing-enabled|--keep-enabled] [--dry-run] [--yes] [--force] [--schema <file.json>] [--skip-validation] [--check-rbac] [--junit <file>] [--html <file>] [--summary <file>] [--ado] [--concurrency 4] [--json]
              drover import defender-detections <path-or-glob...> [--enable|--disable|--disable-rules] [--skip-existing-enabled|--keep-enabled] [--state <file>] [--prune] [--tenant <id>] [--cloud <cloud>] [--graph-token <jwt>] [--graph-endpoint <url>] [--dry-run] [--yes] [--diff] [--force] [--skip-validation] [--junit <file>] [--html <file>] [--summary <file>] [--ado] [--concurrency 4] [--json]
              drover import hunting-queries     <path-or-glob...> [--dry-run] [--force] [--schema <file.json>] [--skip-validation] [--check-rbac] [--junit <file>] [--html <file>] [--summary <file>] [--ado] [--concurrency 4] [--json]
              drover import threat-intel        <path-or-glob...> [--format Auto|Stix|Misp|Csv|Txt] [--source <name>] [--feed-name <name>] [--tlp TLP:AMBER] [--confidence 75] [--valid-days 90] [--label <tags>] [--description <text>] [--revoke] [--allow-filenames] [--redact-ti] [--state <file>] [--sync-revocations] [--dry-run] [--json]
              drover import watchlists          <path-or-glob...> [--alias <name>] [--search-key <col>] [--display-name <name>] [--description <text>] [--provider <name>] [--label <tags>] [--dry-run] [--yes] [--force] [--json]
              drover import exchange-domains    <path-or-glob...> [--domain <d1,d2>] [--tenant <id>] [--protect <d1,d2>] [--dry-run] [--json]
            """,
        "export" => """
            Usage: drover export <out-dir> [--enabled-only] [--analytic-rules-only] [--force] [--json] --subscription <id> --rg <rg> --workspace <ws> [--cloud AzurePublic|AzureUSGovernment|AzureChina]
              Export live Sentinel content into a reusable GitOps directory and drover.yaml manifest.
              Stops if the folder has a drover.yaml that was written or changed by hand; --force replaces it.
            """,
        "hub" => """
            Usage:
              drover hub list [--filter <query>] [--installed] [--json] --subscription <id> --rg <rg> --workspace <ws> [--cloud AzurePublic|AzureUSGovernment|AzureChina]
              drover hub install <content-id> [--version <ver>] [--deploy-rules] [--enable-rules] [--dry-run] [--json] --subscription <id> --rg <rg> --workspace <ws> [--cloud AzurePublic|AzureUSGovernment|AzureChina]
            """,
        "schema" => """
            Usage: drover schema export <out-schema.json> [--json] --subscription <id> --rg <rg> --workspace <ws> [--cloud AzurePublic|AzureUSGovernment|AzureChina]
              Export Log Analytics workspace table and column schemas for offline KQL validation (--schema).
            """,
        "pr-comment" => """
            Usage: drover pr-comment <summary-markdown-file> [--json]
              Post or update a Drover plan/deployment summary comment on the current Azure DevOps pull request.
            """,
        "rules" => RulesUsage,
        "ti" => TiUsage,
        "exchange" => ExchangeUsage,
        "backup" => BackupUsage,
        "restore" or "migrate" => RestoreUsage,
        "drift" => """
            Usage: drover drift <drover.yaml> [--diff] [--redact-kql] [--unmanaged] [--absorb] [--attribute] [--fail-on-unmanaged] [--json] [--junit <file>] [--summary <file.md>] [--ado]
              Compare a Drover bundle against the live workspace without making workspace writes.
              Pass --diff to show field and unified KQL diffs. Exit 0 = no drift, 5 = drift found, 1 = error.
            """,
        "templates" => """
            Usage:
              drover templates outdated [--json]
              drover templates upgrade  [<rule selector...>] [--overlays <overlays.yaml>] [--lock solutions.lock] [--no-gate] [--gcc] [--accept-template-query] [--dry-run] [--json]
              drover templates lock     [--out solutions.lock] [--dry-run] [--json]
              drover templates fingerprint <rule selector>
            """,
        "coverage" => """
            Usage: drover coverage [<drover.yaml>] [--navigator <layer.json>] [--summary <file.md>] [--enabled-only] [--json]
              Report MITRE ATT&CK tactic/technique coverage for a bundle or live workspace (when no manifest is given).
            """,
        "lint" => LintUsage,
        "doctor" => """
            Usage:
              drover doctor unified [--json]                 Check Defender portal readiness (rules, automation, playbooks).
              drover doctor install <content-id> [--json]    Content Hub install preflight checks.
            """,
        "sources" => """
            Usage: drover sources health [--table <name>[,<name>]] [--new-since 7] [--days 30] [--deep-all] [--all] [--fail-on <flag,...>] [--json] [--junit <file>] [--summary <file.md>]
              Inspect log source ingestion health, latency, empty columns, parse failures and connector status.
            """,
        "tables" => """
            Usage: drover tables usage [--table <name>] [--days 30] [--no-workbooks] [--json] [--csv <file>]
              Show which analytic rules, hunting queries, parsers and workbooks read each table, with plan and MB/day.
            """,
        "migrate-tables" => """
            Usage:
              drover migrate-tables [--catalog <extra.yaml>]... [--playbook-rg <rg>[,<rg>]] [--out <dir>] [--json]
              drover migrate-tables catalog [--json]
              Find content on retired tables and propose rewrites. Changes nothing in the workspace.
              Exit 2 when something needs migrating, 1 when nothing was found but a playbook resource group could not be read.
            """,
        "backtest" => """
            Usage: drover backtest <rule files|globs|drover.yaml|contenthub:<solution>> [--days 7] [--max-per-day 20] [--allow-no-data] [--max-windows 48] [--json]
              Replay rule queries over their schedule for the last N days and estimate alerts/day before enabling.
            """,
        "tuning" => """
            Usage:
              drover tuning show <drover.yaml> [--full] [--json]
              drover tuning catalog list [--json]
              drover tuning catalog export <id...|--all> [--out <overlays.yaml>] [--force] [--dry-run] [--json]
              drover tuning catalog match [--json]
            """,
        "adopt" => """
            Usage: drover adopt <drover.yaml> [--into <dir>] [--where-source custom|contenthub] [--dry-run] [--json]
              Bring unmanaged portal-created analytic rules into the repository as YAML files with stable IDs.
            """,
        "promote" => """
            Usage: drover promote <rule selector...> --to-workspace <ws> [--to-rg <rg>] [--to-subscription <id>] [--to-cloud AzurePublic|AzureUSGovernment|AzureChina] [--overlays <file.yaml>] [--disabled] [--all-matches] [--no-gate] [--dry-run] [--json]
              Promote analytic rules between workspaces while preserving rule IDs, applying target overlays and checking target schema.
            """,
        "cutover" => CutoverUsage,
        "finops" => FinOpsUsage,
        "dcr" => DcrUsage,
        "rbac" => RbacUsage,
        "defender" => DefenderPostureUsage,
        _ => null
    };

    internal static bool HasHelpFlag(string[] args)
    {
        foreach (var a in args)
        {
            if (a == "--") return false;
            if (a is "-h" or "--help") return true;
        }
        return false;
    }

    internal static int HandleUnhandledException(Exception ex, bool jsonMode)
    {
        var (exitCode, category, rawMessage, detail) = ex switch
        {
            SentinelApiException api => (1, "sentinel_api", api.Message, (object?)new { statusCode = (int)api.StatusCode, errorCode = api.ErrorCode, method = api.Method, url = SecretScrubber.Scrub(api.Url) }),
            DefenderApiException defApi => (1, "defender_api", defApi.Message, new { statusCode = (int)defApi.StatusCode, errorCode = defApi.ErrorCode, method = defApi.Method, url = SecretScrubber.Scrub(defApi.Url) }),
            ExchangeApiException exApi => (1, "exchange_api", exApi.Message, new { statusCode = (int)exApi.StatusCode }),
            YamlDotNet.Core.YamlException yaml => (2, "yaml_parse", $"YAML parse error at line {yaml.Start.Line}, column {yaml.Start.Column}: {yaml.InnerException?.Message ?? yaml.Message}", new { line = yaml.Start.Line, column = yaml.Start.Column }),
            System.Text.Json.JsonException json => (2, "json_parse", $"JSON parse error{(json.LineNumber.HasValue ? $" at line {json.LineNumber + 1}" : "")}: {json.Message}", new { line = json.LineNumber + 1 }),
            InvalidDataException data => (2, "invalid_data", data.Message, data.InnerException is YamlDotNet.Core.YamlException innerYaml ? new { line = innerYaml.Start.Line, column = innerYaml.Start.Column } : null),
            InvalidOperationException op when op.InnerException is YamlDotNet.Core.YamlException opYaml => (2, "yaml_parse", op.Message, new { line = opYaml.Start.Line, column = opYaml.Start.Column }),
            InvalidOperationException op when op.InnerException is System.Text.Json.JsonException opJson => (2, "json_parse", op.Message, new { line = opJson.LineNumber + 1 }),
            FileNotFoundException fnf => (1, "file_not_found", $"File not found: {fnf.FileName ?? fnf.Message}", null),
            DirectoryNotFoundException dnf => (1, "directory_not_found", $"Directory not found: {dnf.Message}", null),
            ArgumentException arg => (1, "invalid_argument", arg.Message, null),
            _ => (1, "error", ex.Message, null)
        };
        var message = SecretScrubber.Scrub(rawMessage);

        if (Failure.Value is { } notes) notes.Message ??= message;
        if (jsonMode && !JsonWritten.Value)
            PrintJson(new { error = message, category, exitCode, detail });
        Console.Error.WriteLine($"Error: {message}");
        return exitCode;
    }
}
