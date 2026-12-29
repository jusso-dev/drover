using System.Buffers;
using System.Globalization;
using System.Runtime.CompilerServices;
using Drover.Core.Models;
using Drover.Core.Services;

namespace Drover.Core.Reporting;

public sealed class HtmlReportOptions { public bool RedactThreatIntel { get; set; } public bool RedactKql { get; set; } }

public static class HtmlReportRenderer
{
    private static readonly SearchValues<char> HtmlEscChars = SearchValues.Create("&<>\"'");

    private sealed class PairComparer : IEqualityComparer<(string A, string B)>
    {
        public static readonly PairComparer Instance = new();
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public bool Equals((string A, string B) x, (string A, string B) y) => x.A.Equals(y.A, StringComparison.OrdinalIgnoreCase) && x.B.Equals(y.B, StringComparison.OrdinalIgnoreCase);
        [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
        public int GetHashCode((string A, string B) o) => unchecked(Drover.Core.Loaders.ThreatIntelParser.FastAsciiIgnoreCaseComparer.Hash(o.A) * 397 ^ Drover.Core.Loaders.ThreatIntelParser.FastAsciiIgnoreCaseComparer.Hash(o.B));
    }

    private ref struct HtmlBuf(int initialCapacity)
    {
        private char[] _buf = ArrayPool<char>.Shared.Rent(initialCapacity);
        private int _pos = 0;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private void Ensure(int need)
        {
            if (_pos + need <= _buf.Length) return;
            var next = ArrayPool<char>.Shared.Rent(Math.Max(_buf.Length * 2, _pos + need + 4096));
            _buf.AsSpan(0, _pos).CopyTo(next); ArrayPool<char>.Shared.Return(_buf); _buf = next;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void Raw(ReadOnlySpan<char> s) { Ensure(s.Length); s.CopyTo(_buf.AsSpan(_pos)); _pos += s.Length; }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void Raw(char c) { Ensure(1); _buf[_pos++] = c; }

        [MethodImpl(MethodImplOptions.AggressiveOptimization)]
        public void Enc(string? s)
        {
            if (string.IsNullOrEmpty(s)) return;
            var span = s.AsSpan();
            var hit = span.IndexOfAny(HtmlEscChars);
            if (hit < 0) { Raw(span); return; }
            var start = 0;
            while (true)
            {
                var idx = start + hit;
                if (idx > start) Raw(span[start..idx]);
                Raw(span[idx] switch { '&' => "&amp;", '<' => "&lt;", '>' => "&gt;", '"' => "&quot;", _ => "&#39;" });
                start = idx + 1;
                if (start >= span.Length) break;
                hit = span[start..].IndexOfAny(HtmlEscChars);
                if (hit < 0) { Raw(span[start..]); break; }
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveOptimization)]
        public void EncLower(string? s)
        {
            if (string.IsNullOrEmpty(s)) return;
            var span = s.AsSpan();
            Ensure(span.Length + 16);
            for (var i = 0; i < span.Length; i++)
            {
                var ch = span[i];
                if (ch is '&' or '<' or '>' or '"' or '\'') { Raw(ch switch { '&' => "&amp;", '<' => "&lt;", '>' => "&gt;", '"' => "&quot;", _ => "&#39;" }); continue; }
                if (_pos >= _buf.Length) Ensure(span.Length - i + 8);
                _buf[_pos++] = ch is >= 'A' and <= 'Z' ? (char)(ch + 32) : (ch > 127 ? char.ToLowerInvariant(ch) : ch);
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveOptimization)]
        public void Row(string filter, string badgeClass, string badge, string col2, string name, string? sub, string? snippet, string detailLabel, string col4)
        {
            Raw("<tr data-filter=\""); Raw(filter); Raw("\" data-search=\"");
            EncLower(col2); Raw(' '); EncLower(name); Raw(' '); EncLower(col4);
            Raw("\"><td data-label=\"Action\"><span class=\"badge "); Raw(badgeClass); Raw("\">"); Enc(badge);
            Raw("</span></td><td data-label=\"Resource\"><span class=\"res-type\">"); Enc(col2);
            Raw("</span></td><td data-label=\"Name\"><div class=\"item-name\">"); Enc(name); Raw("</div>");
            if (!string.IsNullOrWhiteSpace(sub)) { Raw("<span class=\"mono-sub\">"); Enc(sub); Raw("</span>"); }
            if (!string.IsNullOrWhiteSpace(snippet)) { Raw("<details class=\"row-detail\"><summary>"); Raw(detailLabel); Raw("</summary><pre><code>"); Enc(snippet); Raw("</code></pre></details>"); }
            Raw("</td><td data-label=\"Details\" class=\"cell-reason\">"); Enc(col4); Raw("</td></tr>\n");
        }

        public (char[] Buf, int Len) Detach() { var r = (_buf, _pos); _buf = []; _pos = 0; return r; }
        public string Finish() { var s = new string(_buf, 0, _pos); Dispose(); return s; }
        public void Dispose() { if (_buf.Length > 0) { ArrayPool<char>.Shared.Return(_buf); _buf = []; _pos = 0; } }
    }

    private const string ThemeCss = """
/* Hallmark · genre: modern-minimal · macrostructure: Stat-Led · theme: Cobalt · enrichment: none · nav: N9 · footer: Ft2 */
:root{--color-paper:oklch(98.5% .004 250);--color-paper-2:oklch(96.4% .007 250);--color-paper-3:oklch(93.6% .010 252);--color-ink:oklch(23.5% .020 258);--color-ink-2:oklch(34% .018 257);--color-muted:oklch(50.5% .015 256);--color-rule:oklch(88.5% .010 254);--color-rule-2:oklch(78% .014 254);--color-accent:oklch(50% .210 256);--color-accent-hover:oklch(44.5% .215 256);--color-accent-soft:oklch(94.5% .032 256);--color-accent-ink:oklch(98.5% .004 250);--color-focus:oklch(50% .210 256);--color-graphite:oklch(20.5% .018 260);--color-graphite-2:oklch(25% .020 260);--color-graphite-rule:oklch(33% .020 260);--color-graphite-ink:oklch(95% .006 250);--color-graphite-muted:oklch(72% .014 254);--color-graphite-accent:oklch(74% .155 252);--color-ok:oklch(45% .140 152);--color-ok-soft:oklch(95% .032 152);--color-warn:oklch(48% .135 65);--color-warn-soft:oklch(95.5% .038 75);--color-err:oklch(48% .185 24);--color-err-soft:oklch(95% .030 24);--color-upload:oklch(46% .165 292);--color-upload-soft:oklch(94.8% .030 292);--font-display:'Space Grotesk',system-ui,-apple-system,'Segoe UI',sans-serif;--font-body:'Inter',system-ui,-apple-system,'Segoe UI',sans-serif;--font-mono:'JetBrains Mono',ui-monospace,Menlo,Consolas,monospace;--radius-sm:4px;--radius-md:6px;--radius-lg:10px}
:root[data-theme-mode="dark"]{--color-paper:oklch(16% .015 258);--color-paper-2:oklch(20% .016 258);--color-paper-3:oklch(24.5% .018 258);--color-ink:oklch(95% .006 250);--color-ink-2:oklch(83% .010 252);--color-muted:oklch(68% .014 254);--color-rule:oklch(29% .018 258);--color-rule-2:oklch(38% .020 258);--color-accent:oklch(68% .175 252);--color-accent-hover:oklch(75% .160 252);--color-accent-soft:oklch(24% .040 256);--color-accent-ink:oklch(14% .015 258);--color-focus:oklch(72% .170 252);--color-graphite:oklch(12.5% .015 260);--color-graphite-2:oklch(17% .016 260);--color-graphite-rule:oklch(27% .018 260);--color-ok:oklch(72% .140 152);--color-ok-soft:oklch(22% .038 152);--color-warn:oklch(76% .130 70);--color-warn-soft:oklch(23% .040 70);--color-err:oklch(72% .170 24);--color-err-soft:oklch(23% .042 24);--color-upload:oklch(74% .150 292);--color-upload-soft:oklch(23% .040 292)}
*,*::before,*::after{box-sizing:border-box}html,body{margin:0;padding:0;background:var(--color-paper);color:var(--color-ink);font:15px/1.55 var(--font-body);overflow-x: clip;-webkit-font-smoothing:antialiased}
.shell{max-width:1120px;margin:0 auto;padding:0 24px 64px}.topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:18px 0;border-bottom:1px solid var(--color-rule)}.brand{display:flex;align-items:center;gap:10px;font:600 15px var(--font-display);letter-spacing:-.01em}.tag{font:500 12px var(--font-mono);color:var(--color-muted);padding:3px 8px;border:1px solid var(--color-rule);border-radius:var(--radius-sm);background:var(--color-paper-2)}.btn{font:500 13px var(--font-body);padding:6px 12px;border:1px solid var(--color-rule);border-radius:var(--radius-md);background:var(--color-paper-2);color:var(--color-ink);cursor:pointer}.btn:hover{border-color:var(--color-rule-2)}
.hero{padding:32px 0 24px;border-bottom:1px solid var(--color-rule)}.hero-fig-row{display:flex;align-items:baseline;gap:14px;flex-wrap:wrap}.hero-fig{font:700 clamp(2.4rem,6vw,4.2rem)/1 var(--font-display);letter-spacing:-.04em}.hero-unit{font:600 12px var(--font-mono);padding:4px 9px;border-radius:var(--radius-sm);letter-spacing:.06em}.hero-unit--ok{background:var(--color-ok-soft);color:var(--color-ok)}.hero-unit--err{background:var(--color-err-soft);color:var(--color-err)}.hero h1{margin:10px 0 6px;font:600 22px/1.25 var(--font-display);letter-spacing:-.02em}.hero p{margin:0;color:var(--color-muted);max-width:72ch}
.tnum{font-variant-numeric:tabular-nums}.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));border-bottom:1px solid var(--color-rule)}.stat-cell{padding:16px 12px;border-right:1px solid var(--color-rule)}.stat-cell:last-child{border-right:none}.stat-val{font:700 24px/1.1 var(--font-display)}.stat-val--ok{color:var(--color-ok)}.stat-val--warn{color:var(--color-warn)}.stat-val--err{color:var(--color-err)}.stat-val--upload{color:var(--color-upload)}.stat-val--muted{color:var(--color-ink-2)}.stat-lbl{font:500 12px var(--font-body);color:var(--color-muted);margin-top:4px}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;padding:20px 0 12px}.chips{display:flex;flex-wrap:wrap;gap:6px}.chip{font:500 12px var(--font-body);padding:5px 10px;border:1px solid var(--color-rule);border-radius:var(--radius-sm);background:var(--color-paper-2);color:var(--color-ink-2);cursor:pointer}.chip.is-active{background:var(--color-accent);color:var(--color-accent-ink);border-color:var(--color-accent)}.search{font:14px var(--font-body);padding:7px 11px;min-width:220px;border:1px solid var(--color-rule);border-radius:var(--radius-md);background:var(--color-paper);color:var(--color-ink)}
.tbl-wrap{overflow-x:auto;border:1px solid var(--color-rule);border-radius:var(--radius-md)}table{width:100%;border-collapse:collapse;font-size:13.5px}th,td{padding:10px 12px;text-align:left;border-bottom:1px solid var(--color-rule);vertical-align:top}th{background:var(--color-paper-2);font:600 12px var(--font-mono);text-transform:uppercase;letter-spacing:.04em;color:var(--color-muted)}tr.is-hidden{display:none}.badge{display:inline-block;font:600 11.5px var(--font-mono);padding:2px 7px;border-radius:var(--radius-sm);white-space:nowrap}.badge--ok{background:var(--color-ok-soft);color:var(--color-ok)}.badge--warn{background:var(--color-warn-soft);color:var(--color-warn)}.badge--err{background:var(--color-err-soft);color:var(--color-err)}.badge--upload{background:var(--color-upload-soft);color:var(--color-upload)}.badge--muted{background:var(--color-paper-3);color:var(--color-ink-2)}
.res-type{font:500 12px var(--font-mono);color:var(--color-ink-2)}.item-name{font-weight:500;word-break:break-word}.mono-sub{display:block;font:11.5px var(--font-mono);color:var(--color-muted);margin-top:2px}.cell-reason{color:var(--color-ink-2);word-break:break-word}.row-detail{margin-top:6px}.row-detail summary{font:500 12px var(--font-mono);color:var(--color-accent);cursor:pointer}.row-detail pre{margin:6px 0 0;padding:10px;background:var(--color-graphite);color:var(--color-graphite-ink);border-radius:var(--radius-sm);overflow-x:auto;font:12px/1.45 var(--font-mono)}
.section{margin-top:28px}.sec-title{font:600 16px var(--font-display);margin:0 0 12px}.issue-list{list-style:none;margin:0;padding:0;border:1px solid var(--color-rule);border-radius:var(--radius-md)}.issue-row{display:flex;gap:12px;padding:12px;border-bottom:1px solid var(--color-rule);align-items:flex-start}.issue-row:last-child{border-bottom:none}.issue-body p{margin:4px 0 0;color:var(--color-ink-2);font-size:13.5px}
.cmd-band{margin-top:28px;padding:18px;background:var(--color-graphite);color:var(--color-graphite-ink);border-radius:var(--radius-lg)}.cmd-band h2{margin:0 0 12px;font:600 14px var(--font-display);color:var(--color-graphite-ink)}.cmd-row{display:flex;gap:10px;align-items:center;justify-content:space-between;background:var(--color-graphite-2);border:1px solid var(--color-graphite-rule);border-radius:var(--radius-sm);padding:8px 10px;margin-top:8px}.cmd-row code{font:12px/1.4 var(--font-mono);color:var(--color-graphite-accent);word-break:break-all}.footer{margin-top:28px;padding-top:14px;border-top:1px solid var(--color-rule);display:flex;justify-content:space-between;font:12px var(--font-mono);color:var(--color-muted)}
@media (max-width:720px){.stats{grid-template-columns:repeat(2,1fr)}.stat-cell{border-bottom:1px solid var(--color-rule)}}
@media print{#drover-table tr.is-hidden{display:table-row!important}.toolbar,.btn{display:none!important}}
""";

    private const string ScriptJs = """
(()=>{const r=document.documentElement,m=matchMedia('(prefers-color-scheme: dark)'),b=document.getElementById('theme-toggle');
const s=x=>{r.setAttribute('data-theme-mode',x);if(b)b.textContent=x==='dark'?'Light mode':'Dark mode';};
s(localStorage.getItem('drover-theme')||(m.matches?'dark':'light'));
if(b)b.addEventListener('click',()=>{const n=r.getAttribute('data-theme-mode')==='dark'?'light':'dark';localStorage.setItem('drover-theme',n);s(n);});
let f='all';const rows=[...document.querySelectorAll('#drover-table tbody tr')],btns=[...document.querySelectorAll('[data-filter-btn]')],qEl=document.getElementById('drover-search');
const go=()=>{const q=(qEl?.value||'').trim().toLowerCase();for(const tr of rows)tr.classList.toggle('is-hidden',!((f==='all'||tr.dataset.filter===f)&&(!q||(tr.dataset.search||'').includes(q))));};
for(const x of btns)x.addEventListener('click',()=>{f=x.dataset.filterBtn||'all';for(const y of btns){const on=y===x;y.classList.toggle('is-active',on);y.setAttribute('aria-pressed',String(on));}go();});
if(qEl)qEl.addEventListener('input',go);
for(const c of document.querySelectorAll('[data-copy]'))c.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(c.getAttribute('data-copy')||'');c.textContent='Copied';setTimeout(()=>c.textContent='Copy',1400);}catch{c.textContent='Select to copy';}});})();
""";

    private static string? BuildPlanSnippet(PlanItem item, Dictionary<(string, string), string> queryLookup, bool redactKql, out string detailLabel)
    {
        if (item.Changes is { Count: > 0 })
        {
            detailLabel = $"Inspect diff ({item.Changes.Count} field(s))";
            return string.Join('\n', ReconciliationEngine.FormatFieldDiffLines(item.Changes, "", redactKql));
        }
        detailLabel = "Inspect payload / KQL";
        return queryLookup.TryGetValue((item.ResourceType, item.DisplayName), out var snippet) ? snippet : null;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void RenderPlanChunk(int ch, int chunks, List<PlanItem> items, Dictionary<(string, string), string> queryLookup, bool redactKql, char[]?[] bufs, int[] lens)
    {
        var rStart = (int)((long)items.Count * ch / chunks);
        var rEnd = (int)((long)items.Count * (ch + 1) / chunks);
        var local = new HtmlBuf(Math.Max(1024, (rEnd - rStart) * 280));
        try
        {
            for (var i = rStart; i < rEnd; i++)
            {
                var item = items[i];
                var (opKey, badgeClass, opSymbol) = item.Operation switch
                {
                    PlanOperation.Create => ("create", "badge--ok", "+ Create"), PlanOperation.Update => ("update", "badge--warn", "~ Update"),
                    PlanOperation.Replace => ("replace", "badge--warn", "! Replace"), PlanOperation.Delete => ("delete", "badge--err", "- Delete"),
                    PlanOperation.Upload => ("upload", "badge--upload", "^ Upload"), PlanOperation.Unchanged => ("unchanged", "badge--muted", "= In sync"),
                    _ => ("skip", "badge--muted", "- Skip")
                };
                var snippet = BuildPlanSnippet(item, queryLookup, redactKql, out var detailLabel);
                local.Row(opKey, badgeClass, opSymbol, item.ResourceType, item.DisplayName, string.IsNullOrWhiteSpace(item.SourcePath) ? null : ShortPath(item.SourcePath), snippet, detailLabel, item.Reason);
            }
            (bufs[ch], lens[ch]) = local.Detach();
        }
        finally { local.Dispose(); }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static string RenderPlanReport(DroverBundle bundle, DeploymentPlan plan, string? manifestLabel = null, HtmlReportOptions? options = null)
    {
        options ??= new HtmlReportOptions();
        int cCreate = 0, cUpdate = 0, cReplace = 0, cDelete = 0, cUpload = 0, cUnchanged = 0, cSkip = 0;
        foreach (var it in plan.Items)
            switch (it.Operation) { case PlanOperation.Create: cCreate++; break; case PlanOperation.Update: cUpdate++; break; case PlanOperation.Replace: cReplace++; break; case PlanOperation.Delete: cDelete++; break; case PlanOperation.Upload: cUpload++; break; case PlanOperation.Unchanged: cUnchanged++; break; default: cSkip++; break; }
        var totalChanges = cCreate + cUpdate + cReplace + cDelete + cUpload;
        CountIssues(plan.Validation, out var errCount, out var warnCount);
        var isValid = errCount == 0;
        var modeLabel = plan.OfflineMode ? "Offline Plan" : $"Workspace · {plan.WorkspaceName}";
        var queryLookup = BuildQueryLookup(bundle, options);
        var manifestArg = string.IsNullOrWhiteSpace(manifestLabel) ? "drover.yaml" : manifestLabel;
        (string Key, string Label)[] planFilters = cSkip > 0
            ? [("all", $"All ({plan.Items.Count})"), ("create", $"Create ({cCreate})"), ("update", $"Update ({cUpdate})"), ("replace", $"Replace ({cReplace})"), ("delete", $"Delete ({cDelete})"), ("upload", $"Upload ({cUpload})"), ("unchanged", $"Unchanged ({cUnchanged})"), ("skip", $"Skip ({cSkip})")]
            : [("all", $"All ({plan.Items.Count})"), ("create", $"Create ({cCreate})"), ("update", $"Update ({cUpdate})"), ("replace", $"Replace ({cReplace})"), ("delete", $"Delete ({cDelete})"), ("upload", $"Upload ({cUpload})"), ("unchanged", $"Unchanged ({cUnchanged})")];

        var buf = new HtmlBuf(ThemeCss.Length + ScriptJs.Length + plan.Items.Count * 280 + plan.Validation.Issues.Count * 180 + 4096);
        try
        {
            WriteHeader(ref buf, $"Drover Plan - {bundle.Name}", options.RedactThreatIntel ? $"{modeLabel} · TLP Redacted" : modeLabel,
                totalChanges.ToString(), isValid ? "READY" : "BLOCKED", isValid ? "ok" : "err",
                totalChanges == 1 ? $"1 planned change for {bundle.Name}." : $"{totalChanges} planned changes for {bundle.Name}.",
                isValid ? $"Pre-flight validation passed with {warnCount} warning(s). Ready to apply." : $"Pre-flight validation found {errCount} blocking error(s) and {warnCount} warning(s).",
                [(cCreate.ToString(), "Create", "ok"), ((cUpdate + cReplace).ToString(), "Update / Replace", "warn"), (cDelete.ToString(), "Delete", cDelete > 0 ? "err" : "muted"), (cUpload.ToString(), "TI Upload", "upload"), (cUnchanged.ToString(), "Unchanged", "muted"), (errCount.ToString(), "Errors", errCount > 0 ? "err" : "ok")],
                planFilters,
                ["Action", "Resource", "Item", "Details"]);

            if (plan.Items.Count >= 256)
            {
                var chunks = Math.Min(Environment.ProcessorCount, 4);
                var bufs = new char[]?[chunks]; var lens = new int[chunks];
                try
                {
                    Parallel.For(0, chunks, ch => RenderPlanChunk(ch, chunks, plan.Items, queryLookup, options.RedactKql, bufs, lens));
                    for (var ch = 0; ch < chunks; ch++) if (bufs[ch] is { } b) buf.Raw(b.AsSpan(0, lens[ch]));
                }
                finally { for (var ch = 0; ch < chunks; ch++) if (bufs[ch] is { } b) ArrayPool<char>.Shared.Return(b); }
            }
            else
            {
                foreach (var item in plan.Items)
                {
                    var (opKey, badgeClass, opSymbol) = item.Operation switch
                    {
                        PlanOperation.Create => ("create", "badge--ok", "+ Create"), PlanOperation.Update => ("update", "badge--warn", "~ Update"),
                        PlanOperation.Replace => ("replace", "badge--warn", "! Replace"), PlanOperation.Delete => ("delete", "badge--err", "- Delete"),
                        PlanOperation.Upload => ("upload", "badge--upload", "^ Upload"), PlanOperation.Unchanged => ("unchanged", "badge--muted", "= In sync"),
                        _ => ("skip", "badge--muted", "- Skip")
                    };
                    var snippet = BuildPlanSnippet(item, queryLookup, options.RedactKql, out var detailLabel);
                    buf.Row(opKey, badgeClass, opSymbol, item.ResourceType, item.DisplayName, string.IsNullOrWhiteSpace(item.SourcePath) ? null : ShortPath(item.SourcePath), snippet, detailLabel, item.Reason);
                }
            }

            WriteIssues(ref buf, plan.Validation, bundle, options);
            WriteFooter(ref buf, "Reproduce or apply this plan", $"drover apply {QuotePosix(manifestArg)} --dry-run --subscription <sub-id> --rg <resource-group> --workspace <workspace>", $"Import-DroverBundle -ManifestPath {QuotePowerShell(manifestArg)} -WhatIf", plan.GeneratedAt);
            return buf.Finish();
        }
        finally { buf.Dispose(); }
    }

    public static string RenderValidationReport(DroverBundle bundle, ValidationReport report, string? manifestLabel = null, HtmlReportOptions? options = null)
    {
        options ??= new HtmlReportOptions();
        CountIssues(report, out var errCount, out var warnCount);
        var isValid = errCount == 0;
        var totalAssets = bundle.AnalyticRules.Count + bundle.DefenderDetections.Count + bundle.HuntingQueries.Count + bundle.ThreatIntelIndicators.Count + bundle.Watchlists.Count + bundle.AutomationRules.Count + bundle.Workbooks.Count + bundle.Parsers.Count + bundle.ContentHubSolutions.Count + bundle.ExchangeBlockedDomains.Count;

        var issuesByKey = new Dictionary<(string, string), List<ValidationIssue>>(PairComparer.Instance);
        foreach (var iss in report.Issues) { var k = (iss.ResourceType, iss.ResourceName); if (!issuesByKey.TryGetValue(k, out var list)) issuesByKey[k] = list = []; list.Add(iss); }
        var passCount = 0; var rowWarnCount = 0; var rowErrCount = 0;
        var rowBuf = new HtmlBuf(Math.Max(1024, totalAssets * 260));
        string rowsHtml;
        try
        {
            static void Emit(ref HtmlBuf rb, Dictionary<(string, string), List<ValidationIssue>> byKey, ref int pass, ref int rowWarn, ref int rowErr, string type, string lookupName, string displayName, string meta, string? codeSnippet, bool redactIssueMsg = false)
            {
                byKey.TryGetValue((type, lookupName), out var issues);
                var hasErr = issues?.Any(i => i.Severity == ValidationSeverity.Error) == true;
                var hasWarn = issues?.Any(i => i.Severity == ValidationSeverity.Warning) == true;
                if (hasErr) rowErr++; else if (hasWarn) rowWarn++; else pass++;
                var (sk, bc, bt) = hasErr ? ("error", "badge--err", "Error") : hasWarn ? ("warning", "badge--warn", "Warning") : ("pass", "badge--ok", "Pass");
                rb.Row(sk, bc, bt, type, displayName, null, codeSnippet, "Inspect KQL / STIX", issues is { Count: > 0 } ? string.Join(" · ", issues.Select(i => $"[{i.Code}] {(redactIssueMsg ? "[REDACTED sensitive indicator detail]" : i.Message)}")) : meta);
            }

            foreach (var r in bundle.AnalyticRules) Emit(ref rowBuf, issuesByKey, ref passCount, ref rowWarnCount, ref rowErrCount, "AnalyticRule", r.DisplayName, r.DisplayName, $"{r.Severity} · {r.Kind} · {r.SourceFormat ?? "Native"}", options.RedactKql ? "// [REDACTED KQL payload]" : r.Query);
            foreach (var d in bundle.DefenderDetections) Emit(ref rowBuf, issuesByKey, ref passCount, ref rowWarnCount, ref rowErrCount, "DefenderDetection", d.DisplayName, d.DisplayName, $"{d.Severity ?? "-"} · {d.Status} · {d.Frequency ?? "-"}", options.RedactKql ? "// [REDACTED KQL payload]" : d.Query);
            foreach (var h in bundle.HuntingQueries) Emit(ref rowBuf, issuesByKey, ref passCount, ref rowWarnCount, ref rowErrCount, "HuntingQuery", h.DisplayName, h.DisplayName, $"Tactics: {(h.Tactics.Count > 0 ? string.Join(", ", h.Tactics) : "-")}", options.RedactKql ? "// [REDACTED KQL payload]" : h.Query);
            foreach (var p in bundle.Parsers) Emit(ref rowBuf, issuesByKey, ref passCount, ref rowWarnCount, ref rowErrCount, "KqlParser", p.FunctionAlias, p.FunctionAlias, p.DisplayName, options.RedactKql ? "// [REDACTED KQL payload]" : p.Query);
            foreach (var wl in bundle.Watchlists) Emit(ref rowBuf, issuesByKey, ref passCount, ref rowWarnCount, ref rowErrCount, "Watchlist", wl.Alias, wl.Alias, $"{wl.Items.Count} row(s) · key: {wl.ItemsSearchKey}", null);
            foreach (var a in bundle.AutomationRules) Emit(ref rowBuf, issuesByKey, ref passCount, ref rowWarnCount, ref rowErrCount, "AutomationRule", a.DisplayName, a.DisplayName, $"Order {a.Order} · {a.Actions.Count} action(s)", null);
            foreach (var wb in bundle.Workbooks) Emit(ref rowBuf, issuesByKey, ref passCount, ref rowWarnCount, ref rowErrCount, "Workbook", wb.DisplayName, wb.DisplayName, wb.Category, null);
            foreach (var ch in bundle.ContentHubSolutions) Emit(ref rowBuf, issuesByKey, ref passCount, ref rowWarnCount, ref rowErrCount, "ContentHub", ch.DisplayName ?? ch.ContentId, ch.DisplayName ?? ch.ContentId, ch.Version ?? "latest", null);
            foreach (var ex in bundle.ExchangeBlockedDomains) Emit(ref rowBuf, issuesByKey, ref passCount, ref rowWarnCount, ref rowErrCount, "ExchangeBlockDomain", string.IsNullOrWhiteSpace(ex.Value) ? "(empty)" : ex.Value, string.IsNullOrWhiteSpace(ex.Value) ? "(empty)" : ex.Value, $"{ex.ListType} · {(ex.Remove ? "Remove" : "Block")}", null);
            foreach (var ti in bundle.ThreatIntelIndicators)
            {
                var rawName = string.IsNullOrWhiteSpace(ti.Name) ? ti.RawValue : ti.Name;
                var redact = options.RedactThreatIntel && DroverInternal.IsSensitiveTlp(ti.TlpLevel);
                Emit(ref rowBuf, issuesByKey, ref passCount, ref rowWarnCount, ref rowErrCount, "ThreatIntel", rawName, redact ? $"[REDACTED - {ti.TlpLevel}] ({ti.IndicatorKind})" : rawName, $"{ti.IndicatorKind} · confidence {ti.Confidence} · {ti.TlpLevel}", redact ? $"[REDACTED STIX pattern - {ti.TlpLevel}]" : ti.Pattern, redact);
            }
            rowsHtml = rowBuf.Finish();
        }
        finally { rowBuf.Dispose(); }
        var manifestArg = string.IsNullOrWhiteSpace(manifestLabel) ? "drover.yaml" : manifestLabel;

        var buf = new HtmlBuf(ThemeCss.Length + ScriptJs.Length + rowsHtml.Length + report.Issues.Count * 180 + 4096);
        try
        {
            WriteHeader(ref buf, $"Drover Validation - {bundle.Name}", options.RedactThreatIntel ? "Static Validation & KQL Lint · TLP Redacted" : "Static Validation & KQL Lint",
                isValid ? totalAssets.ToString() : errCount.ToString(), isValid ? "VALID" : "FAILED", isValid ? "ok" : "err",
                isValid ? $"{totalAssets} assets validated in {bundle.Name}." : $"{errCount} blocking error(s) found in {bundle.Name}.",
                isValid ? $"All Sentinel API constraints, ISO-8601 windows, entity mappings, and KQL syntax checks passed ({warnCount} warning(s))." : "Resolve each error below before deploying to Microsoft Sentinel.",
                [(bundle.AnalyticRules.Count.ToString(), "Analytic Rules", "ok"), ((bundle.DefenderDetections.Count + bundle.HuntingQueries.Count).ToString(), bundle.DefenderDetections.Count > 0 ? "Defender & Hunts" : "Hunting Queries", "ok"), (bundle.ThreatIntelIndicators.Count.ToString(), "TI Indicators", "upload"), ((bundle.Watchlists.Count + bundle.AutomationRules.Count + bundle.Workbooks.Count + bundle.Parsers.Count + bundle.ExchangeBlockedDomains.Count).ToString(), "Ops Assets", "muted"), (errCount.ToString(), "Errors", errCount > 0 ? "err" : "ok"), (warnCount.ToString(), "Warnings", warnCount > 0 ? "warn" : "muted")],
                [("all", $"All ({totalAssets})"), ("pass", $"Pass ({passCount})"), ("warning", $"Warnings ({rowWarnCount})"), ("error", $"Errors ({rowErrCount})")],
                ["Status", "Resource", "Item", "Validation Notes"]);
            buf.Raw(rowsHtml);
            WriteIssues(ref buf, report, bundle, options);
            WriteFooter(ref buf, "Re-run validation locally or in CI", $"drover validate {QuotePosix(manifestArg)} --html drover-validation.html --junit drover-junit.xml", $"Test-DroverContent -ManifestPath {QuotePowerShell(manifestArg)}", DateTimeOffset.UtcNow);
            return buf.Finish();
        }
        finally { buf.Dispose(); }
    }

    public static string RenderDeploymentReport(DeploymentSummary summary, string bundleName = "sentinel-bundle", string? manifestLabel = null)
    {
        var dur = (summary.CompletedAt - summary.StartedAt).TotalSeconds;
        int ok = 0, fail = 0;
        foreach (var r in summary.Results) if (r.Succeeded) ok++; else fail++;
        var allOk = fail == 0; var manifestArg = string.IsNullOrWhiteSpace(manifestLabel) ? "drover.yaml" : manifestLabel;
        var buf = new HtmlBuf(ThemeCss.Length + ScriptJs.Length + summary.Results.Count * 240 + 4096);
        try
        {
            WriteHeader(ref buf, $"Drover Deployment - {bundleName}", summary.DryRun ? "Dry-Run Apply" : "Live Sentinel Apply",
                ok.ToString(), allOk ? (summary.DryRun ? "DRY-RUN OK" : "DEPLOYED") : "ERRORS", allOk ? "ok" : "err",
                allOk ? $"{ok} items {(summary.DryRun ? "simulated" : "deployed")} for {bundleName}." : $"{fail} deployment failure(s) in {bundleName}.",
                $"Completed in {dur.ToString("F2", CultureInfo.InvariantCulture)} s ({ok} succeeded, {fail} failed).",
                [(ok.ToString(), "Succeeded", "ok"), (fail.ToString(), "Failed", fail > 0 ? "err" : "muted"), (summary.Results.Count.ToString(), "Total Items", "muted"), ($"{dur.ToString("F2", CultureInfo.InvariantCulture)}s", "Elapsed", "muted")],
                [("all", $"All ({summary.Results.Count})"), ("ok", $"Succeeded ({ok})"), ("failed", $"Failed ({fail})")],
                ["Result", "Resource", "Item", "Details"]);
            foreach (var r in summary.Results)
            {
                var timing = r.Duration > TimeSpan.Zero ? $"{r.Duration.TotalMilliseconds.ToString("F0", CultureInfo.InvariantCulture)} ms" : "-";
                buf.Row(r.Succeeded ? "ok" : "failed", r.Succeeded ? "badge--ok" : "badge--err", r.Succeeded ? r.Action : "Failed", r.ResourceType, r.DisplayName, r.ResourceId, null, "", string.IsNullOrWhiteSpace(r.Message) ? timing : $"{r.Message} ({timing})");
            }
            buf.Raw("</tbody></table></div>");
            WriteFooter(ref buf, "Re-run deployment", $"drover apply {QuotePosix(manifestArg)} --html drover-apply.html", $"Import-DroverBundle -ManifestPath {QuotePowerShell(manifestArg)}", summary.CompletedAt);
            return buf.Finish();
        }
        finally { buf.Dispose(); }
    }

    public static string RenderMultiWorkspaceReport(string bundleName, IReadOnlyList<WorkspaceRolloutOutcome> outcomes, bool isPlanOnly, string? manifestLabel = null)
    {
        int ok = 0, changes = 0, canaries = 0, skipped = 0;
        foreach (var o in outcomes) { if (o.Succeeded) ok++; changes += o.ChangeCount; if (o.IsCanary) canaries++; skipped += o.SkippedCount; }
        var fail = outcomes.Count - ok; var manifestArg = string.IsNullOrWhiteSpace(manifestLabel) ? "drover.yaml" : manifestLabel;
        var buf = new HtmlBuf(ThemeCss.Length + ScriptJs.Length + outcomes.Count * 240 + 4096);
        try
        {
            WriteHeader(ref buf, $"Drover Fleet Rollout - {bundleName}", isPlanOnly ? "Multi-Workspace Fleet Plan" : "Multi-Workspace Fleet Apply",
                outcomes.Count.ToString(), fail == 0 ? "HEALTHY" : "DEGRADED", fail == 0 ? "ok" : "err",
                fail == 0 ? $"{outcomes.Count} Sentinel workspace(s) {(isPlanOnly ? "planned" : "deployed")} for {bundleName}." : $"{fail} of {outcomes.Count} workspace(s) failed during {bundleName} rollout.",
                $"{ok} succeeded, {fail} failed · {changes} total resource change(s) across fleet.",
                [(outcomes.Count.ToString(), "Workspaces", "muted"), (ok.ToString(), "Succeeded", "ok"), (fail.ToString(), "Failed", fail > 0 ? "err" : "muted"), (changes.ToString(), "Total Changes", "upload"), (canaries.ToString(), "Canary", "warn"), (skipped.ToString(), "In Sync", "muted")],
                [("all", $"All ({outcomes.Count})"), ("ok", $"Succeeded ({ok})"), ("failed", $"Failed ({fail})")],
                ["Status", "Target", "Workspace", "Outcome"]);
            foreach (var o in outcomes)
                buf.Row(o.Succeeded ? "ok" : "failed", o.Succeeded ? "badge--ok" : (o.ConfirmationRequired ? "badge--warn" : "badge--err"), o.Succeeded ? (o.IsCanary ? "Canary OK" : "Succeeded") : (o.ConfirmationRequired ? "Confirm Required" : "Failed"), o.TargetName, o.WorkspaceName, $"{o.SubscriptionId} / {o.ResourceGroupName}", null, "", !string.IsNullOrWhiteSpace(o.ErrorMessage) ? o.ErrorMessage : $"{o.ChangeCount} change(s), {o.SkippedCount} unchanged ({o.Duration.TotalSeconds.ToString("F1", CultureInfo.InvariantCulture)}s)");
            buf.Raw("</tbody></table></div>");
            WriteFooter(ref buf, "Re-run multi-workspace rollout", $"drover {(isPlanOnly ? "plan" : "apply")} {QuotePosix(manifestArg)} --html fleet-report.html", $"Import-DroverBundle -ManifestPath {QuotePowerShell(manifestArg)} -WhatIf", DateTimeOffset.UtcNow);
            return buf.Finish();
        }
        finally { buf.Dispose(); }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void CountIssues(ValidationReport report, out int errs, out int warns) { errs = 0; warns = 0; foreach (var i in report.Issues) if (i.Severity == ValidationSeverity.Error) errs++; else if (i.Severity == ValidationSeverity.Warning) warns++; }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void WriteIssues(ref HtmlBuf buf, ValidationReport report, DroverBundle bundle, HtmlReportOptions options)
    {
        buf.Raw("</tbody></table></div>");
        if (report.Issues.Count == 0) return;
        HashSet<string>? sensitiveTi = null;
        if (options.RedactThreatIntel && bundle.ThreatIntelIndicators.Count > 0)
        {
            sensitiveTi = new(StringComparer.OrdinalIgnoreCase);
            foreach (var ti in bundle.ThreatIntelIndicators)
                if (DroverInternal.IsSensitiveTlp(ti.TlpLevel)) { if (!string.IsNullOrWhiteSpace(ti.Name)) sensitiveTi.Add(ti.Name); if (!string.IsNullOrWhiteSpace(ti.RawValue)) sensitiveTi.Add(ti.RawValue); }
        }
        buf.Raw("<section class=\"section\" aria-labelledby=\"issues-heading\"><h2 id=\"issues-heading\" class=\"sec-title\">Validation findings</h2><ul class=\"issue-list\">");
        foreach (var issue in report.Issues)
        {
            var cls = issue.Severity switch { ValidationSeverity.Error => "badge--err", ValidationSeverity.Warning => "badge--warn", _ => "badge--muted" };
            var redactTi = options.RedactThreatIntel && issue.ResourceType.Equals("ThreatIntel", StringComparison.OrdinalIgnoreCase) && (sensitiveTi is null || sensitiveTi.Contains(issue.ResourceName));
            buf.Raw("<li class=\"issue-row\"><span class=\"badge "); buf.Raw(cls); buf.Raw("\">"); buf.Enc(issue.Code);
            buf.Raw("</span><div class=\"issue-body\"><strong>"); buf.Enc(issue.ResourceType); buf.Raw(" / "); buf.Enc(redactTi ? "[REDACTED - sensitive TLP]" : issue.ResourceName); buf.Raw("</strong>");
            if (!string.IsNullOrWhiteSpace(issue.SourcePath)) { buf.Raw(" <span class=\"mono-sub\">"); buf.Enc(ShortPath(issue.SourcePath)); buf.Raw("</span>"); }
            buf.Raw("<p>"); buf.Enc(redactTi ? $"[REDACTED sensitive indicator finding ({issue.Code})]" : issue.Message); buf.Raw("</p></div></li>");
        }
        buf.Raw("</ul></section>");
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static Dictionary<(string, string), string> BuildQueryLookup(DroverBundle bundle, HtmlReportOptions options)
    {
        var map = new Dictionary<(string, string), string>(bundle.AnalyticRules.Count + bundle.DefenderDetections.Count + bundle.HuntingQueries.Count + bundle.Parsers.Count + 1, PairComparer.Instance);
        foreach (var r in bundle.AnalyticRules) if (!string.IsNullOrWhiteSpace(r.Query)) map[("AnalyticRule", r.DisplayName)] = options.RedactKql ? "// [REDACTED KQL payload]" : r.Query;
        foreach (var d in bundle.DefenderDetections) if (!string.IsNullOrWhiteSpace(d.Query)) map[("DefenderDetection", d.DisplayName)] = options.RedactKql ? "// [REDACTED KQL payload]" : d.Query;
        foreach (var h in bundle.HuntingQueries) if (!string.IsNullOrWhiteSpace(h.Query)) map[("HuntingQuery", h.DisplayName)] = options.RedactKql ? "// [REDACTED KQL payload]" : h.Query;
        foreach (var p in bundle.Parsers) if (!string.IsNullOrWhiteSpace(p.Query)) map[("KqlParser", p.FunctionAlias)] = options.RedactKql ? "// [REDACTED KQL payload]" : p.Query;
        if (bundle.ThreatIntelIndicators.Count > 0)
        {
            var sample = string.Join("\n", bundle.ThreatIntelIndicators.Take(10).Select(i => options.RedactThreatIntel && DroverInternal.IsSensitiveTlp(i.TlpLevel) ? $"[REDACTED - {i.TlpLevel}]  // kind={i.IndicatorKind}, confidence={i.Confidence}" : $"{i.Pattern}  // {i.TlpLevel}, confidence={i.Confidence}"));
            if (bundle.ThreatIntelIndicators.Count > 10) sample += $"\n// … and {bundle.ThreatIntelIndicators.Count - 10} more STIX 2.1 indicator(s)";
            map[("ThreatIntel", $"{bundle.ThreatIntelIndicators.Count} STIX 2.1 indicator(s)")] = sample;
        }
        return map;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void WriteHeader(ref HtmlBuf buf, string pageTitle, string modeTag, string heroFigure, string heroUnit, string heroUnitTone, string heroHeadline, string heroSub, (string Value, string Label, string Tone)[] stats, (string Key, string Label)[] filters, string[] headers)
    {
        buf.Raw("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"/><meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\"/><title>"); buf.Enc(pageTitle);
        buf.Raw("</title><style>"); buf.Raw(ThemeCss); buf.Raw("</style></head><body><div class=\"shell\"><header class=\"topbar\"><div class=\"brand\">Drover<span class=\"tag\">"); buf.Enc(modeTag);
        buf.Raw("</span></div><button type=\"button\" id=\"theme-toggle\" class=\"btn\">Dark mode</button></header><section class=\"hero\"><div class=\"hero-fig-row\"><span class=\"hero-fig tnum\">"); buf.Enc(heroFigure);
        buf.Raw("</span><span class=\"hero-unit hero-unit--"); buf.Raw(heroUnitTone); buf.Raw("\">"); buf.Raw(heroUnit); buf.Raw("</span></div><h1>"); buf.Enc(heroHeadline); buf.Raw("</h1><p>"); buf.Enc(heroSub); buf.Raw("</p></section><section class=\"stats\">");
        foreach (var (v, l, t) in stats) { buf.Raw("<div class=\"stat-cell\"><div class=\"stat-val stat-val--"); buf.Raw(t); buf.Raw(" tnum\">"); buf.Enc(v); buf.Raw("</div><div class=\"stat-lbl\">"); buf.Enc(l); buf.Raw("</div></div>"); }
        buf.Raw("</section><div class=\"toolbar\"><div class=\"chips\">");
        for (var i = 0; i < filters.Length; i++) { buf.Raw("<button type=\"button\" class=\"chip"); if (i == 0) buf.Raw(" is-active"); buf.Raw("\" data-filter-btn=\""); buf.Enc(filters[i].Key); buf.Raw("\" aria-pressed=\""); buf.Raw(i == 0 ? "true" : "false"); buf.Raw("\">"); buf.Enc(filters[i].Label); buf.Raw("</button>"); }
        buf.Raw("</div><input id=\"drover-search\" class=\"search\" type=\"search\" placeholder=\"Filter items...\"/></div><div class=\"tbl-wrap\"><table id=\"drover-table\"><thead><tr>");
        foreach (var h in headers) { buf.Raw("<th scope=\"col\">"); buf.Enc(h); buf.Raw("</th>"); }
        buf.Raw("</tr></thead><tbody>");
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void WriteFooter(ref HtmlBuf buf, string cmdTitle, string cliCmd, string psCmd, DateTimeOffset generatedAt)
    {
        buf.Raw("<section class=\"cmd-band\"><h2>"); buf.Enc(cmdTitle);
        buf.Raw("</h2><div class=\"cmd-row\"><code>"); buf.Enc(cliCmd); buf.Raw("</code><button type=\"button\" class=\"btn\" data-copy=\""); buf.Enc(cliCmd); buf.Raw("\">Copy</button></div>");
        buf.Raw("<div class=\"cmd-row\"><code>"); buf.Enc(psCmd); buf.Raw("</code><button type=\"button\" class=\"btn\" data-copy=\""); buf.Enc(psCmd); buf.Raw("\">Copy</button></div></section>");
        buf.Raw("<footer class=\"footer\"><span>Drover · Microsoft Sentinel Bulk Content Manager</span><span>Generated "); buf.Raw(generatedAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture)); buf.Raw("</span></footer></div><script>"); buf.Raw(ScriptJs); buf.Raw("</script></body></html>");
    }

    private static string QuotePosix(string s) => "'" + s.Replace("'", "'\"'\"'") + "'";
    private static string QuotePowerShell(string s) => "'" + s.Replace("'", "''") + "'";
    private static string ShortPath(string path) { var norm = path.Replace('\\', '/'); var parts = norm.Split('/', StringSplitOptions.RemoveEmptyEntries); return parts.Length <= 3 ? norm : string.Join('/', parts[^3..]); }
}
