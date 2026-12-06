using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using Drover.Core.Services;

namespace Drover.Core.Reporting;

/// <summary>
/// Self-contained static HTML dashboard for <c>drover fleet</c>: one file, no external scripts, fonts or styles, so it can be published
/// as a pipeline artifact and opened offline. The data table is the primary view (sortable, filterable, keyboard reachable); status is
/// always icon + word, never colour alone; light and dark palettes are both defined; nothing executes without the embedded script,
/// and the page stays readable with scripts off.
/// </summary>
public static class FleetDashboardRenderer
{
    private static readonly (string Key, string Label)[] Columns =
        [("drift", "Drift"), ("ruleHealth", "Rule health"), ("ingestion", "Ingestion"), ("cutover", "Cutover"), ("contentVersions", "Content"), ("cost", "Cost")];

    public static string Render(FleetReport r)
    {
        var sb = new StringBuilder(32 * 1024);
        string E(string? s) => WebUtility.HtmlEncode(s ?? "");
        var critical = r.Count("critical"); var warning = r.Count("warning"); var good = r.Count("good"); var unknown = r.Count("unknown");
        var gbDay = r.Workspaces.Sum(w => w.Cost.Metrics.GetValueOrDefault("gbPerDay"));
        var cost30 = r.PricePerGb is null ? (double?)null : r.Workspaces.Sum(w => w.Cost.Metrics.GetValueOrDefault("costPer30Days"));

        sb.Append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
        sb.Append("<meta name=\"generator\" content=\"drover ").Append(E(r.DroverVersion)).Append("\">");
        // CSP: the page needs only its own inline style and script.
        sb.Append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:\">");
        sb.Append("<title>Sentinel fleet: ").Append(r.Workspaces.Count).Append(" workspaces</title><style>").Append(Css).Append("</style></head><body>");
        sb.Append("<a class=\"skip\" href=\"#fleet\">Skip to workspace table</a><main>");
        sb.Append("<header><h1>Sentinel fleet</h1><p class=\"meta\">").Append(r.Workspaces.Count).Append(" workspaces · generated ")
          .Append(E(r.GeneratedAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture))).Append(" · last ").Append(r.Days).Append(" days · drover ").Append(E(r.DroverVersion)).Append("</p></header>");

        // Headline tiles: counts by overall status, ingestion volume, cost.
        sb.Append("<section aria-label=\"Summary\" class=\"tiles\">");
        Tile(sb, "critical", critical, "need action now"); Tile(sb, "warning", warning, "need attention"); Tile(sb, "good", good, "healthy");
        if (unknown > 0) Tile(sb, "unknown", unknown, "partly checked");
        sb.Append("<div class=\"tile\"><span class=\"num\">").Append(gbDay.ToString("0.#", CultureInfo.InvariantCulture)).Append("</span><span class=\"lbl\">GB/day billable</span></div>");
        if (cost30 is { } c) sb.Append("<div class=\"tile\"><span class=\"num\">").Append(c.ToString("N0", CultureInfo.InvariantCulture)).Append("</span><span class=\"lbl\">").Append(E(r.Currency)).Append(" per 30 days (at ").Append(r.PricePerGb!.Value.ToString("0.##", CultureInfo.InvariantCulture)).Append("/GB)</span></div>");
        sb.Append("</section>");

        // Status matrix: workspaces x checks. Primary view; sortable and filterable.
        sb.Append("<section aria-labelledby=\"fleet-h\"><h2 id=\"fleet-h\">Workspaces</h2>");
        sb.Append("<div class=\"filters\" role=\"search\"><label>Filter <input id=\"q\" type=\"search\" placeholder=\"name, tenant, tag\" autocomplete=\"off\"></label>");
        sb.Append("<label>Status <select id=\"st\"><option value=\"\">All</option><option value=\"critical\">Critical</option><option value=\"warning\">Warning</option><option value=\"unknown\">Unknown</option><option value=\"good\">Good</option></select></label>");
        sb.Append("<span id=\"shown\" role=\"status\" aria-live=\"polite\"></span></div>");
        sb.Append("<div class=\"scroll\"><table id=\"fleet\"><caption class=\"vh\">Status of each workspace per check. Select a workspace name for details.</caption><thead><tr>");
        sb.Append("<th scope=\"col\"><button type=\"button\" data-k=\"0\">Workspace</button></th><th scope=\"col\"><button type=\"button\" data-k=\"1\">Overall</button></th>");
        // Columns skipped for every workspace (e.g. drift without a drover.yaml) are left out rather than shown as a wall of "Not run".
        var shownCols = Enumerable.Range(0, Columns.Length).Where(i => r.Workspaces.Any(w => w.Sections.ElementAt(i).Status != "skipped")).ToList();
        for (var j = 0; j < shownCols.Count; j++) sb.Append("<th scope=\"col\"><button type=\"button\" data-k=\"").Append(j + 2).Append("\">").Append(Columns[shownCols[j]].Label).Append("</button></th>");
        sb.Append("<th scope=\"col\" class=\"num\"><button type=\"button\" data-k=\"").Append(shownCols.Count + 2).Append("\" data-num=\"1\">GB/day</button></th></tr></thead><tbody>");
        foreach (var w in r.Workspaces.OrderBy(w => Rank(w.Overall)).ThenBy(w => w.Name, StringComparer.OrdinalIgnoreCase))
        {
            var id = Anchor(w);
            sb.Append("<tr data-status=\"").Append(w.Overall).Append("\" data-text=\"").Append(E($"{w.Name} {w.WorkspaceName} {w.TenantId} {w.SubscriptionId} {string.Join(' ', w.Tags)}".ToLowerInvariant())).Append("\">");
            sb.Append("<th scope=\"row\"><a href=\"#").Append(id).Append("\">").Append(E(w.Name)).Append("</a>").Append(w.Partial ? " <span class=\"tag\">partial</span>" : "").Append("</th>");
            sb.Append("<td data-v=\"").Append(Rank(w.Overall)).Append("\">").Append(Badge(w.Overall)).Append("</td>");
            foreach (var s in shownCols.Select(i => w.Sections.ElementAt(i)))
                sb.Append("<td data-v=\"").Append(Rank(s.Status)).Append("\" title=\"").Append(E(s.Error ?? s.Summary)).Append("\">").Append(Badge(s.Status)).Append("<span class=\"sub\">").Append(E(Short(s))).Append("</span></td>");
            var gb = w.Cost.Metrics.GetValueOrDefault("gbPerDay");
            sb.Append("<td class=\"num\" data-v=\"").Append(gb.ToString(CultureInfo.InvariantCulture)).Append("\">").Append(w.Cost.Status == "skipped" ? "" : gb.ToString("0.##", CultureInfo.InvariantCulture)).Append("</td></tr>");
        }
        sb.Append("</tbody></table></div></section>");

        // Ingestion volume by workspace: horizontal bars, one hue (magnitude), sorted, direct-labelled, with the table above as the accessible view.
        var vols = r.Workspaces.Where(w => w.Cost.Status != "skipped" && w.Cost.Error is null).OrderByDescending(w => w.Cost.Metrics.GetValueOrDefault("gbPerDay")).Take(25).ToList();
        if (vols.Count > 1)
        {
            var max = Math.Max(0.001, vols.Max(w => w.Cost.Metrics.GetValueOrDefault("gbPerDay")));
            sb.Append("<section aria-labelledby=\"vol-h\"><h2 id=\"vol-h\">Billable ingestion, GB/day</h2><p class=\"meta\">Top ").Append(vols.Count).Append(" workspaces by volume. Same numbers as the GB/day column.</p><div class=\"bars\" role=\"img\" aria-label=\"Bar chart of billable GB per day by workspace; values are in the table above.\">");
            foreach (var w in vols)
            {
                var v = w.Cost.Metrics.GetValueOrDefault("gbPerDay");
                sb.Append("<div class=\"bar\"><span class=\"bl\">").Append(E(w.Name)).Append("</span><span class=\"track\"><span class=\"fill\" style=\"width:").Append((v / max * 100).ToString("0.#", CultureInfo.InvariantCulture)).Append("%\" title=\"").Append(E(w.Name)).Append(": ").Append(v.ToString("0.###", CultureInfo.InvariantCulture)).Append(" GB/day\"></span></span><span class=\"bv\">").Append(v.ToString("0.##", CultureInfo.InvariantCulture)).Append("</span></div>");
            }
            sb.Append("</div></section>");
        }

        // Content version skew: solutions not at the fleet's newest version.
        var skew = r.LatestSolutionVersions.Select(kv => (Id: kv.Key, Latest: kv.Value, Behind: r.Workspaces.Where(w => w.Solutions.TryGetValue(kv.Key, out var v) && FleetService.CompareVersions(v, kv.Value) < 0).Select(w => $"{w.Name} ({w.Solutions[kv.Key]})").ToList()))
            .Where(x => x.Behind.Count > 0).OrderByDescending(x => x.Behind.Count).ToList();
        if (skew.Count > 0)
        {
            sb.Append("<section aria-labelledby=\"skew-h\"><h2 id=\"skew-h\">Content Hub version skew</h2><div class=\"scroll\"><table><thead><tr><th scope=\"col\">Solution</th><th scope=\"col\">Newest in fleet</th><th scope=\"col\" class=\"num\">Behind</th><th scope=\"col\">Workspaces behind</th></tr></thead><tbody>");
            foreach (var x in skew) sb.Append("<tr><th scope=\"row\">").Append(E(x.Id)).Append("</th><td>").Append(E(x.Latest)).Append("</td><td class=\"num\">").Append(x.Behind.Count).Append("</td><td>").Append(E(string.Join(", ", x.Behind))).Append("</td></tr>");
            sb.Append("</tbody></table></div></section>");
        }

        // Per-workspace details (native <details>: works without script).
        sb.Append("<section aria-labelledby=\"det-h\"><h2 id=\"det-h\">Details</h2>");
        foreach (var w in r.Workspaces.OrderBy(w => Rank(w.Overall)).ThenBy(w => w.Name, StringComparer.OrdinalIgnoreCase))
        {
            sb.Append("<details id=\"").Append(Anchor(w)).Append("\"").Append(w.Overall == "critical" ? " open" : "").Append("><summary>").Append(Badge(w.Overall)).Append(' ').Append(E(w.Name))
              .Append("<span class=\"meta\"> ").Append(E(w.WorkspaceName)).Append(w.TenantId is null ? "" : $" · tenant {E(w.TenantId)}").Append(" · ").Append(w.DurationSeconds.ToString("0.#", CultureInfo.InvariantCulture)).Append("s</span></summary><dl>");
            foreach (var (s, (_, label)) in w.Sections.Zip(Columns))
            {
                if (s.Status == "skipped") continue;
                sb.Append("<dt>").Append(label).Append(' ').Append(Badge(s.Status)).Append("</dt><dd>").Append(E(s.Error is null ? s.Summary : $"Could not check: {s.Error}"));
                if (s.Details.Count > 0) { sb.Append("<ul>"); foreach (var d in s.Details) sb.Append("<li>").Append(E(d)).Append("</li>"); sb.Append("</ul>"); }
                sb.Append("</dd>");
            }
            sb.Append("</dl></details>");
        }
        sb.Append("</section>");
        if (r.Warnings.Count > 0) { sb.Append("<section aria-labelledby=\"w-h\"><h2 id=\"w-h\">Run warnings</h2><ul>"); foreach (var w in r.Warnings) sb.Append("<li>").Append(E(w)).Append("</li>"); sb.Append("</ul></section>"); }
        sb.Append("<footer class=\"meta\">Read-only snapshot produced by drover fleet. Live-tenant validation of drover's fleet checks is pending. Raw data: the JSON written alongside this file.</footer>");
        // Embedded data for downstream tooling; </ is escaped so it cannot close the script element.
        sb.Append("<script type=\"application/json\" id=\"data\">").Append(JsonSerializer.Serialize(r, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }).Replace("</", "<\\/")).Append("</script>");
        sb.Append("<script>").Append(Js).Append("</script></main></body></html>");
        return sb.ToString();
    }

    private static void Tile(StringBuilder sb, string status, int n, string label) =>
        sb.Append("<div class=\"tile ").Append(status).Append("\"><span class=\"num\">").Append(n).Append("</span><span class=\"lbl\">").Append(Badge(status)).Append(' ').Append(label).Append("</span></div>");

    /// <summary>Icon + word: status never relies on colour alone.</summary>
    internal static string Badge(string status) => status switch
    {
        "critical" => "<span class=\"b critical\"><span aria-hidden=\"true\">✕</span> Critical</span>",
        "warning" => "<span class=\"b warning\"><span aria-hidden=\"true\">!</span> Warning</span>",
        "good" => "<span class=\"b good\"><span aria-hidden=\"true\">✓</span> Good</span>",
        "skipped" => "<span class=\"b skipped\">Not run</span>",
        _ => "<span class=\"b unknown\"><span aria-hidden=\"true\">?</span> Unknown</span>"
    };

    private static string Short(FleetSection s) => s.Error is not null ? "could not check" : s.Status == "skipped" ? "" : s.Summary.Length <= 48 ? s.Summary : s.Summary[..45] + "...";
    private static int Rank(string status) => status switch { "critical" => 0, "warning" => 1, "unknown" => 2, "good" => 3, _ => 4 };
    private static string Anchor(FleetWorkspaceResult w) => "ws-" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes($"{w.SubscriptionId}/{w.ResourceGroupName}/{w.WorkspaceName}")))[..12].ToLowerInvariant();

    // Status colours are the reserved status palette (good/warning/critical), distinct from any series colour; each ships with icon + label.
    // Text stays in ink tokens. Dark values are selected for the dark surface, not inverted.
    private const string Css = """
        :root{color-scheme:light;--bg:#fcfcfb;--panel:#ffffff;--ink:#0b0b0b;--ink2:#52514e;--rule:#e4e3df;--accent:#256abf;--fill:#2a78d6;
          --good:#0a7a0a;--good-bg:#e7f5e7;--warn:#8a5a00;--warn-bg:#fdf1d6;--crit:#b42323;--crit-bg:#fbe6e6;--unk:#52514e;--unk-bg:#efeeea}
        @media (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#1a1a19;--panel:#222221;--ink:#f0efec;--ink2:#c3c2b7;--rule:#383835;--accent:#6da7ec;--fill:#3987e5;
          --good:#5fd35f;--good-bg:#183318;--warn:#fab219;--warn-bg:#3a2e12;--crit:#f08a8a;--crit-bg:#3d1d1d;--unk:#c3c2b7;--unk-bg:#2c2c2a}}
        *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
        main{max-width:1400px;margin:0 auto;padding:24px}h1{font-size:28px;margin:0 0 4px}h2{font-size:19px;margin:32px 0 8px}
        .meta{color:var(--ink2);font-size:13px;margin:0}a{color:var(--accent)}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
        .skip{position:absolute;left:-9999px}.skip:focus{left:8px;top:8px;background:var(--panel);padding:8px;z-index:2}.vh{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
        .tiles{display:flex;flex-wrap:wrap;gap:12px;margin-top:16px}.tile{background:var(--panel);border:1px solid var(--rule);border-radius:8px;padding:12px 16px;min-width:160px;display:flex;flex-direction:column}
        .tile .num{font-size:32px;font-weight:650;font-variant-numeric:tabular-nums}.tile .lbl{color:var(--ink2);font-size:13px}
        .filters{display:flex;flex-wrap:wrap;gap:16px;align-items:center;margin:8px 0}.filters input,.filters select{font:inherit;padding:4px 8px;border:1px solid var(--rule);border-radius:6px;background:var(--panel);color:var(--ink)}
        .scroll{overflow-x:auto;border:1px solid var(--rule);border-radius:8px;background:var(--panel)}
        table{border-collapse:collapse;width:100%;font-size:14px}th,td{padding:8px 10px;border-bottom:1px solid var(--rule);text-align:left;vertical-align:top}
        thead th{position:sticky;top:0;background:var(--panel)}thead button{font:inherit;font-weight:600;white-space:nowrap;color:var(--ink);background:none;border:0;padding:0;cursor:pointer}
        thead th[aria-sort] button::after{content:" ↕";color:var(--ink2)}thead th[aria-sort=ascending] button::after{content:" ↑"}thead th[aria-sort=descending] button::after{content:" ↓"}
        tbody tr:hover{background:color-mix(in srgb,var(--accent) 6%,transparent)}.num{text-align:right;font-variant-numeric:tabular-nums}
        .sub{display:block;color:var(--ink2);font-size:12px}.tag{font-size:11px;border:1px solid var(--rule);border-radius:4px;padding:0 4px;color:var(--ink2)}
        .b{display:inline-block;border-radius:4px;padding:0 6px;font-size:12px;font-weight:600;white-space:nowrap}
        .b.good{color:var(--good);background:var(--good-bg)}.b.warning{color:var(--warn);background:var(--warn-bg)}.b.critical{color:var(--crit);background:var(--crit-bg)}.b.unknown,.b.skipped{color:var(--unk);background:var(--unk-bg)}
        .bars{display:grid;gap:6px;max-width:900px}.bar{display:grid;grid-template-columns:minmax(120px,240px) 1fr 64px;gap:8px;align-items:center;font-size:13px}
        .bl{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.track{height:14px}.fill{display:block;height:100%;min-width:2px;background:var(--fill);border-radius:0 4px 4px 0}.bv{text-align:right;font-variant-numeric:tabular-nums;color:var(--ink2)}
        details{background:var(--panel);border:1px solid var(--rule);border-radius:8px;margin:8px 0;padding:8px 12px}summary{cursor:pointer;font-weight:600}
        dl{margin:8px 0 0}dt{font-weight:600;margin-top:8px}dd{margin:2px 0 0 0;color:var(--ink)}dd ul{margin:4px 0;padding-left:20px;color:var(--ink2);font-size:13px}
        footer{margin-top:32px}
        @media (forced-colors:active){.b{border:1px solid CanvasText}.fill{background:CanvasText}}
        @media print{.filters,.skip{display:none}details{break-inside:avoid}details:not([open]) > :not(summary){display:block}}
        """;

    private const string Js = """
        (function(){var t=document.getElementById('fleet');if(!t)return;var tb=t.tBodies[0],rows=[].slice.call(tb.rows),q=document.getElementById('q'),st=document.getElementById('st'),out=document.getElementById('shown');
        function apply(){var s=(q.value||'').toLowerCase().trim(),f=st.value,n=0;rows.forEach(function(r){var ok=(!s||r.dataset.text.indexOf(s)>=0)&&(!f||r.dataset.status===f);r.hidden=!ok;if(ok)n++});out.textContent=n+' of '+rows.length+' shown';}
        q.addEventListener('input',apply);st.addEventListener('change',apply);
        [].forEach.call(t.tHead.querySelectorAll('button'),function(b){var th=b.parentNode;th.setAttribute('aria-sort','none');b.addEventListener('click',function(){
          var k=+b.dataset.k,dir=th.getAttribute('aria-sort')==='ascending'?-1:1;[].forEach.call(t.tHead.querySelectorAll('th'),function(h){h.setAttribute('aria-sort','none')});th.setAttribute('aria-sort',dir>0?'ascending':'descending');
          rows.sort(function(a,c){var x=a.cells[k],y=c.cells[k],vx=x.dataset.v,vy=y.dataset.v;if(vx!==undefined&&vy!==undefined){var d=parseFloat(vx)-parseFloat(vy);if(d)return d*dir}return x.textContent.localeCompare(y.textContent)*dir});
          rows.forEach(function(r){tb.appendChild(r)})})});apply();})();
        """;
}
