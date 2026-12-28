using System.Buffers;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Models;

namespace Drover.Core.Client;

public static class SentinelPayloadBuilder
{
    private const int MaxSavedSearchTagValueLength = 256;
    internal const string HuntingCategory = "Hunting Queries";
    public const int WatchlistInlineRawContentLimitBytes = 3_800_000;
    private static readonly SearchValues<char> CsvSpecialChars = SearchValues.Create(",\"\r\n");

    public static JsonObject BuildAnalyticRulePayload(AnalyticRuleDefinition rule)
    {
        var kind = string.IsNullOrWhiteSpace(rule.Kind) ? "Scheduled" : rule.Kind;
        var isMsic = kind.Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase);
        var props = new JsonObject { ["displayName"] = rule.DisplayName, ["description"] = rule.Description ?? "", ["enabled"] = rule.Enabled };
        if (!isMsic) { props["severity"] = NormalizeSeverity(rule.Severity); props["suppressionDuration"] = string.IsNullOrWhiteSpace(rule.SuppressionDuration) ? "PT5H" : rule.SuppressionDuration; props["suppressionEnabled"] = rule.SuppressionEnabled; }
        if (kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase))
        {
            props["query"] = rule.Query; props["queryFrequency"] = string.IsNullOrWhiteSpace(rule.QueryFrequency) ? "PT1H" : rule.QueryFrequency; props["queryPeriod"] = string.IsNullOrWhiteSpace(rule.QueryPeriod) ? "PT1H" : rule.QueryPeriod;
            props["triggerOperator"] = string.IsNullOrWhiteSpace(rule.TriggerOperator) ? "GreaterThan" : rule.TriggerOperator; props["triggerThreshold"] = rule.TriggerThreshold;
            props["eventGroupingSettings"] = new JsonObject { ["aggregationKind"] = string.IsNullOrWhiteSpace(rule.EventGroupingAggregationKind) ? "SingleAlert" : rule.EventGroupingAggregationKind };
        }
        else if (kind.Equals("NRT", StringComparison.OrdinalIgnoreCase)) { props["query"] = rule.Query; props["eventGroupingSettings"] = new JsonObject { ["aggregationKind"] = string.IsNullOrWhiteSpace(rule.EventGroupingAggregationKind) ? "SingleAlert" : rule.EventGroupingAggregationKind }; }
        else if (isMsic)
        {
            DroverInternal.SetIf(props, "productFilter", rule.ProductFilter);
            if (rule.SeveritiesFilter.Count > 0) props["severitiesFilter"] = DroverInternal.ToJsonArray(rule.SeveritiesFilter.Select(NormalizeSeverity));
            DroverInternal.SetArrIf(props, "displayNamesFilter", rule.DisplayNamesFilter); DroverInternal.SetArrIf(props, "displayNamesExcludeFilter", rule.DisplayNamesExcludeFilter);
        }
        if (rule.HasTactics) props["tactics"] = DroverInternal.ToJsonArray(rule.Tactics.Distinct(StringComparer.OrdinalIgnoreCase));
        if (rule.HasTechniques || rule.HasSubTechniques) { var (t, s) = SplitTechniques(rule.HasTechniques ? rule.Techniques : [], rule.HasSubTechniques ? rule.SubTechniques : []); if (t.Count > 0) props["techniques"] = DroverInternal.ToJsonArray(t); if (s.Count > 0) props["subTechniques"] = DroverInternal.ToJsonArray(s); }
        if (rule.HasEntityMappings)
        {
            var mappings = new JsonArray();
            foreach (var em in rule.EntityMappings) { var fields = new JsonArray(); foreach (var fm in em.FieldMappings) fields.Add(new JsonObject { ["identifier"] = fm.Identifier, ["columnName"] = fm.ColumnName }); mappings.Add(new JsonObject { ["entityType"] = em.EntityType, ["fieldMappings"] = fields }); }
            props["entityMappings"] = mappings;
        }
        if (rule.HasCustomDetails) DroverInternal.SetDictIf(props, "customDetails", rule.CustomDetails);
        if (rule.AlertDetailsOverride is { } a) { var ado = new JsonObject(); DroverInternal.SetIf(ado, "alertDisplayNameFormat", a.AlertDisplayNameFormat); DroverInternal.SetIf(ado, "alertDescriptionFormat", a.AlertDescriptionFormat); DroverInternal.SetIf(ado, "alertTacticsColumnName", a.AlertTacticsColumnName); DroverInternal.SetIf(ado, "alertSeverityColumnName", a.AlertSeverityColumnName);
            if (a.AlertDynamicProperties is { } dyn) ado["alertDynamicProperties"] = new JsonArray([.. dyn.Select(x => (JsonNode)new JsonObject { ["alertProperty"] = x.AlertProperty, ["value"] = x.Value })]);
            if (ado.Count > 0) props["alertDetailsOverride"] = ado; }
        if (!isMsic)
        {
            var grp = rule.IncidentConfiguration.GroupingConfiguration;
            var grpObj = new JsonObject { ["enabled"] = grp.Enabled, ["reopenClosedIncident"] = grp.ReopenClosedIncident, ["lookbackDuration"] = string.IsNullOrWhiteSpace(grp.LookbackDuration) ? "PT5H" : grp.LookbackDuration, ["matchingMethod"] = string.IsNullOrWhiteSpace(grp.MatchingMethod) ? "AllEntities" : grp.MatchingMethod };
            if (grp.HasGroupLists) { DroverInternal.SetArrIf(grpObj, "groupByEntities", grp.GroupByEntities); DroverInternal.SetArrIf(grpObj, "groupByAlertDetails", grp.GroupByAlertDetails); DroverInternal.SetArrIf(grpObj, "groupByCustomDetails", grp.GroupByCustomDetails); }
            props["incidentConfiguration"] = new JsonObject { ["createIncident"] = rule.IncidentConfiguration.CreateIncident, ["groupingConfiguration"] = grpObj };
        }
        if (!string.IsNullOrWhiteSpace(rule.AlertRuleTemplateName)) { props["alertRuleTemplateName"] = rule.AlertRuleTemplateName; DroverInternal.SetIf(props, "templateVersion", rule.TemplateVersion); }
        return new JsonObject { ["kind"] = kind, ["properties"] = props };
    }

    internal static (List<string> Techniques, List<string> SubTechniques) SplitTechniques(IReadOnlyList<string> rawTechs, IReadOnlyList<string> rawSubs)
    {
        var techSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase); var subSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var techs = new List<string>(); var subs = new List<string>();
        foreach (var st in rawSubs) { var t = st.Trim().ToUpperInvariant(); if (t.Length == 0) continue; if (subSet.Add(t)) subs.Add(t); var p = t.Contains('.') ? t[..t.IndexOf('.')] : t; if (techSet.Add(p)) techs.Add(p); }
        foreach (var rt in rawTechs) { var t = rt.Trim().ToUpperInvariant(); if (t.Length == 0) continue; var dot = t.IndexOf('.'); if (dot > 0) { if (subSet.Add(t)) subs.Add(t); var p = t[..dot]; if (techSet.Add(p)) techs.Add(p); } else if (techSet.Add(t)) techs.Add(t); }
        return (techs, subs);
    }

    public static JsonObject BuildHuntingQueryPayload(HuntingQueryDefinition hunt)
    {
        var tags = new JsonArray { new JsonObject { ["name"] = "description", ["value"] = TruncateTagValue(hunt.Description ?? "") } };
        if (hunt.Tactics.Count > 0) tags.Add(new JsonObject { ["name"] = "tactics", ["value"] = TruncateTagValue(string.Join(",", hunt.Tactics)) });
        if (hunt.Techniques.Count > 0) tags.Add(new JsonObject { ["name"] = "techniques", ["value"] = TruncateTagValue(string.Join(",", hunt.Techniques.Where(t => !string.IsNullOrWhiteSpace(t)).Select(t => t.Trim().ToUpperInvariant().Split('.')[0]).Distinct(StringComparer.OrdinalIgnoreCase))) });
        if (!string.IsNullOrWhiteSpace(hunt.Author)) tags.Add(new JsonObject { ["name"] = "createdBy", ["value"] = TruncateTagValue(hunt.Author) });
        foreach (var (k, v) in hunt.Tags.OrderBy(t => t.Key, StringComparer.OrdinalIgnoreCase)) tags.Add(new JsonObject { ["name"] = k, ["value"] = TruncateTagValue(v) });
        // Sentinel only treats a saved search in this category as a hunting query
        return new JsonObject { ["etag"] = "*", ["properties"] = new JsonObject { ["category"] = HuntingCategory, ["displayName"] = hunt.DisplayName, ["query"] = hunt.Query, ["version"] = 2, ["tags"] = tags } };
    }

    internal static string TruncateTagValue(string value, int maxLength = MaxSavedSearchTagValueLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length <= maxLength) return value;
        var limit = Math.Max(1, maxLength - 1); var slice = value[..limit]; var lastSpace = slice.LastIndexOf(' ');
        if (lastSpace > limit / 2) slice = slice[..lastSpace].TrimEnd(' ', ',', ';', ':', '(');
        return slice + "…";
    }

    public static JsonObject BuildKqlParserPayload(KqlParserDefinition parser, string? liveCategory = null)
    {
        var category = !string.IsNullOrWhiteSpace(parser.Category) ? parser.Category : !string.IsNullOrWhiteSpace(liveCategory) ? liveCategory : "ASIM Parsers";
        var props = new JsonObject { ["category"] = category, ["displayName"] = string.IsNullOrWhiteSpace(parser.DisplayName) ? parser.FunctionAlias : parser.DisplayName, ["functionAlias"] = parser.FunctionAlias, ["query"] = parser.Query, ["version"] = 2 };
        DroverInternal.SetIf(props, "functionParameters", parser.FunctionParameters);
        if (!string.IsNullOrWhiteSpace(parser.Description)) props["tags"] = new JsonArray { new JsonObject { ["name"] = "description", ["value"] = TruncateTagValue(parser.Description) } };
        return new JsonObject { ["etag"] = "*", ["properties"] = props };
    }

    public static JsonObject BuildThreatIntelUploadPayload(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null)
    {
        var arr = new JsonArray(); string? resolvedSource = sourceSystem;
        foreach (var ind in indicators)
        {
            resolvedSource ??= ind.Source;
            var obj = new JsonObject
            {
                ["id"] = ind.ResolveStixId(), ["type"] = "indicator", ["spec_version"] = string.IsNullOrWhiteSpace(ind.SpecVersion) ? "2.1" : ind.SpecVersion,
                ["created"] = ind.Created.UtcDateTime.ToString("O", CultureInfo.InvariantCulture), ["modified"] = ind.Modified.UtcDateTime.ToString("O", CultureInfo.InvariantCulture),
                ["name"] = string.IsNullOrWhiteSpace(ind.Name) ? ind.RawValue : ind.Name, ["description"] = ind.Description ?? "", ["pattern"] = ind.Pattern,
                ["pattern_type"] = string.IsNullOrWhiteSpace(ind.PatternType) ? "stix" : ind.PatternType, ["valid_from"] = ind.ValidFrom.UtcDateTime.ToString("O", CultureInfo.InvariantCulture),
                ["confidence"] = Math.Clamp(ind.Confidence, 0, 100), ["revoked"] = ind.Revoked,
                ["indicator_types"] = DroverInternal.ToJsonArray(ind.IndicatorTypes.Count > 0 ? ind.IndicatorTypes : ["malicious-activity"]),
                ["labels"] = DroverInternal.ToJsonArray(ind.Labels.Distinct(StringComparer.OrdinalIgnoreCase))
            };
            var markings = new List<string>(ind.ObjectMarkingRefs);
            if (ResolveTlpMarkingRef(ind.TlpLevel) is { } tm && !markings.Contains(tm, StringComparer.OrdinalIgnoreCase)) markings.Add(tm);
            DroverInternal.SetArrIf(obj, "object_marking_refs", markings);
            if (ind.ValidUntil.HasValue) obj["valid_until"] = ind.ValidUntil.Value.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
            if (ind.ExternalReferences.Count > 0) { var refs = new JsonArray(); foreach (var url in ind.ExternalReferences) refs.Add(new JsonObject { ["source_name"] = ind.Source, ["url"] = url }); obj["external_references"] = refs; }
            arr.Add(obj);
        }
        return new JsonObject { ["sourcesystem"] = string.IsNullOrWhiteSpace(resolvedSource) ? "Drover" : resolvedSource, ["stixobjects"] = arr };
    }

    public static string? ResolveTlpMarkingRef(string? tlpLevel) => DroverInternal.ResolveTlpMarkingRef(tlpLevel);

    public static JsonObject BuildWatchlistPayload(WatchlistDefinition wl, bool includeRawContent = false)
    {
        var source = !string.IsNullOrWhiteSpace(wl.SourcePath) ? Path.GetFileName(wl.SourcePath) : (string.IsNullOrWhiteSpace(wl.Source) || wl.Source.Equals("Local file", StringComparison.OrdinalIgnoreCase) ? $"{wl.Alias}.csv" : wl.Source);
        var props = new JsonObject { ["displayName"] = string.IsNullOrWhiteSpace(wl.DisplayName) ? wl.Alias : wl.DisplayName, ["description"] = wl.Description ?? "", ["provider"] = string.IsNullOrWhiteSpace(wl.Provider) ? "Drover" : wl.Provider, ["source"] = source, ["sourceType"] = "Local", ["itemsSearchKey"] = wl.ItemsSearchKey, ["defaultDuration"] = string.IsNullOrWhiteSpace(wl.DefaultDuration) ? "P14D" : wl.DefaultDuration };
        DroverInternal.SetArrIf(props, "labels", wl.Labels);
        if (includeRawContent && wl.Items.Count > 0) { var csv = SerializeWatchlistToCsv(wl); if (Encoding.UTF8.GetByteCount(csv) <= WatchlistInlineRawContentLimitBytes) { props["contentType"] = "text/csv"; props["numberOfLinesToSkip"] = 0; props["rawContent"] = csv; } }
        return new JsonObject { ["properties"] = props };
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void SerializeWatchlistChunk(int ch, int chunks, List<Dictionary<string, object?>> items, string[] keyArr, int colCount, string nl, char[]?[] chunkBufs, int[] chunkLens, ref int allUniform)
    {
        var rStart = (int)((long)items.Count * ch / chunks);
        var rEnd = (int)((long)items.Count * (ch + 1) / chunks);
        var local = ArrayPool<char>.Shared.Rent(Math.Max(512, (rEnd - rStart) * colCount * 16));
        var lp = 0;
        var committed = false;
        try
        {
            for (var r = rStart; r < rEnd; r++)
            {
                if (Volatile.Read(ref allUniform) == 0) return;
                var row = items[r];
                if (row.Count != colCount) { Volatile.Write(ref allUniform, 0); return; }
                var c = 0;
                foreach (var kv in row)
                {
                    if (!ReferenceEquals(kv.Key, keyArr[c]) && !string.Equals(kv.Key, keyArr[c], StringComparison.Ordinal)) { Volatile.Write(ref allUniform, 0); return; }
                    if (c > 0) { if (lp >= local.Length) Grow(ref local, lp, 1); local[lp++] = ','; }
                    if (kv.Value is string sv)
                    {
                        var sp = sv.AsSpan();
                        if (sp.IndexOfAny(CsvSpecialChars) < 0) { if (lp + sp.Length > local.Length) Grow(ref local, lp, sp.Length); sp.CopyTo(local.AsSpan(lp)); lp += sp.Length; }
                        else WriteCsvField(ref local, ref lp, sv);
                    }
                    else if (kv.Value is not null) WriteCsvField(ref local, ref lp, FormatCsvValue(kv.Value));
                    c++;
                }
                WriteSpan(ref local, ref lp, nl);
            }
            chunkBufs[ch] = local; chunkLens[ch] = lp;
            committed = true;
        }
        finally
        {
            if (!committed) ArrayPool<char>.Shared.Return(local);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static string SerializeWatchlistToCsv(WatchlistDefinition watchlist)
    {
        var items = watchlist.Items;
        if (items.Count == 0) return string.Empty;
        var columns = new List<string>(items[0].Count + 1);
        var actualKeys = new List<string>(items[0].Count + 1);
        var seen = new Dictionary<string, int>(items[0].Count + 1, StringComparer.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(watchlist.ItemsSearchKey)) { seen[watchlist.ItemsSearchKey] = 0; columns.Add(watchlist.ItemsSearchKey); actualKeys.Add(watchlist.ItemsSearchKey); }
        foreach (var k in items[0].Keys)
            if (!seen.TryGetValue(k, out var idx)) { seen[k] = columns.Count; columns.Add(k); actualKeys.Add(k); }
            else if (idx == 0) actualKeys[0] = k;

        var colCount = columns.Count;
        var uniformSchema = items[0].Count == colCount;
        if (uniformSchema)
        {
            var c0 = 0;
            foreach (var k in items[0].Keys) { if (!ReferenceEquals(k, actualKeys[c0]) && !string.Equals(k, actualKeys[c0], StringComparison.Ordinal)) { uniformSchema = false; break; } c0++; }
        }
        var nl = Environment.NewLine;

        // Parallel chunked serialization for large uniform watchlists (falls back cleanly if any chunk detects a schema divergence)
        if (uniformSchema && items.Count >= 512)
        {
            var chunks = Math.Min(Environment.ProcessorCount, 4);
            var chunkBufs = new char[]?[chunks];
            var chunkLens = new int[chunks];
            var allUniform = 1;
            var keyArr = actualKeys.ToArray();
            char[]? hdrBuf = null;
            try
            {
                Parallel.For(0, chunks, ch => SerializeWatchlistChunk(ch, chunks, items, keyArr, colCount, nl, chunkBufs, chunkLens, ref allUniform));
                if (allUniform == 1)
                {
                    hdrBuf = ArrayPool<char>.Shared.Rent(colCount * 24 + 16);
                    var hp = 0;
                    for (var c = 0; c < colCount; c++) { if (c > 0) WriteChar(ref hdrBuf, ref hp, ','); WriteCsvField(ref hdrBuf, ref hp, columns[c]); }
                    WriteSpan(ref hdrBuf, ref hp, nl);
                    var totalLen = hp; for (var ch = 0; ch < chunks; ch++) totalLen += chunkLens[ch];
                    return string.Create(totalLen, (hdrBuf, hp, chunkBufs, chunkLens), static (dst, st) =>
                    {
                        st.hdrBuf.AsSpan(0, st.hp).CopyTo(dst); var off = st.hp;
                        for (var ch = 0; ch < st.chunkBufs.Length; ch++) { var b = st.chunkBufs[ch]!; b.AsSpan(0, st.chunkLens[ch]).CopyTo(dst[off..]); off += st.chunkLens[ch]; }
                    });
                }
            }
            finally
            {
                if (hdrBuf is not null) ArrayPool<char>.Shared.Return(hdrBuf);
                for (var ch = 0; ch < chunks; ch++) if (chunkBufs[ch] is { } b) ArrayPool<char>.Shared.Return(b);
            }
            uniformSchema = false;
        }

        var buf = ArrayPool<char>.Shared.Rent(Math.Max(512, items.Count * colCount * 16));
        var pos = 0;
        try
        {
            // Optimistic single-pass when uniformSchema holds; falls back cleanly on any schema divergence
            var headerStart = pos;
            for (var c = 0; c < colCount; c++) { if (c > 0) WriteChar(ref buf, ref pos, ','); WriteCsvField(ref buf, ref pos, columns[c]); }
            WriteSpan(ref buf, ref pos, nl);

            if (uniformSchema)
            {
                var failedAt = -1;
                for (var r = 0; r < items.Count; r++)
                {
                    var row = items[r];
                    if (row.Count != colCount) { failedAt = r; break; }
                    var c = 0;
                    foreach (var kv in row)
                    {
                        if (!ReferenceEquals(kv.Key, actualKeys[c]) && !string.Equals(kv.Key, actualKeys[c], StringComparison.Ordinal)) { failedAt = r; break; }
                        if (c > 0) WriteChar(ref buf, ref pos, ',');
                        if (kv.Value is string sv) WriteCsvField(ref buf, ref pos, sv);
                        else if (kv.Value is not null) WriteCsvField(ref buf, ref pos, FormatCsvValue(kv.Value));
                        c++;
                    }
                    if (failedAt >= 0) break;
                    WriteSpan(ref buf, ref pos, nl);
                }
                if (failedAt < 0) return new string(buf, 0, pos);
                // Re-scan remaining rows for extra columns, then emit full heterogeneous CSV
                for (var r = failedAt; r < items.Count; r++)
                    foreach (var k in items[r].Keys)
                        if (!seen.TryGetValue(k, out var idx)) { seen[k] = columns.Count; columns.Add(k); actualKeys.Add(k); }
                        else if (idx == 0 && !string.Equals(actualKeys[0], k, StringComparison.Ordinal)) actualKeys[0] = k;
                pos = headerStart; colCount = columns.Count;
                for (var c = 0; c < colCount; c++) { if (c > 0) WriteChar(ref buf, ref pos, ','); WriteCsvField(ref buf, ref pos, columns[c]); }
                WriteSpan(ref buf, ref pos, nl);
            }
            else
            {
                for (var r = 1; r < items.Count; r++)
                    foreach (var k in items[r].Keys)
                        if (!seen.TryGetValue(k, out var idx)) { seen[k] = columns.Count; columns.Add(k); actualKeys.Add(k); }
                        else if (idx == 0 && !string.Equals(actualKeys[0], k, StringComparison.Ordinal)) actualKeys[0] = k;
                pos = headerStart; colCount = columns.Count;
                for (var c = 0; c < colCount; c++) { if (c > 0) WriteChar(ref buf, ref pos, ','); WriteCsvField(ref buf, ref pos, columns[c]); }
                WriteSpan(ref buf, ref pos, nl);
            }

            for (var r = 0; r < items.Count; r++)
            {
                var row = items[r];
                for (var c = 0; c < colCount; c++)
                {
                    if (c > 0) WriteChar(ref buf, ref pos, ',');
                    if (!row.TryGetValue(actualKeys[c], out var val) && !row.TryGetValue(columns[c], out val))
                        foreach (var (k, v) in row) if (k.Equals(columns[c], StringComparison.OrdinalIgnoreCase)) { val = v; break; }
                    if (val is string sv) WriteCsvField(ref buf, ref pos, sv);
                    else if (val is not null) WriteCsvField(ref buf, ref pos, FormatCsvValue(val));
                }
                WriteSpan(ref buf, ref pos, nl);
            }
            return new string(buf, 0, pos);
        }
        finally { ArrayPool<char>.Shared.Return(buf); }
    }

    private static string FormatCsvValue(object value) => value switch
    {
        DateTimeOffset dto => dto.UtcDateTime.ToString("O", CultureInfo.InvariantCulture),
        DateTime dt => dt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
        IFormattable fmt => fmt.ToString(null, CultureInfo.InvariantCulture) ?? "",
        _ => Convert.ToString(value, CultureInfo.InvariantCulture) ?? ""
    };

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Grow(ref char[] buf, int pos, int need)
    {
        var next = ArrayPool<char>.Shared.Rent(Math.Max(buf.Length * 2, pos + need + 1024));
        buf.AsSpan(0, pos).CopyTo(next); ArrayPool<char>.Shared.Return(buf); buf = next;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteChar(ref char[] buf, ref int pos, char c) { if (pos >= buf.Length) Grow(ref buf, pos, 1); buf[pos++] = c; }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteSpan(ref char[] buf, ref int pos, ReadOnlySpan<char> s) { if (pos + s.Length > buf.Length) Grow(ref buf, pos, s.Length); s.CopyTo(buf.AsSpan(pos)); pos += s.Length; }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteCsvField(ref char[] buf, ref int pos, string value)
    {
        var sp = value.AsSpan();
        if (sp.IndexOfAny(CsvSpecialChars) < 0) { WriteSpan(ref buf, ref pos, sp); return; }
        if (pos + sp.Length * 2 + 2 > buf.Length) Grow(ref buf, pos, sp.Length * 2 + 2);
        buf[pos++] = '"';
        for (var i = 0; i < sp.Length; i++) { var ch = sp[i]; if (ch == '"') buf[pos++] = '"'; buf[pos++] = ch; }
        buf[pos++] = '"';
    }

    public static JsonObject MergeExistingArmResource(JsonObject? existing, JsonObject desired, params string[] preservePropertyKeys)
    {
        var merged = (JsonObject)desired.DeepClone();
        if (existing is null) return merged;
        if (existing["etag"] is { } etag) merged["etag"] = etag.DeepClone();
        if (existing["properties"] is JsonObject ep && merged["properties"] is JsonObject dp)
            foreach (var k in preservePropertyKeys) if (!dp.ContainsKey(k) && ep[k] is { } pv) dp[k] = pv.DeepClone();
        return merged;
    }

    /// <summary>Carries over alert properties set in the portal when the rule being sent does not mention them. They sit inside alertDetailsOverride.</summary>
    internal static void KeepAlertDynamicProperties(JsonObject? existing, JsonObject payload)
    {
        if ((existing?["properties"] as JsonObject)?["alertDetailsOverride"] is not JsonObject live || live["alertDynamicProperties"] is not JsonArray { Count: > 0 } dynamic) return;
        if (payload["properties"] is not JsonObject props) return;
        if (props["alertDetailsOverride"] is not JsonObject ado) props["alertDetailsOverride"] = ado = [];
        if (!ado.ContainsKey("alertDynamicProperties")) ado["alertDynamicProperties"] = dynamic.DeepClone();
    }

    public static JsonObject BuildWatchlistItemPayload(Dictionary<string, object?> item) { var kvp = new JsonObject(); foreach (var (k, v) in item) kvp[k] = v is null ? null : JsonSerializer.SerializeToNode(v); return new JsonObject { ["properties"] = new JsonObject { ["itemsKeyValue"] = kvp } }; }

    public static JsonObject BuildAutomationRulePayload(AutomationRuleDefinition rule)
    {
        var conds = new JsonArray();
        foreach (var c in rule.Conditions)
        {
            if (!string.IsNullOrWhiteSpace(c.RawJson))
            {
                try
                {
                    if (JsonNode.Parse(c.RawJson) is JsonObject raw) { conds.Add(raw); continue; }
                    throw new InvalidOperationException($"Automation rule '{rule.DisplayName}' condition rawJson must be a JSON object.");
                }
                catch (JsonException ex)
                {
                    throw new InvalidOperationException($"Automation rule '{rule.DisplayName}' has invalid condition rawJson: {ex.Message}", ex);
                }
            }
            if (string.Equals(c.ConditionType, "PropertyArrayChanged", StringComparison.OrdinalIgnoreCase))
            {
                conds.Add(new JsonObject { ["conditionType"] = "PropertyArrayChanged", ["conditionProperties"] = new JsonObject { ["arrayType"] = c.PropertyName, ["changeType"] = string.IsNullOrWhiteSpace(c.ChangeType) ? "Added" : c.ChangeType } });
                continue;
            }
            var cp = new JsonObject { ["propertyName"] = c.PropertyName };
            if (!string.IsNullOrWhiteSpace(c.ChangeType)) cp["changeType"] = c.ChangeType;
            cp["operator"] = c.Operator; cp["propertyValues"] = DroverInternal.ToJsonArray(c.PropertyValues);
            conds.Add(new JsonObject { ["conditionType"] = string.IsNullOrWhiteSpace(c.ConditionType) ? "Property" : c.ConditionType, ["conditionProperties"] = cp });
        }
        var actions = new JsonArray();
        foreach (var a in rule.Actions.OrderBy(x => x.Order))
        {
            var ao = new JsonObject { ["order"] = a.Order, ["actionType"] = a.ActionType };
            if (a.ActionType.Equals("ModifyProperties", StringComparison.OrdinalIgnoreCase))
            {
                var cfg = new JsonObject();
                DroverInternal.SetIf(cfg, "severity", a.Severity); DroverInternal.SetIf(cfg, "status", a.Status); DroverInternal.SetIf(cfg, "classification", a.Classification); DroverInternal.SetIf(cfg, "classificationReason", a.ClassificationReason); DroverInternal.SetIf(cfg, "classificationComment", a.ClassificationComment);
                if (a.Labels.Count > 0) cfg["labels"] = new JsonArray(a.Labels.Select(l => (JsonNode)new JsonObject { ["labelName"] = l, ["labelType"] = "User" }).ToArray());
                if (!string.IsNullOrWhiteSpace(a.OwnerObjectId)) cfg["owner"] = new JsonObject { ["objectId"] = a.OwnerObjectId };
                ao["actionConfiguration"] = cfg;
            }
            else if (a.ActionType.Equals("RunPlaybook", StringComparison.OrdinalIgnoreCase)) { var cfg = new JsonObject { ["logicAppResourceId"] = a.LogicAppResourceId }; DroverInternal.SetIf(cfg, "tenantId", a.TenantId); ao["actionConfiguration"] = cfg; }
            else if (a.ActionType.Equals("AddIncidentTask", StringComparison.OrdinalIgnoreCase)) ao["actionConfiguration"] = new JsonObject { ["title"] = a.TaskTitle ?? "Automated Task", ["description"] = a.TaskDescription ?? "" };
            actions.Add(ao);
        }
        var logic = new JsonObject { ["isEnabled"] = rule.Enabled, ["triggersOn"] = rule.TriggersOn, ["triggersWhen"] = rule.TriggersWhen, ["conditions"] = conds };
        if (rule.ExpirationTimeUtc.HasValue) logic["expirationTimeUtc"] = rule.ExpirationTimeUtc.Value.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
        return new JsonObject { ["properties"] = new JsonObject { ["displayName"] = rule.DisplayName, ["order"] = rule.Order, ["triggeringLogic"] = logic, ["actions"] = actions } };
    }

    public static JsonObject BuildWorkbookPayload(WorkbookDefinition wb, SentinelWorkspaceTarget target)
    {
        var payload = new JsonObject { ["location"] = !string.IsNullOrWhiteSpace(wb.Location) ? wb.Location : (target.Location ?? "australiaeast"), ["kind"] = "shared", ["properties"] = new JsonObject { ["displayName"] = wb.DisplayName, ["serializedData"] = wb.SerializedData, ["version"] = string.IsNullOrWhiteSpace(wb.Version) ? "Notebook/1.0" : wb.Version, ["sourceId"] = target.WorkspaceResourcePath, ["category"] = string.IsNullOrWhiteSpace(wb.Category) ? "sentinel" : wb.Category } };
        DroverInternal.SetDictIf(payload, "tags", wb.Tags); return payload;
    }

    /// <summary>The usual spelling of a severity. A value it does not know is returned as it is, so validation can report it.</summary>
    public static string NormalizeSeverity(string? s)
    {
        if (s is "High" or "Medium" or "Low" or "Informational") return s;
        if (string.IsNullOrWhiteSpace(s)) return "Medium";
        var sp = s.AsSpan().Trim();
        return sp.Equals("High", StringComparison.OrdinalIgnoreCase) || sp.Equals("Critical", StringComparison.OrdinalIgnoreCase) ? "High"
            : sp.Equals("Medium", StringComparison.OrdinalIgnoreCase) || sp.Equals("Med", StringComparison.OrdinalIgnoreCase) ? "Medium"
            : sp.Equals("Low", StringComparison.OrdinalIgnoreCase) ? "Low"
            : sp.Equals("Informational", StringComparison.OrdinalIgnoreCase) || sp.Equals("Info", StringComparison.OrdinalIgnoreCase) ? "Informational" : sp.ToString();
    }

    /// <summary>For severities from other tools' rules, which use words Sentinel does not have.</summary>
    internal static string SeverityOrMedium(string? s) => NormalizeSeverity(s) is "High" or "Low" or "Informational" ? NormalizeSeverity(s) : "Medium";
}
