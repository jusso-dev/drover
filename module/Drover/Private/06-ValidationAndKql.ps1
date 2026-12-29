# Native PowerShell KQL dependency/static analyzer, ContentValidator, Upstream, Defender readiness, and ASIM linter

$script:DroverValidTactics = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'Reconnaissance', 'ResourceDevelopment', 'InitialAccess', 'Execution', 'Persistence',
    'PrivilegeEscalation', 'DefenseEvasion', 'CredentialAccess', 'Discovery', 'LateralMovement',
    'Collection', 'CommandAndControl', 'Exfiltration', 'Impact', 'PreAttack',
    'ImpairProcessControl', 'InhibitResponseFunction'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverRuleKinds = @('Scheduled', 'NRT', 'Fusion', 'ThreatIntelligence', 'MicrosoftSecurityIncidentCreation', 'MLBehaviorAnalytics')

$script:DroverValidSeverities = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'Informational', 'Low', 'Medium', 'High'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverValidTriggerOps = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'GreaterThan', 'LessThan', 'Equal', 'NotEqual'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverKqlKeywords = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'let', 'where', 'project', 'extend', 'summarize', 'join', 'union', 'lookup', 'order', 'sort',
    'top', 'take', 'limit', 'distinct', 'count', 'render', 'parse', 'mv-expand', 'mv-apply',
    'make-series', 'evaluate', 'invoke', 'as', 'by', 'on', 'kind', 'isfuzzy', 'withsource',
    'datatable', 'print', 'range', 'search', 'find', 'materialize', 'toscalar', 'externaldata',
    'in', 'has', 'contains', 'startswith', 'endswith', 'and', 'or', 'not', 'true', 'false',
    'ago', 'now', 'bin', 'iff', 'iif', 'case', 'tostring', 'toint', 'tolong', 'todatetime',
    'isempty', 'isnotempty', 'isnull', 'isnotnull', 'strcat', 'split', 'extract', 'extract_all',
    'set_difference', 'array_length', 'dcount', 'dcountif', 'countif', 'max', 'min', 'sum', 'avg', 'any', 'arg_max', 'arg_min',
    'make_set', 'make_list', 'percentile', 'datetime_diff', 'ingestion_time', 'startofday', 'strlen', 'dynamic'
), [StringComparer]::OrdinalIgnoreCase)

# Every function, aggregate and plugin KQL has built in, spelled as KQL spells them. A CLI test compares this with Microsoft's
# KQL parser and prints the new list when it changes. A call to anything else is a call to a function saved in the workspace.
$script:DroverKqlBuiltIns = [System.Collections.Generic.HashSet[string]]::new([string[]]((@(
    '__cast __geo_length_to_s2cell_level __geo_line_s2cell_covering_level __geo_line_validate __geo_polygon_s2cell_covering_level __geo_polygon_validate'
    '__hash_crc32 __hash_djb2 __hash_many_crc32 __hash_xxh64 __hll_normalize __invoke __ipv6_lookup_ranges __lz4_compress_dynamic_array_to_base64_string'
    'abs acos active_users_count activity_counts_metrics activity_engagement activity_metrics ago ai_chat_completion ai_chat_completion_prompt'
    'ai_embed_text ai_embeddings all any anyif arg_max arg_min argmax argmin around array_concat array_iff array_iif array_index_of array_length'
    'array_reverse array_rotate_left array_rotate_right array_shift_left array_shift_right array_slice array_sort_asc array_sort_desc array_split'
    'array_strcat array_sum arraylength asin assert atan atan2 autocluster avg avgif azure_digital_twins_query_request bag_has_key bag_keys bag_merge'
    'bag_pack bag_pack_columns bag_remove_keys bag_set_key bag_unpack bag_zip base64_decode_toarray base64_decode_toguid base64_decode_tostring'
    'base64_decodestring base64_encode_fromarray base64_encode_fromguid base64_encode_tostring base64_encodestring basket beta_cdf beta_inv beta_pdf bin'
    'bin_at bin_auto binary_all_and binary_all_or binary_all_xor binary_and binary_not binary_or binary_shift_left binary_shift_right binary_xor'
    'bitset_count_ones buildschema case ceiling cluster cnt coalesce column_ifexists column_names_of columnifexists convert_angle convert_energy'
    'convert_force convert_length convert_mass convert_speed convert_temperature convert_volume cos cosmosdb_sql_request cot count count_distinct'
    'count_distinctif countif countof covariance covarianceif covariancep covariancepif csharp current_cluster_endpoint current_cursor current_database'
    'current_node_id current_principal current_principal_details current_principal_is_member_of cursor_after cursor_before_or_at cursor_current database'
    'datepart datetime_add datetime_diff datetime_list_timezones datetime_local_to_utc datetime_part datetime_utc_to_local dax_request dayofmonth dayofweek'
    'dayofyear dcount dcount_hll dcount_intersect dcountif degrees diffpatterns dynamic_to_json endofday endofmonth endofweek endofyear entity_group erf'
    'erfc estimate_data_size estimate_rows_count execute_query execute_show_command exp exp10 exp2 extent_id extent_tags extentid external_datatable'
    'external_table extract extract_all extract_json extractall extractjson floor format_bytes format_datetime format_ipv4 format_ipv4_mask format_timespan'
    'funnel_sequence funnel_sequence_completion gamma geo_angle geo_azimuth geo_closest_point_on_line geo_closest_point_on_polygon geo_distance_2points'
    'geo_distance_point_to_line geo_distance_point_to_polygon geo_from_wkt geo_geohash_neighbors geo_geohash_to_central_point geo_geohash_to_polygon'
    'geo_h3cell_children geo_h3cell_level geo_h3cell_neighbors geo_h3cell_parent geo_h3cell_rings geo_h3cell_to_central_point geo_h3cell_to_polygon'
    'geo_info_from_ip_address geo_intersection_2lines geo_intersection_2polygons geo_intersection_line_with_polygon geo_intersects_2lines'
    'geo_intersects_2polygons geo_intersects_line_with_polygon geo_line_buffer geo_line_centroid geo_line_densify geo_line_interpolate_point'
    'geo_line_length geo_line_locate_point geo_line_lookup geo_line_simplify geo_line_to_s2cells geo_point_buffer geo_point_in_circle geo_point_in_polygon'
    'geo_point_to_geohash geo_point_to_h3cell geo_point_to_s2cell geo_polygon_area geo_polygon_buffer geo_polygon_centroid geo_polygon_densify'
    'geo_polygon_lookup geo_polygon_perimeter geo_polygon_simplify geo_polygon_to_h3cells geo_polygon_to_s2cells geo_s2cell_neighbors'
    'geo_s2cell_to_central_point geo_s2cell_to_polygon geo_simplify_polygons_array geo_union_lines_array geo_union_polygons_array getmonth gettype getyear'
    'graph gzip_compress_to_base64_string gzip_decompress_from_base64_string has_any_index has_any_ipv4 has_any_ipv4_prefix has_ipv4 has_ipv4_prefix hash'
    'hash_combine hash_many hash_md5 hash_sha1 hash_sha256 hash_xxhash64 hll hll_if hll_isvalid hll_merge hourofday http_request http_request_post identity'
    'identity_v3 iff iif indexof indexof_regex infer_storage_schema infer_storage_schema_with_suggestions ingestion_time inner_nodes ipv4_compare'
    'ipv4_is_in_any_range ipv4_is_in_range ipv4_is_match ipv4_is_private ipv4_lookup ipv4_netmask_suffix ipv4_range_to_cidr_list ipv6_compare'
    'ipv6_is_in_any_range ipv6_is_in_range ipv6_is_match ipv6_lookup isascii iscolumnexists isempty isfinite isinf isnan isnotempty isnotnull isnull isutf8'
    'jaccard_index labels log log10 log2 loggamma make_bag make_bag_if make_datetime make_dictionary make_list make_list_if make_list_with_nulls make_set'
    'make_set_if make_string make_timespan makelist makeset map materialized_view max max_of maxif merge_tdigest min min_of minif monthofyear mysql_request'
    'narrow new_activity_metrics new_guid next node_degree_in node_degree_out node_id not notempty notnull now pack pack_all pack_array pack_dictionary'
    'parse_command_line parse_csv parse_ipv4 parse_ipv4_mask parse_ipv6 parse_ipv6_mask parse_json parse_path parse_url parse_urlquery parse_user_agent'
    'parse_version parse_xml parsejson parseurl parseurlquery passthrough percentile percentile_tdigest percentiles percentiles_array'
    'percentiles_array_tdigest percentilesw percentilesw_array percentilew percentrank_tdigest pi pivot postgresql_request pow prev preview'
    'punycode_domain_from_string punycode_domain_to_string punycode_from_string punycode_to_string python r radians rand range rank_tdigest regex_quote'
    'repeat replace replace_regex replace_string replace_strings reverse rolling_percentile round row_cumsum row_id row_number row_rank row_rank_dense'
    'row_rank_min row_window_session rows_near rowstore_ordinal_range sequence_detect series_abs series_acos series_add series_asin series_atan'
    'series_ceiling series_cos series_cosine_similarity series_decompose series_decompose_anomalies series_decompose_forecast series_divide'
    'series_dot_product series_equals series_exp series_fft series_fill_backward series_fill_const series_fill_forward series_fill_linear series_fir'
    'series_fit_2lines series_fit_2lines_dynamic series_fit_line series_fit_line_dynamic series_fit_poly series_floor series_greater series_greater_equals'
    'series_ifft series_iir series_less series_less_equals series_log series_magnitude series_multiply series_not_equals series_outliers'
    'series_pearson_correlation series_periods_detect series_periods_validate series_pow series_product series_seasonal series_sign series_sin series_stats'
    'series_stats_dynamic series_subtract series_sum series_tan session_count set_difference set_equals set_has_element set_intersect set_union sign sin'
    'sliding_window_counts split sql_request sqrt startofday startofmonth startofweek startofyear stdev stdevif stdevp stored_query_result strcat'
    'strcat_array strcat_delim strcmp string_size strlen strrep substring sum sumif table take_any take_anyif tan tdigest tdigest_isvalid tdigest_merge'
    'to_utf8 tobool toboolean todatetime todecimal todouble todynamic toguid tohex toint tolong tolower toobject toreal tostring totime totimespan toupper'
    'translate treepath trim trim_end trim_start unicode_codepoints_from_string unicode_codepoints_to_string unixtime_microseconds_todatetime'
    'unixtime_milliseconds_todatetime unixtime_nanoseconds_todatetime unixtime_seconds_todatetime url_decode url_encode url_encode_component variance'
    'varianceif variancep variancepif week_of_year weekofyear welch_test zip zlib_compress_to_base64_string zlib_decompress_from_base64_string'
) -join ' ') -split ' '), [StringComparer]::Ordinal)

# Words KQL allows straight before a bracket that are not calls to a saved function
$script:DroverKqlCallWords = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'materialize', 'toscalar', 'table', 'database', 'cluster', 'workspace', 'app', 'resource', 'view', 'externaldata', 'datatable', 'range', 'print',
    '_GetWatchlist', '_GetWatchlistAlias', 'column_ifexists', 'find', 'search', 'evaluate', 'invoke', 'pack_all',
    'bool', 'boolean', 'date', 'datetime', 'decimal', 'double', 'dynamic', 'guid', 'int', 'long', 'real', 'string', 'time', 'timespan', 'typeof', 'uuid', 'uniqueid', 'array',
    'with', 'contains_cs', 'has_cs', 'hasprefix', 'hasprefix_cs', 'hassuffix', 'hassuffix_cs', 'startswith_cs', 'endswith_cs', 'regex', 'of', 'to', 'from', 'step'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverDefenderTables = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'AlertEvidence', 'AlertInfo', 'BehaviorEntities', 'BehaviorInfo', 'CloudAppEvents',
    'DeviceEvents', 'DeviceFileCertificateInfo', 'DeviceFileEvents', 'DeviceImageLoadEvents',
    'DeviceInfo', 'DeviceLogonEvents', 'DeviceNetworkEvents', 'DeviceNetworkInfo',
    'DeviceProcessEvents', 'DeviceRegistryEvents', 'DeviceTvmSoftwareInventory',
    'DeviceTvmSoftwareVulnerabilities', 'EmailAttachmentInfo', 'EmailEvents',
    'ExposureGraphEdges', 'ExposureGraphNodes',
    'EmailPostDeliveryEvents', 'EmailUrlInfo', 'IdentityDirectoryEvents',
    'IdentityLogonEvents', 'IdentityQueryEvents', 'UrlClickEvents'
), [StringComparer]::OrdinalIgnoreCase)

function Strip-DroverKqlCommentsAndStrings {
    param([string]$Kql)
    if ([string]::IsNullOrEmpty($Kql)) { return '' }
    $sb = [System.Text.StringBuilder]::new($Kql.Length)
    $i = 0; $n = $Kql.Length
    while ($i -lt $n) {
        $ch = $Kql[$i]
        # // line comment
        if ($ch -eq '/' -and $i + 1 -lt $n -and $Kql[$i + 1] -eq '/') {
            while ($i -lt $n -and $Kql[$i] -ne "`n") { $i++ }
            [void]$sb.Append(' ')
            continue
        }
        # verbatim string @'...' or @"..."
        if ($ch -eq '@' -and $i + 1 -lt $n -and ($Kql[$i + 1] -eq "'" -or $Kql[$i + 1] -eq '"')) {
            $q = $Kql[$i + 1]; $i += 2
            while ($i -lt $n) {
                if ($Kql[$i] -eq $q) {
                    if ($i + 1 -lt $n -and $Kql[$i + 1] -eq $q) { $i += 2; continue }
                    $i++; break
                }
                $i++
            }
            [void]$sb.Append("''")
            continue
        }
        # quoted string
        if ($ch -eq "'" -or $ch -eq '"') {
            $q = $ch; $i++
            while ($i -lt $n) {
                if ($Kql[$i] -eq '\') { $i += 2; continue }
                if ($Kql[$i] -eq $q) { $i++; break }
                $i++
            }
            [void]$sb.Append("''")
            continue
        }
        [void]$sb.Append($ch)
        $i++
    }
    return $sb.ToString()
}

# Tokens for the dependency scan: comments, strings, names, numbers, then any other single character
$script:DroverKqlTokenRegex = [Regex]::new(@'
(?<c>//[^\n]*)|(?<s>[hH]?(?:```[\s\S]*?```|@"(?:[^"]|"")*"|@'(?:[^']|'')*'|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'))|(?<i>[\p{L}_$]\w*)|(?<n>\d[\w.]*)|(?<o>\S)
'@.Trim(), [System.Text.RegularExpressions.RegexOptions]'Compiled, CultureInvariant')

function ConvertFrom-DroverKqlStringToken {
    param([string]$Token)
    $t = $Token
    if ($t.Length -gt 1 -and $t[0] -in 'h', 'H') { $t = $t.Substring(1) }
    if ($t.StartsWith('```')) { return $t.Substring(3, $t.Length - 6) }
    if ($t.StartsWith('@')) { $q = [string]$t[1]; return $t.Substring(2, $t.Length - 3).Replace($q + $q, $q) }
    return [Regex]::Replace($t.Substring(1, $t.Length - 2), '\\(.)', '$1')
}

function ConvertTo-DroverKqlTokens {
    <# Splits a query into tokens: V (text), K (kind: i name, q quoted name, s string, n number, o other) and M (index of the matching bracket). #>
    param([string]$Kql)
    $v = [System.Collections.Generic.List[string]]::new(); $k = [System.Collections.Generic.List[string]]::new()
    foreach ($m in $script:DroverKqlTokenRegex.Matches($Kql)) {
        if ($m.Groups['c'].Success) { continue }
        $v.Add($m.Value)
        $k.Add($(if ($m.Groups['i'].Success) { 'i' } elseif ($m.Groups['s'].Success) { 's' } elseif ($m.Groups['n'].Success) { 'n' } else { 'o' }))
        # ['My Table'] is a quoted name unless it indexes the value before it
        $n = $v.Count
        if ($m.Value -eq ']' -and $n -ge 3 -and $k[$n - 2] -eq 's' -and $v[$n - 3] -eq '[') {
            $before = if ($n -ge 4) { $n - 4 } else { -1 }
            if ($before -ge 0 -and ($k[$before] -in 'q', 's' -or $v[$before] -in ')', ']' -or ($k[$before] -eq 'i' -and $v[$before] -notin 'union', 'join', 'lookup', 'in', 'kind'))) { continue }
            $name = ConvertFrom-DroverKqlStringToken $v[$n - 2]
            $v.RemoveRange($n - 3, 3); $k.RemoveRange($n - 3, 3)
            $v.Add($name); $k.Add('q')
        }
    }
    $match = [int[]]::new($v.Count)
    $open = [System.Collections.Generic.Stack[int]]::new()
    for ($x = 0; $x -lt $v.Count; $x++) {
        $match[$x] = $x
        if ($k[$x] -ne 'o') { continue }
        if ($v[$x] -in '(', '[', '{') { $open.Push($x); $match[$x] = $v.Count }
        elseif ($v[$x] -in ')', ']', '}' -and $open.Count -gt 0) { $o = $open.Pop(); $match[$o] = $x; $match[$x] = $o }
    }
    return @{ V = $v.ToArray(); K = $k.ToArray(); M = $match }
}

function Split-DroverKqlRange {
    <# Splits tokens From..To (To excluded) on a separator outside brackets. Returns a flat list: start, end, start, end... #>
    param([hashtable]$S, [int]$From, [int]$To, [string]$On)
    $out = [System.Collections.Generic.List[int]]::new()
    $start = $From
    for ($x = $From; $x -lt $To; $x++) {
        if ($S.K[$x] -ne 'o') { continue }
        if ($S.V[$x] -eq $On) { $out.Add($start); $out.Add($x); $start = $x + 1 }
        elseif ($S.V[$x] -in '(', '[', '{') { $x = $S.M[$x] }
    }
    $out.Add($start); $out.Add($To)
    return , $out.ToArray()
}

function Get-DroverKqlBinding {
    <# The innermost let, parameter or 'as' name in scope, or $null. A let function's binding lists which parameters are tables. #>
    param([hashtable]$S, [string]$Name)
    for ($x = $S.Scopes.Count - 1; $x -ge 0; $x--) { if ($S.Scopes[$x].ContainsKey($Name)) { return $S.Scopes[$x][$Name] } }
    return $null
}

function Add-DroverKqlTable {
    param([hashtable]$S, [string]$Name, [bool]$Remote)
    if ([string]::IsNullOrWhiteSpace($Name)) { return }
    [void]$S.Tables.Add($Name.Trim())
    if (-not $Remote) { [void]$S.Local.Add($Name.Trim()) }
}

function Read-DroverKqlStatements {
    param([hashtable]$S, [int]$From, [int]$To)
    $S.Scopes.Add([System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal))
    $parts = Split-DroverKqlRange $S $From $To ';'
    for ($p = 0; $p -lt $parts.Count; $p += 2) {
        $a = $parts[$p]; $b = $parts[$p + 1]
        if ($a -ge $b) { continue }
        if ($S.K[$a] -eq 'i' -and $S.V[$a] -cin 'set', 'declare', 'alias', 'restrict' -and $a + 1 -lt $b -and $S.K[$a + 1] -eq 'i') { continue }
        if (-not ($S.V[$a] -ceq 'let' -and $S.K[$a] -eq 'i' -and $a + 2 -lt $b -and $S.V[$a + 2] -eq '=')) { Read-DroverKqlTabular $S $a $b; continue }

        $name = $S.V[$a + 1]; $a += 3
        $binding = @{ Params = @() }
        $f = if ($a -lt $b -and $S.V[$a] -ceq 'view') { $a + 1 } else { $a }
        $body = if ($f -lt $b -and $S.V[$f] -eq '(') { $S.M[$f] + 1 } else { $b }
        if ($body -lt $b -and $S.V[$body] -eq '{') {
            $scope = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
            $params = Split-DroverKqlRange $S ($f + 1) ($body - 1) ','
            $binding.Params = @(for ($q = 0; $q -lt $params.Count; $q += 2) {
                $pa = $params[$q]
                if ($pa -ge $params[$q + 1]) { continue }
                $scope[$S.V[$pa]] = @{ Params = @() }
                @{ Name = $S.V[$pa]; Tabular = ($pa + 2 -lt $params[$q + 1] -and $S.V[$pa + 1] -eq ':' -and $S.V[$pa + 2] -eq '(') }
            })
            $S.Scopes.Add($scope)
            Read-DroverKqlStatements $S ($body + 1) ([Math]::Min($S.M[$body], $b))
            $S.Scopes.RemoveAt($S.Scopes.Count - 1)
        }
        else { Read-DroverKqlTabular $S $a $b }
        $S.Scopes[$S.Scopes.Count - 1][$name] = $binding
    }
    $S.Scopes.RemoveAt($S.Scopes.Count - 1)
}

function Read-DroverKqlTabular {
    <# A whole pipeline: a source followed by operators. Also accepts a scalar expression, which simply has no source table. #>
    param([hashtable]$S, [int]$From, [int]$To, [switch]$OperatorsOnly)
    if ($From -ge $To) { return }
    $parts = Split-DroverKqlRange $S $From $To '|'
    # '| as n' names the rest of this pipeline only
    $S.Scopes.Add([System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal))
    for ($p = 0; $p -lt $parts.Count; $p += 2) {
        if ($p -eq 0 -and -not $OperatorsOnly) { Read-DroverKqlSource $S $parts[0] $parts[1] } else { Read-DroverKqlOperator $S $parts[$p] $parts[$p + 1] }
    }
    $S.Scopes.RemoveAt($S.Scopes.Count - 1)
}

function Read-DroverKqlSource {
    param([hashtable]$S, [int]$From, [int]$To, [switch]$Wildcards)
    if ($From -ge $To) { return }
    $v = $S.V; $first = $v[$From]; $kind = $S.K[$From]
    if ($first -eq '(' -and $S.M[$From] -eq $To - 1) { Read-DroverKqlTabular $S ($From + 1) ($To - 1); return }
    if ($Wildcards -and $first -eq '*' -and $To - $From -eq 1) { Add-DroverKqlTable $S '*' $false; return }
    if ($kind -notin 'i', 'q') { Read-DroverKqlScalar $S $From $To; return }
    if ($To - $From -eq 1) {
        if ($kind -eq 'q' -or ($first -notin 'true', 'false', 'null' -and $null -eq (Get-DroverKqlBinding $S $first))) { Add-DroverKqlTable $S $first $false }
        return
    }
    if ($kind -eq 'i' -and $first -cin 'union', 'find', 'search', 'print', 'range') { Read-DroverKqlOperator $S $From $To; return }

    # workspace('x').Table, cluster('x').database('y').table('Table'): follow the path to its last part
    $at = $From; $remote = $false
    while ($at + 1 -lt $To -and $v[$at] -in 'workspace', 'database', 'cluster', 'app', 'resource' -and $v[$at + 1] -eq '(' -and $S.M[$at + 1] + 1 -lt $To -and $v[$S.M[$at + 1] + 1] -eq '.') { $at = $S.M[$at + 1] + 2; $remote = $true }
    if ($at -ge $To) { return }
    $last = -join $v[$at..($To - 1)]
    if ($S.K[$at] -in 'i', 'q' -and (($remote -and $at -eq $To - 1) -or ($Wildcards -and $last -match '^\w+\*$'))) { Add-DroverKqlTable $S $last $remote; return }
    if ($v[$at] -ieq 'table' -and $v[$at + 1] -eq '(' -and $S.M[$at + 1] -eq $To - 1 -and $S.K[$at + 2] -eq 's' -and ($remote -or $null -eq (Get-DroverKqlBinding $S 'table'))) {
        Add-DroverKqlTable $S (ConvertFrom-DroverKqlStringToken $v[$at + 2]) $remote
        return
    }
    if ($remote -and $at + 1 -lt $To -and $v[$at + 1] -eq '(') { [void]$S.Functions.Add($v[$at]); $at++ }
    Read-DroverKqlScalar $S $at $To
}

function Skip-DroverKqlOptions {
    <# Steps over kind=x, withsource=x, hint.strategy=x #>
    param([hashtable]$S, [int]$From, [int]$To)
    $x = $From
    while ($x + 2 -lt $To -and $S.K[$x] -eq 'i') {
        if ($S.V[$x + 1] -eq '=') { $x += 3 }
        elseif ($S.V[$x + 1] -eq '.' -and $x + 4 -lt $To -and $S.V[$x + 3] -eq '=') { $x += 5 }
        else { break }
    }
    return $x
}

function Read-DroverKqlOperator {
    <# One operator, From pointing at its name #>
    param([hashtable]$S, [int]$From, [int]$To)
    if ($From -ge $To) { return }
    $v = $S.V; $op = $v[$From]; $a = $From + 1
    if ($a + 1 -lt $To -and $v[$a] -eq '-' -and $S.K[$a + 1] -eq 'i') { $op = "$op-$($v[$a + 1])"; $a += 2 }
    switch -CaseSensitive ($op) {
        { $_ -cin 'join', 'lookup' } {
            $a = Skip-DroverKqlOptions $S $a $To
            $on = $a
            while ($on -lt $To -and -not ($S.K[$on] -eq 'i' -and $v[$on] -ceq 'on')) { if ($S.K[$on] -eq 'o' -and $v[$on] -in '(', '[', '{') { $on = $S.M[$on] }; $on++ }
            $on = [Math]::Min($on, $To)
            Read-DroverKqlTabular $S $a $on
            Read-DroverKqlScalar $S $on $To
            return
        }
        'union' {
            $a = Skip-DroverKqlOptions $S $a $To
            $list = Split-DroverKqlRange $S $a $To ','
            for ($x = 0; $x -lt $list.Count; $x += 2) { Read-DroverKqlSource $S $list[$x] $list[$x + 1] -Wildcards }
            return
        }
        { $_ -cin 'find', 'search' } {
            $a = Skip-DroverKqlOptions $S $a $To
            if ($a + 1 -lt $To -and $v[$a] -ceq 'in' -and $v[$a + 1] -eq '(') {
                $end = [Math]::Min($S.M[$a + 1], $To)
                $list = Split-DroverKqlRange $S ($a + 2) $end ','
                for ($x = 0; $x -lt $list.Count; $x += 2) { Read-DroverKqlSource $S $list[$x] $list[$x + 1] -Wildcards }
                $a = $end + 1
            }
            Read-DroverKqlScalar $S $a $To
            return
        }
        'as' {
            $a = Skip-DroverKqlOptions $S $a $To
            if ($a -lt $To) { $S.Scopes[$S.Scopes.Count - 1][$v[$a]] = @{ Params = @() } }
            return
        }
        'invoke' { Read-DroverKqlScalar $S $a $To -PipedArgument; return }
        'evaluate' {
            # The plugin's own name is not a workspace function
            $a = Skip-DroverKqlOptions $S $a $To
            if ($a + 1 -lt $To -and $v[$a] -in 'ipv4_lookup', 'ipv6_lookup' -and $v[$a + 1] -eq '(') {
                # Their first argument is the table to look up in
                $list = Split-DroverKqlRange $S ($a + 2) ([Math]::Min($S.M[$a + 1], $To)) ','
                Read-DroverKqlTabular $S $list[0] $list[1]
                $a = $list[1]
            }
            Read-DroverKqlScalar $S ($a + 1) $To
            return
        }
        'make-graph' {
            # ... with Nodes on Id, (MoreNodes | where X) on Id
            while ($a -lt $To -and -not ($S.K[$a] -eq 'i' -and $v[$a] -ceq 'with')) { if ($S.K[$a] -eq 'o' -and $v[$a] -in '(', '[', '{') { $a = $S.M[$a] }; $a++ }
            if ($a -ge $To) { return }
            $list = Split-DroverKqlRange $S ($a + 1) $To ','
            for ($x = 0; $x -lt $list.Count; $x += 2) {
                $on = $list[$x]
                while ($on -lt $list[$x + 1] -and -not ($S.K[$on] -eq 'i' -and $v[$on] -ceq 'on')) { if ($S.K[$on] -eq 'o' -and $v[$on] -in '(', '[', '{') { $on = $S.M[$on] }; $on++ }
                Read-DroverKqlTabular $S $list[$x] ([Math]::Min($on, $list[$x + 1]))
            }
            return
        }
        { $_ -cin 'fork', 'facet', 'partition', 'mv-apply' } {
            # Their bracketed parts hold operators applied to the rows already in hand
            for ($x = $a; $x -lt $To; $x++) {
                if ($S.K[$x] -ne 'o' -or $v[$x] -notin '(', '{') { continue }
                $end = [Math]::Min($S.M[$x], $To)
                $isBody = $op -ceq 'fork' -or ($op -ceq 'partition' -and $end -eq $To - 1) -or ($op -ceq 'facet' -and $v[$x - 1] -ceq 'with') -or ($op -ceq 'mv-apply' -and $v[$x - 1] -ceq 'on')
                if (-not $isBody) { Read-DroverKqlScalar $S ($x + 1) $end }
                elseif ($v[$x] -eq '{') { Read-DroverKqlStatements $S ($x + 1) $end }
                else { Read-DroverKqlTabular $S ($x + 1) $end -OperatorsOnly }
                $x = $end
            }
            return
        }
        default { Read-DroverKqlScalar $S $a $To }
    }
}

function Read-DroverKqlScalar {
    <# Finds the calls and nested queries inside an expression. Bare names here are columns or variables, never tables. #>
    param([hashtable]$S, [int]$From, [int]$To, [switch]$PipedArgument)
    $v = $S.V; $k = $S.K
    for ($x = $From; $x -lt $To; $x++) {
        if ($k[$x] -ne 'o' -or $v[$x] -ne '(') { continue }
        $end = [Math]::Min($S.M[$x], $To)
        $before = $x - 1
        if ($before -ge $From -and $v[$before] -eq '~') { $before-- }
        $name = if ($before -ge $From -and $k[$before] -eq 'i') { $v[$before] } else { '' }

        if ($name -eq '' -or $name -cin 'in', 'has_any', 'has_all', 'and', 'or', 'by', 'on', 'between', 'has', 'contains') {
            $list = Split-DroverKqlRange $S ($x + 1) $end ','
            $pipe = Split-DroverKqlRange $S ($x + 1) $end '|'
            # 'x in (T)' reads T, 'x in (a, b)' is a list of values
            if ($pipe.Count -gt 2 -or ($name -ceq 'in' -and $list.Count -eq 2)) { Read-DroverKqlTabular $S ($x + 1) $end; $x = $end }
            continue
        }

        if ($name -ieq '_GetWatchlist') {
            if ($x + 1 -lt $end -and $k[$x + 1] -eq 's') { $alias = ConvertFrom-DroverKqlStringToken $v[$x + 1]; if (-not [string]::IsNullOrWhiteSpace($alias)) { [void]$S.Watchlists.Add($alias) } }
            $x = $end
            continue
        }
        if ($name -cin 'materialize', 'toscalar', 'totable') { Read-DroverKqlTabular $S ($x + 1) $end; $x = $end; continue }

        $binding = Get-DroverKqlBinding $S $name
        if ($null -eq $binding) {
            if (-not $script:DroverKqlKeywords.Contains($name) -and -not $script:DroverKqlBuiltIns.Contains($name) -and -not $script:DroverKqlCallWords.Contains($name)) { [void]$S.Functions.Add($name); [void]$S.LocalFunctions.Add($name) }
            continue
        }
        $list = Split-DroverKqlRange $S ($x + 1) $end ','
        for ($n = 0; $n -lt $list.Count; $n += 2) {
            $a = $list[$n]; $b = $list[$n + 1]
            if ($a -ge $b) { continue }
            $target = $null
            if ($a + 1 -lt $b -and $k[$a] -eq 'i' -and $v[$a + 1] -eq '=' -and ($a + 2 -ge $b -or $v[$a + 2] -notin '=', '~')) { $target = $binding.Params | Where-Object { $_.Name -ceq $v[$a] } | Select-Object -First 1 -Wait; $a += 2 }
            else {
                # T | invoke f(a) passes T as the first parameter
                $pos = $n / 2 + $(if ($PipedArgument) { 1 } else { 0 })
                if ($pos -lt @($binding.Params).Count) { $target = @($binding.Params)[$pos] }
            }
            if ($target -and $target.Tabular) { Read-DroverKqlTabular $S $a $b } else { Read-DroverKqlScalar $S $a $b }
        }
        $x = $end
    }
}

function Get-DroverKqlDependencies {
    <#
    The tables, functions and watchlists a query reads, wherever they appear: sources, joins, unions, let functions and
    subqueries. Follows KQL scoping, so a name declared by let, a function parameter or '| as' is not reported as a table.
    Tables keeps a union wildcard as written (Security*). RemoteOnlyTables and RemoteOnlyFunctions
    are used only from another workspace or cluster, so this workspace cannot be missing them.
    #>
    param([string]$Kql)
    $new = { , [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase) }
    $s = @{ Tables = (& $new); Local = (& $new); Functions = (& $new); LocalFunctions = (& $new); Watchlists = (& $new); Scopes = [System.Collections.Generic.List[object]]::new() }
    if (-not [string]::IsNullOrWhiteSpace($Kql)) {
        $s += ConvertTo-DroverKqlTokens $Kql
        Read-DroverKqlStatements $s 0 $s.V.Count
    }
    [PSCustomObject]@{
        Tables              = @($s.Tables | Sort-Object)
        Functions           = @($s.Functions | Sort-Object)
        Watchlists          = @($s.Watchlists | Sort-Object)
        RemoteOnlyTables    = @($s.Tables | Where-Object { -not $s.Local.Contains($_) } | Sort-Object)
        RemoteOnlyFunctions = @($s.Functions | Where-Object { -not $s.LocalFunctions.Contains($_) } | Sort-Object)
    }
}

function Get-DroverSchemaTableNames {
    <# Table names in a schema export: a list of { Name, Columns }, or the { TableName: { Column: type } } map older versions wrote. #>
    param([object]$SchemaCache)
    $tables = $SchemaCache.Tables
    if ($tables -is [System.Collections.IDictionary]) { return @($tables.Keys | ForEach-Object { [string]$_ }) }
    if ($tables -is [System.Management.Automation.PSCustomObject]) { return @($tables.PSObject.Properties.Name) }
    return @($tables | ForEach-Object { [string](Get-DroverDictValue $_ @('Name') '') } | Where-Object { $_ })
}

function Get-DroverSchemaColumnNames {
    param([object]$SchemaCache, [string]$Table)
    $tables = $SchemaCache.Tables
    $columns = if ($tables -is [System.Collections.IDictionary] -or $tables -is [System.Management.Automation.PSCustomObject]) { Get-DroverDictValue $tables @($Table) }
               else { Get-DroverDictValue (@($tables | Where-Object { [string](Get-DroverDictValue $_ @('Name') '') -ieq $Table })[0]) @('Columns') }
    if ($null -eq $columns) { return @() }
    if ($columns -is [System.Collections.IDictionary]) { return @($columns.Keys | ForEach-Object { [string]$_ }) }
    if ($columns -is [System.Management.Automation.PSCustomObject]) { return @($columns.PSObject.Properties.Name) }
    return @($columns | ForEach-Object { if ($_ -is [string]) { $_ } else { [string](Get-DroverDictValue $_ @('Name') '') } } | Where-Object { $_ })
}

function Find-DroverColumnCaseMismatch {
    <#
    Names that differ only in case from a column of a table the query reads. KQL is case-sensitive, so the query fails.
    Skips a name the query defines itself, and queries whose columns cannot be told from the text (parse, evaluate, externaldata).
    #>
    param([string]$Query, [object]$SchemaCache, [string[]]$Tables)
    $columns = @{}
    foreach ($t in $Tables) { foreach ($c in (Get-DroverSchemaColumnNames $SchemaCache $t)) { $key = $c.ToLowerInvariant(); if (-not $columns.ContainsKey($key)) { $columns[$key] = @{ Table = $t; Names = [System.Collections.Generic.List[string]]::new() } }; if (-not $columns[$key].Names.Contains($c)) { $columns[$key].Names.Add($c) } } }
    if ($columns.Count -eq 0) { return @() }
    $s = ConvertTo-DroverKqlTokens $Query
    $defined = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $candidates = [ordered]@{}
    for ($x = 0; $x -lt $s.V.Count; $x++) {
        if ($s.K[$x] -ne 'i') { continue }
        $name = $s.V[$x]
        $next = if ($x + 1 -lt $s.V.Count) { $s.V[$x + 1] } else { '' }
        $after = if ($x + 2 -lt $s.V.Count) { $s.V[$x + 2] } else { '' }
        $prev = if ($x -gt 0) { $s.V[$x - 1] } else { '|' }
        if ($prev -eq '|' -and $name -cin 'parse', 'evaluate', 'invoke', 'scan') { return @() }
        if ($name -cin 'externaldata', 'withsource') { return @() }
        # name = value, name: type, and names that follow let or as
        if (($next -eq '=' -and $after -notin '=', '~') -or $next -eq ':' -or $prev -cin 'let', 'as') { [void]$defined.Add($name); continue }
        if ($prev -in '.', '|', '-', ';' -or $next -eq '(' -or $script:DroverKqlKeywords.Contains($name)) { continue }
        if ($name -cin 'asc', 'desc', 'nulls', 'first', 'last', 'from', 'to', 'step', 'with', 'of', 'default', 'typeof', 'between', 'matches', 'regex') { continue }
        $known = $columns[$name.ToLowerInvariant()]
        if ($null -ne $known -and -not $known.Names.Contains($name) -and -not $candidates.Contains($name)) { $candidates[$name] = [PSCustomObject]@{ Name = $name; Column = $known.Names[0]; Table = $known.Table } }
    }
    return @($candidates.Values | Where-Object { -not $defined.Contains($_.Name) })
}

function Import-DroverSchemaFile {
    param([Parameter(Mandatory)][string]$Path)
    $full = Resolve-DroverPath $Path
    try { $schema = ConvertFrom-DroverJson ([System.IO.File]::ReadAllText($full)) }
    catch [System.IO.IOException] { throw }
    catch { throw (Protect-DroverLogText "Invalid workspace schema JSON '$full': $($_.Exception.Message)") }
    # Without tables every check would be skipped and the content would look fine
    $tables = if ($schema -is [System.Collections.IDictionary]) { Get-DroverDictValue $schema @('Tables') } else { $null }
    $loaded = [PSCustomObject]@{ Tables = $tables }
    if ($null -eq $tables -or @(Get-DroverSchemaTableNames $loaded).Count -eq 0) {
        throw (Protect-DroverLogText "Workspace schema file '$full' lists no tables. Create it with Export-DroverSchema or 'drover schema export'.")
    }
    return $loaded
}

function Resolve-DroverLocalTables {
    <#
    Which of a query's tables this workspace has. Skips tables read only from another workspace, workspace functions called by
    bare name and the built-in ASIM parsers, and expands a union wildcard (Security*) to the tables it matches.
    Without a table list nothing is Missing and wildcards are left out.
    #>
    param([object]$Dependencies, [object]$Known, [object]$Functions)
    $present = [System.Collections.Generic.List[string]]::new(); $missing = [System.Collections.Generic.List[string]]::new()
    foreach ($t in $Dependencies.Tables) {
        if ($Dependencies.RemoteOnlyTables -contains $t -or $t -like '_ASim_*' -or $t -like '_Im_*' -or ($null -ne $Functions -and $Functions -contains $t)) { continue }
        if ($t.EndsWith('*')) {
            if ($null -eq $Known) { continue }
            $prefix = $t.Substring(0, $t.Length - 1)
            $matched = @($Known | Where-Object { $_.StartsWith($prefix, [StringComparison]::Ordinal) })
            if ($matched.Count -eq 0) { $missing.Add($t) } else { foreach ($m in $matched) { if (-not $present.Contains($m)) { $present.Add($m) } } }
        }
        elseif ($null -ne $Known -and $Known -notcontains $t) { $missing.Add($t) }
        elseif (-not $present.Contains($t)) { $present.Add($t) }
    }
    return [PSCustomObject]@{ Present = $present.ToArray(); Missing = $missing.ToArray() }
}

function New-DroverValidationReport {
    $issues = [System.Collections.Generic.List[object]]::new()
    $rep = [PSCustomObject]@{
        PSTypeName = 'Drover.ValidationReport'
        Issues     = $issues
    }
    $rep | Add-Member -MemberType ScriptProperty -Name ErrorCount -Value { (@($this.Issues | Where-Object { $_.Severity -eq 'Error' })).Count }
    $rep | Add-Member -MemberType ScriptProperty -Name WarningCount -Value { (@($this.Issues | Where-Object { $_.Severity -eq 'Warning' })).Count }
    $rep | Add-Member -MemberType ScriptProperty -Name IsValid -Value { $this.ErrorCount -eq 0 }
    return $rep
}

function Add-DroverValidationIssue {
    param(
        [PSCustomObject]$Report,
        [ValidateSet('Info', 'Warning', 'Error')][string]$Severity,
        [string]$Code,
        [string]$ResourceType,
        [string]$ResourceName,
        [string]$Message,
        [string]$SourcePath = $null
    )
    $Report.Issues.Add([PSCustomObject]@{
        PSTypeName   = 'Drover.ValidationIssue'
        Severity     = $Severity
        Code         = $Code
        ResourceType = $ResourceType
        ResourceName = $ResourceName
        Message      = $Message
        SourcePath   = $SourcePath
    })
}

function Get-DroverKqlRegexLiterals {
    <# Finds literal regex patterns used by 'matches regex', extract(), extract_all() and replace_regex(), decoded from KQL string syntax. #>
    param([string]$Kql)
    $found = [System.Collections.Generic.List[object]]::new()
    if ([string]::IsNullOrEmpty($Kql)) { return , $found.ToArray() }
    $literal = '[hH]?(?:@''(?<vs>(?:''''|[^''])*)''|@"(?<vd>(?:""|[^"])*)"|''(?<ss>(?:\\.|[^''\\])*)''|"(?<sd>(?:\\.|[^"\\])*)")'
    $opts = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Singleline'
    $decode = {
        param($m)
        if ($m.Groups['vs'].Success) { return $m.Groups['vs'].Value.Replace("''", "'") }
        if ($m.Groups['vd'].Success) { return $m.Groups['vd'].Value.Replace('""', '"') }
        $raw = if ($m.Groups['ss'].Success) { $m.Groups['ss'].Value } else { $m.Groups['sd'].Value }
        return [Regex]::Replace($raw, '\\([\\''"])', '$1')
    }
    foreach ($m in [Regex]::Matches($Kql, "\bmatches\s+regex\s*$literal", $opts)) {
        $found.Add([PSCustomObject]@{ Function = $null; Pattern = (& $decode $m) })
    }
    foreach ($m in [Regex]::Matches($Kql, "\b(?<fn>extract|extract_all)\s*\(\s*$literal", $opts)) {
        $found.Add([PSCustomObject]@{ Function = $m.Groups['fn'].Value; Pattern = (& $decode $m) })
    }
    # replace_regex takes its pattern second, so step over a first argument that may hold nested calls or strings
    $stepRx = [Regex]::new("\G(?:$literal|.)", $opts)
    $secondRx = [Regex]::new("\G\s*$literal", $opts)
    foreach ($m in [Regex]::Matches($Kql, '\breplace_regex\s*\(', $opts)) {
        $depth = 0
        $i = $m.Index + $m.Length
        while ($i -lt $Kql.Length) {
            $step = $stepRx.Match($Kql, $i)
            if ($step.Value -eq ',' -and $depth -eq 0) {
                $second = $secondRx.Match($Kql, $i + 1)
                if ($second.Success) { $found.Add([PSCustomObject]@{ Function = 'replace_regex'; Pattern = (& $decode $second) }) }
                break
            }
            if ($step.Value -in '(', '[', '{') { $depth++ }
            elseif ($step.Value -in ')', ']', '}') { if ($depth -eq 0) { break }; $depth-- }
            $i += $step.Length
        }
    }
    return , $found.ToArray()
}

function Test-DroverKqlStatic {
    param(
        [string]$Query,
        [string]$ResourceType,
        [string]$ResourceName,
        [string]$SourcePath,
        [PSCustomObject]$Report,
        [object]$SchemaCache = $null,
        [object[]]$EntityMappings = @(),
        [string]$FunctionParameters = ''
    )

    $clean = Strip-DroverKqlCommentsAndStrings $Query
    # Codes match the CLI: 002 unclosed parenthesis, 003 unclosed bracket, 005 any other syntax error
    $tokens = ConvertTo-DroverKqlTokens $Query
    $open = [System.Collections.Generic.Stack[string]]::new()
    $pairs = @{ ')' = '('; ']' = '['; '}' = '{' }
    for ($i = 0; $i -lt $tokens.V.Count; $i++) {
        if ($tokens.K[$i] -ne 'o') { continue }
        $ch = $tokens.V[$i]
        if ($ch -eq '"' -or $ch -eq "'") { Add-DroverValidationIssue $Report 'Error' 'DR-KQL-005' $ResourceType $ResourceName "Unterminated string in KQL query (missing closing $ch)." $SourcePath; return }
        if ($ch -in '(', '[', '{') { $open.Push($ch) }
        elseif ($pairs.ContainsKey($ch)) {
            if ($open.Count -gt 0 -and $open.Peek() -eq $pairs[$ch]) { [void]$open.Pop() }
            elseif ($open.Count -eq 0) { Add-DroverValidationIssue $Report 'Error' 'DR-KQL-005' $ResourceType $ResourceName "Unbalanced '$ch' in KQL query." $SourcePath; return }
            else { break }
        }
    }
    if ($open.Count -gt 0) {
        $unclosed = $open.Peek()
        $code = switch ($unclosed) { '(' { 'DR-KQL-002' } '[' { 'DR-KQL-003' } default { 'DR-KQL-005' } }
        Add-DroverValidationIssue $Report 'Error' $code $ResourceType $ResourceName "Unbalanced '$unclosed' in KQL query: it is never closed." $SourcePath
    }
    if ($clean -match '(?i)\bsearch\s+\*') {
        Add-DroverValidationIssue $Report 'Warning' 'DR-KQL-004' $ResourceType $ResourceName "Query uses 'search *', which scans all workspace tables and hurts performance." $SourcePath
    }
    # RE2 incompatibility check (lookaround / backreferences inside matches regex), ignoring // comments outside strings
    $ncSb = [System.Text.StringBuilder]::new($Query.Length)
    $qi = 0; $qn = $Query.Length
    while ($qi -lt $qn) {
        $qc = $Query[$qi]
        if ($qc -eq '/' -and $qi + 1 -lt $qn -and $Query[$qi + 1] -eq '/') {
            while ($qi -lt $qn -and $Query[$qi] -ne "`n") { $qi++ }
            continue
        }
        if ($qc -eq '@' -and $qi + 1 -lt $qn -and ($Query[$qi + 1] -eq "'" -or $Query[$qi + 1] -eq '"')) {
            $qq = $Query[$qi + 1]; [void]$ncSb.Append($qc); [void]$ncSb.Append($qq); $qi += 2
            while ($qi -lt $qn) {
                [void]$ncSb.Append($Query[$qi])
                if ($Query[$qi] -eq $qq) {
                    if ($qi + 1 -lt $qn -and $Query[$qi + 1] -eq $qq) { [void]$ncSb.Append($Query[$qi + 1]); $qi += 2; continue }
                    $qi++; break
                }
                $qi++
            }
            continue
        }
        if ($qc -eq "'" -or $qc -eq '"') {
            $qq = $qc; [void]$ncSb.Append($qq); $qi++
            while ($qi -lt $qn) {
                if ($Query[$qi] -eq '\' -and $qi + 1 -lt $qn) { [void]$ncSb.Append($Query[$qi]); [void]$ncSb.Append($Query[$qi + 1]); $qi += 2; continue }
                [void]$ncSb.Append($Query[$qi])
                if ($Query[$qi] -eq $qq) { $qi++; break }
                $qi++
            }
            continue
        }
        [void]$ncSb.Append($qc); $qi++
    }
    $noComments = $ncSb.ToString()
    foreach ($rxUse in (Get-DroverKqlRegexLiterals $noComments)) {
        $reErr = Test-DroverRe2Incompatibility $rxUse.Pattern
        if ($reErr) {
            $what = if ($rxUse.Function) { "KQL '$($rxUse.Function)()' regex '$($rxUse.Pattern)' is incompatible with RE2" } else { "Regex '$($rxUse.Pattern)' is incompatible with KQL RE2" }
            Add-DroverValidationIssue $Report 'Error' 'DR-KQL-008' $ResourceType $ResourceName "${what}: $reErr." $SourcePath
        }
    }

    if ($SchemaCache -and $SchemaCache.Tables) {
        $deps = Get-DroverKqlDependencies $Query
        $tblKeys = @(Get-DroverSchemaTableNames $SchemaCache)
        $local = Resolve-DroverLocalTables $deps $tblKeys
        foreach ($bad in (Find-DroverColumnCaseMismatch $Query $SchemaCache $local.Present)) {
            Add-DroverValidationIssue $Report 'Error' 'DR-KQL-006' $ResourceType $ResourceName "The name '$($bad.Name)' does not refer to any known column. Did you mean '$($bad.Column)' ($($bad.Table))?" $SourcePath
        }
        # A function can take a table as a parameter
        $given = @([regex]::Matches($FunctionParameters, '(?:^|,)\s*(\w+)\s*:') | ForEach-Object { $_.Groups[1].Value })
        foreach ($tbl in @($local.Missing | Where-Object { $given -cnotcontains $_ })) {
            Add-DroverValidationIssue $Report 'Error' 'DR-KQL-006' $ResourceType $ResourceName "Table '$tbl' not found in workspace schema cache." $SourcePath
        }
    }
}

# Known identifiers per entity type; an empty list means the type is valid but its identifiers are not checked
$script:DroverEntityIdentifiers = @{
    Account          = @('FullName', 'Name', 'UPNSuffix', 'Sid', 'AadUserId', 'AadTenantId', 'PUID', 'ObjectGuid', 'DisplayName', 'NTDomain', 'DnsDomain', 'IsDomainJoined')
    Host             = @('FullName', 'HostName', 'NetBiosName', 'NTDomain', 'DnsDomain', 'AzureID', 'OMSAgentID', 'OSFamily', 'OSVersion', 'IsDomainJoined')
    IP               = @('Address')
    Malware          = @('Name', 'Category')
    File             = @('Name', 'Directory')
    Process          = @('ProcessId', 'CommandLine', 'ElevationToken', 'CreationTimeUtc')
    CloudApplication = @('AppId', 'Name', 'InstanceName')
    DNS              = @('DomainName')
    AzureResource    = @('ResourceId')
    FileHash         = @('Algorithm', 'Value')
    RegistryKey      = @('Hive', 'Key')
    RegistryValue    = @('Name', 'Value', 'ValueType')
    SecurityGroup    = @('DistinguishedName', 'SID', 'ObjectGuid')
    URL              = @('Url')
    IoTDevice        = @('DeviceId', 'DeviceName', 'Source', 'IoTHub', 'DeviceType', 'Vendor', 'Model', 'FirmwareVersion', 'OperatingSystem', 'MacAddress', 'Protocols', 'Importance', 'ImportanceLevel', 'Owner')
    SecurityAlert    = @()
    MailCluster      = @('NetworkMessageIds', 'CountByDeliveryStatus', 'CountByThreatType', 'CountByProtectionStatus', 'Threats', 'Query', 'QueryTime', 'MailCount', 'IsVolumeAnomaly', 'Source', 'ClusterSourceIdentifier', 'ClusterSourceType', 'ClusterQueryStartTime', 'ClusterQueryEndTime', 'ClusterGroup')
    MailMessage      = @('Recipient', 'Urls', 'Threats', 'Sender', 'P1Sender', 'P1SenderDisplayName', 'P1SenderDomain', 'SenderIP', 'P2Sender', 'P2SenderDisplayName', 'P2SenderDomain', 'ReceivedDate', 'NetworkMessageId', 'InternetMessageId', 'Subject', 'BodyFingerprintBin1', 'BodyFingerprintBin2', 'BodyFingerprintBin3', 'BodyFingerprintBin4', 'BodyFingerprintBin5', 'AntispamDirection', 'DeliveryAction', 'DeliveryLocation', 'Language', 'ThreatDetectionMethods')
    Mailbox          = @('MailboxPrimaryAddress', 'DisplayName', 'Upn', 'ExternalDirectoryObjectId', 'RiskLevel')
    SubmissionMail   = @('NetworkMessageId', 'Timestamp', 'Recipient', 'Sender', 'SenderIp', 'Subject', 'ReportType', 'SubmissionId', 'SubmissionDate', 'Submitter')
    NIC              = @('MacAddress', 'IpAddress', 'Location')
}

$script:DroverMitreTactics = @{
    T1003 = @('CredentialAccess')
    T1005 = @('Collection')
    T1021 = @('LateralMovement')
    T1027 = @('DefenseEvasion')
    T1036 = @('DefenseEvasion')
    T1041 = @('Exfiltration')
    T1046 = @('Discovery')
    T1047 = @('Execution')
    T1048 = @('Exfiltration')
    T1053 = @('Execution', 'Persistence', 'PrivilegeEscalation')
    T1055 = @('DefenseEvasion', 'PrivilegeEscalation')
    T1059 = @('Execution')
    T1068 = @('PrivilegeEscalation')
    T1070 = @('DefenseEvasion')
    T1071 = @('CommandAndControl')
    T1078 = @('DefenseEvasion', 'Persistence', 'PrivilegeEscalation', 'InitialAccess')
    T1082 = @('Discovery')
    T1087 = @('Discovery')
    T1090 = @('CommandAndControl')
    T1098 = @('Persistence', 'PrivilegeEscalation')
    T1105 = @('CommandAndControl')
    T1110 = @('CredentialAccess')
    T1136 = @('Persistence')
    T1140 = @('DefenseEvasion')
    T1190 = @('InitialAccess')
    T1204 = @('Execution')
    T1213 = @('Collection')
    T1218 = @('DefenseEvasion')
    T1219 = @('CommandAndControl')
    T1486 = @('Impact')
    T1490 = @('Impact')
    T1505 = @('Persistence')
    T1543 = @('Persistence', 'PrivilegeEscalation')
    T1546 = @('Persistence', 'PrivilegeEscalation')
    T1547 = @('Persistence', 'PrivilegeEscalation')
    T1550 = @('DefenseEvasion', 'LateralMovement')
    T1552 = @('CredentialAccess')
    T1558 = @('CredentialAccess')
    T1562 = @('DefenseEvasion')
    T1566 = @('InitialAccess')
    T1567 = @('Exfiltration')
    T1569 = @('Execution')
    T1572 = @('CommandAndControl')
    T1574 = @('Persistence', 'PrivilegeEscalation', 'DefenseEvasion')
    T1580 = @('Discovery')
    T1588 = @('ResourceDevelopment')
    T1592 = @('Reconnaissance')
    T1594 = @('Reconnaissance')
    T1595 = @('Reconnaissance')
    T1611 = @('PrivilegeEscalation')
    T1620 = @('DefenseEvasion')
    T1621 = @('CredentialAccess')
    T1651 = @('Execution')
}

function Get-DroverMitreIssues {
    <# Explains techniques Sentinel would reject or that do not fit the rule's tactics. #>
    param([string[]]$Tactics = @(), [string[]]$Techniques = @())
    $out = [System.Collections.Generic.List[string]]::new()
    $tacticList = @($Tactics | Where-Object { $_ })
    foreach ($id in @($Techniques | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.Trim().ToUpperInvariant() } | Select-Object -Unique)) {
        if ($id -notmatch '^T(\d{4})(\.\d{3})?$') {
            $out.Add("Invalid MITRE ATT&CK technique format '$id'. Expected T#### or T####.###.")
            continue
        }
        if ([int]$Matches[1] -lt 1001 -or [int]$Matches[1] -gt 1665) {
            $out.Add("MITRE technique '$id' is outside Microsoft Sentinel's supported ATT&CK range (T1001-T1665) and will be rejected by the Sentinel API.")
            continue
        }
        if ($tacticList.Count -eq 0) {
            $out.Add("MITRE technique '$id' is declared without any matching tactic in 'tactics'; Sentinel requires at least one valid corresponding tactic.")
            continue
        }
        $valid = $script:DroverMitreTactics[$id.Substring(0, 5)]
        if ($valid -and @($valid | Where-Object { $tacticList -contains $_ }).Count -eq 0) {
            $out.Add("MITRE technique '$id' does not match rule tactics [$($tacticList -join ', ')]; Sentinel requires at least one matching tactic ($($valid -join ', ')).")
        }
    }
    return , $out.ToArray()
}

function Test-DroverRuleDetails {
    <# Checks description and override lengths, event grouping, incident grouping and custom details. #>
    param([object]$Rule, [string]$Name, [bool]$IsMsic, [PSCustomObject]$Report)
    $p = $Rule.SourcePath
    if (([string]$Rule.Description).Length -gt 5000) {
        Add-DroverValidationIssue $Report 'Warning' 'DR-AR-022' 'AnalyticRule' $Name "Description length ($($Rule.Description.Length)) exceeds Sentinel's 5,000-character limit." $p
    }
    foreach ($limit in @(@{ Key = 'alertDisplayNameFormat'; Max = 256 }, @{ Key = 'alertDescriptionFormat'; Max = 5000 })) {
        $len = ([string](Get-DroverDictValue $Rule.AlertDetailsOverride @($limit.Key) '')).Length
        if ($len -gt $limit.Max) {
            Add-DroverValidationIssue $Report 'Warning' 'DR-AR-022' 'AnalyticRule' $Name "alertDetailsOverride.$($limit.Key) ($len chars) exceeds Sentinel's $($limit.Max)-character limit." $p
        }
    }
    if ($Rule.Kind -ieq 'Scheduled' -and $Rule.EventGroupingAggregationKind -and $Rule.EventGroupingAggregationKind -notin 'SingleAlert', 'AlertPerResult') {
        Add-DroverValidationIssue $Report 'Error' 'DR-AR-024' 'AnalyticRule' $Name "Invalid eventGroupingSettings.aggregationKind '$($Rule.EventGroupingAggregationKind)'. Must be SingleAlert or AlertPerResult." $p
    }

    $grp = if ($IsMsic) { $null } else { Get-DroverDictValue $Rule.IncidentConfiguration @('groupingConfiguration') }
    if ($null -ne $grp) {
        $on = ConvertTo-DroverBool (Get-DroverDictValue $grp @('enabled')) $false
        $lookback = [string](Get-DroverDictValue $grp @('lookbackDuration') '')
        if (-not [string]::IsNullOrWhiteSpace($lookback)) {
            $span = [TimeSpan]::Zero
            if (-not (TryParse-DroverIsoDuration (ConvertTo-DroverIsoDuration $lookback $lookback) ([ref]$span))) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-029' 'AnalyticRule' $Name "Invalid ISO-8601 incident grouping lookbackDuration '$lookback' (examples: PT5H, P1D)." $p
            }
            elseif ($on -and ($span -lt [TimeSpan]::FromMinutes(5) -or $span -gt [TimeSpan]::FromDays(7))) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-029' 'AnalyticRule' $Name "Incident grouping lookbackDuration '$lookback' must be between PT5M and P7D when grouping is enabled." $p
            }
        }
        $method = [string](Get-DroverDictValue $grp @('matchingMethod') '')
        if ($method -and $method -notin 'AllEntities', 'AnyAlert', 'Selected') {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-029' 'AnalyticRule' $Name "Invalid incident grouping matchingMethod '$method'. Must be AllEntities, AnyAlert, or Selected." $p
        }
        elseif ($on -and $method -ieq 'Selected') {
            $groupBy = @('groupByEntities', 'groupByAlertDetails', 'groupByCustomDetails' | Where-Object { (Get-DroverDictList $grp @($_)).Count -gt 0 })
            if ($groupBy.Count -eq 0) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-029' 'AnalyticRule' $Name "Incident grouping matchingMethod 'Selected' requires at least one groupByEntities, groupByAlertDetails, or groupByCustomDetails entry." $p
            }
        }
    }

    $details = $Rule.CustomDetails
    if ($details -is [System.Collections.IDictionary]) {
        if ($details.Count -gt 20) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-018' 'AnalyticRule' $Name "Rule defines $($details.Count) customDetails; Sentinel supports at most 20." $p }
        foreach ($k in $details.Keys) {
            if ($k -notmatch '^[A-Za-z][A-Za-z0-9_]{0,19}\z') {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-028' 'AnalyticRule' $Name "Invalid customDetails key '$k'. Sentinel requires 1-20 ASCII letters, digits, or underscores starting with a letter." $p
            }
            if ([string]::IsNullOrWhiteSpace([string]$details[$k])) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-028' 'AnalyticRule' $Name "customDetails key '$k' must map to a non-empty KQL column name." $p
            }
        }
    }
}

# Settings Drover reads from content files, and others that are common in them and mean something else.
# tests/shared/content-keys.json keeps this in step with the CLI.
$script:DroverContentKeys = @{
    'AnalyticRule' = @{
        Known = @(
            'name', 'displayName', 'description', 'kind', 'severity', 'enabled', 'query', 'queryFrequency', 'queryPeriod', 'triggerOperator', 'triggerThreshold',
            'suppressionDuration', 'suppressionEnabled', 'tactics', 'techniques', 'relevantTechniques', 'subTechniques', 'entityMappings', 'customDetails',
            'alertDetailsOverride', 'incidentConfiguration', 'eventGroupingSettings', 'eventGroupingAggregationKind', 'alertRuleTemplateName', 'templateVersion',
            'version', 'productFilter', 'severitiesFilter', 'displayNamesFilter', 'displayNamesExcludeFilter'
        )
        Other = @('id', 'requiredDataConnectors', 'tags', 'status', 'metadata', 'etag', 'sourceFormat', 'sourcePath', 'warnings')
    }
    'HuntingQuery' = @{
        Known = @(
            'name', 'displayName', 'description', 'query', 'category', 'tactics', 'techniques', 'relevantTechniques', 'author'
        )
        Other = @('id', 'requiredDataConnectors', 'tags', 'status', 'metadata', 'version', 'entityMappings', 'kind', 'severity', 'sourcePath', 'warnings')
    }
    'KqlParser' = @{
        Known = @(
            'displayName', 'functionAlias', 'functionParameters', 'category', 'description', 'query', 'version',
            'functionName', 'functionQuery', 'functionParams', 'parserName', 'parserQuery', 'parserParams'
        )
        Other = @('id', 'name', 'alias', 'sourcePath', 'tags', 'metadata', 'author', 'function', 'parser', 'product', 'normalization', 'references', 'equivalentBuiltInParser', 'parsers', 'title', 'lastUpdated')
    }
    'AutomationRule' = @{
        Known = @(
            'displayName', 'order', 'enabled', 'triggersOn', 'triggersWhen', 'expirationTimeUtc', 'conditions', 'actions'
        )
        Other = @('id', 'name', 'etag', 'sourcePath', 'description')
    }
    'AutomationRule.conditions' = @{
        Known = @(
            'conditionType', 'propertyName', 'arrayType', 'operator', 'propertyValues', 'changeType', 'rawJson'
        )
        Other = @('conditionProperties')
    }
    'AutomationRule.actions' = @{
        Known = @(
            'order', 'actionType', 'severity', 'status', 'classification', 'classificationReason', 'classificationComment', 'labels', 'ownerObjectId',
            'logicAppResourceId', 'tenantId', 'taskTitle', 'taskDescription'
        )
        Other = @('actionConfiguration', 'title', 'description', 'owner')
    }
}

# All settings Sentinel has in the parts of an analytic rule. Drover reads every one, so any other name there has no effect.
$script:DroverRuleParts = [ordered]@{
    'alertDetailsOverride' = @('alertDisplayNameFormat', 'alertDescriptionFormat', 'alertTacticsColumnName', 'alertSeverityColumnName', 'alertDynamicProperties')
    'incidentConfiguration' = @('createIncident', 'groupingConfiguration')
    'groupingConfiguration' = @('enabled', 'reopenClosedIncident', 'lookbackDuration', 'matchingMethod', 'groupByEntities', 'groupByAlertDetails', 'groupByCustomDetails')
    'eventGroupingSettings' = @('aggregationKind')
}

function Get-DroverIgnoredSettings {
    <# Names in the parts of an analytic rule that have no effect there, as messages. #>
    param([System.Collections.IDictionary]$Rule)
    $top = $script:DroverContentKeys['AnalyticRule'].Known; $parts = $script:DroverRuleParts
    $homesOf = { param([string]$Key) foreach ($n in $parts.Keys) { if ($parts[$n] -contains $Key) { "in $n" } } }
    foreach ($key in $Rule.Keys) {
        $places = @(if ($top -notcontains $key) { & $homesOf $key })
        if ($places.Count -gt 0) { "'$key' does not belong at the top level of a rule, so it was ignored. It goes $($places[0])." }
    }
    foreach ($part in $parts.Keys) {
        $parent = if ($part -eq 'groupingConfiguration') { Get-DroverDictValue $Rule @('incidentConfiguration') } else { $Rule }
        $settings = if ($parent -is [System.Collections.IDictionary]) { Get-DroverDictValue $parent @($part) }
        if ($null -eq $settings) { continue }
        if ($settings -isnot [System.Collections.IDictionary]) { "$part needs settings with names under it, so it was ignored."; continue }
        foreach ($key in $settings.Keys) {
            if ($parts[$part] -contains $key) { continue }
            $places = @(& $homesOf $key; if ($top -contains $key) { 'at the top level of the rule' })
            if ($places.Count -gt 0) { "${part}: '$key' does not belong here, so it was ignored. It goes $($places -join ' or ')." }
            else { "${part}: '$key' is not a setting, so it was ignored. The settings here are $($parts[$part] -join ', ')." }
        }
        if ($part -eq 'alertDetailsOverride') {
            foreach ($key in $settings.Keys) {
                if ($parts[$part] -contains $key -and $key -ne 'alertDynamicProperties' -and ($settings[$key] -is [System.Collections.IDictionary] -or $settings[$key] -is [System.Collections.IList])) { "${part}: '$key' must be text, so it was ignored. Put text that starts with {{ in quotes." }
            }
        }
        $dynamic = Get-DroverDictValue $settings @('alertDynamicProperties')
        if ($null -eq $dynamic) { continue }
        if ($dynamic -isnot [System.Collections.IList]) { 'alertDynamicProperties must be a list, so it was ignored.'; continue }
        for ($i = 0; $i -lt $dynamic.Count; $i++) {
            if ($dynamic[$i] -isnot [System.Collections.IDictionary]) { continue }
            foreach ($key in $dynamic[$i].Keys) { if ($key -notin 'alertProperty', 'value') { "alertDynamicProperties[$i]: '$key' is not a setting, so it was ignored. The settings here are alertProperty, value." } }
        }
    }
    $flat = Get-DroverDictValue $Rule @('eventGroupingAggregationKind')
    $grouping = Get-DroverDictValue $Rule @('eventGroupingSettings')
    $nested = if ($grouping -is [System.Collections.IDictionary]) { Get-DroverDictValue $grouping @('aggregationKind') }
    if ($null -ne $flat -and $null -ne $nested -and [string]$flat -ine [string]$nested) { "'eventGroupingAggregationKind' has no effect, because eventGroupingSettings has an aggregationKind as well." }
}

function ConvertTo-DroverAlertDetails {
    <# The alertDetailsOverride of a rule with only the settings Sentinel has, or nothing. #>
    param([object]$Details)
    if ($Details -isnot [System.Collections.IDictionary]) { return }
    $kept = [ordered]@{}
    foreach ($setting in $script:DroverRuleParts['alertDetailsOverride']) {
        $v = Get-DroverDictValue $Details @($setting)
        if ($setting -eq 'alertDynamicProperties') {
            if ($v -isnot [System.Collections.IList]) { continue }
            $kept[$setting] = @(foreach ($d in $v) { if ($d -is [System.Collections.IDictionary]) { [ordered]@{ alertProperty = [string](Get-DroverDictValue $d @('alertProperty') ''); value = [string](Get-DroverDictValue $d @('value') '') } } })
        }
        # Text that starts with {{ and has no quotes is read as a map
        elseif ($v -isnot [System.Collections.IDictionary] -and $v -isnot [System.Collections.IList] -and -not [string]::IsNullOrWhiteSpace([string]$v)) { $kept[$setting] = [string]$v }
    }
    if ($kept.Count -gt 0) { return $kept }
}

function Get-DroverEditDistance {
    <# Letters to add, remove, change or swap with their neighbour to get from one word to another. #>
    param([string]$From, [string]$To)
    $a = $From.ToLowerInvariant(); $b = $To.ToLowerInvariant()
    $twoBack = $null; $back = @(0..$b.Length)
    for ($i = 1; $i -le $a.Length; $i++) {
        $row = [int[]]::new($b.Length + 1); $row[0] = $i
        for ($j = 1; $j -le $b.Length; $j++) {
            $change = $back[$j - 1] + [int]($a[$i - 1] -cne $b[$j - 1])
            $row[$j] = [Math]::Min([Math]::Min($back[$j], $row[$j - 1]) + 1, $change)
            if ($i -gt 1 -and $j -gt 1 -and $a[$i - 1] -ceq $b[$j - 2] -and $a[$i - 2] -ceq $b[$j - 1]) { $row[$j] = [Math]::Min($row[$j], $twoBack[$j - 2] + 1) }
        }
        $twoBack = $back; $back = $row
    }
    return $back[$b.Length]
}

function Get-DroverMisspeltKeys {
    <# Names that are nearly a setting Drover reads, when that setting is not there itself. Other unknown names are left alone. #>
    param([string]$Type, [string[]]$Keys)
    $settings = $script:DroverContentKeys[$Type]
    foreach ($key in $Keys) {
        if ($settings.Known -contains $key -or $settings.Other -contains $key) { continue }
        $best = $null; $bestDistance = 3
        foreach ($k in $settings.Known) {
            $limit = if ($k.Length -le 5) { 1 } else { 2 }
            if ([Math]::Abs($k.Length - $key.Length) -gt $limit -or $Keys -contains $k) { continue }
            $distance = Get-DroverEditDistance $key $k
            if ($distance -le $limit -and $distance -lt $bestDistance) { $best = $k; $bestDistance = $distance }
        }
        if ($best) { [PSCustomObject]@{ Key = $key; Meant = $best } }
    }
}

function Get-DroverContentKeyProblems {
    <# What is misspelt in a content file, as messages. Nothing for files that are not Drover's own YAML layout. #>
    param([string]$Type, [string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -notmatch '\.ya?ml$' -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $text = [System.IO.File]::ReadAllText($Path)
    $keys = @([regex]::Matches($text, '(?m)^([A-Za-z_]\w*)\s*:(?:\s|$)') | ForEach-Object { $_.Groups[1].Value })
    # Sigma rules, and resources as the API returns them
    if ($keys | Where-Object { $_ -in 'logsource', 'properties', 'resources' }) { return }
    foreach ($m in (Get-DroverMisspeltKeys -Type $Type -Keys $keys)) { "'$($m.Key)' is not a setting, so it was ignored. Did you mean '$($m.Meant)'?" }
    if ($Type -ne 'AutomationRule') { return }
    $doc = ConvertFrom-DroverYaml $text
    foreach ($part in 'conditions', 'actions') {
        $items = Get-DroverDictList $doc @($part)
        for ($i = 0; $i -lt $items.Count; $i++) {
            if ($items[$i] -isnot [System.Collections.IDictionary]) { continue }
            foreach ($m in (Get-DroverMisspeltKeys -Type "$Type.$part" -Keys @($items[$i].Keys))) { "${part}[$i]: '$($m.Key)' is not a setting, so it was ignored. Did you mean '$($m.Meant)'?" }
        }
    }
}

function Invoke-DroverValidateAnalyticRule {
    param([object]$Rule, [PSCustomObject]$Report, [object]$SchemaCache = $null)
    $name = if ([string]::IsNullOrWhiteSpace($Rule.DisplayName)) { '(unnamed)' } else { $Rule.DisplayName }
    $p = $Rule.SourcePath
    foreach ($problem in (Get-DroverContentKeyProblems 'AnalyticRule' $p)) { Add-DroverValidationIssue $Report 'Error' 'DR-LD-002' 'AnalyticRule' $name $problem $p }
    if ($Rule.PSObject.Properties['IgnoredSettings']) { foreach ($ignored in $Rule.IgnoredSettings) { Add-DroverValidationIssue $Report 'Warning' 'DR-LD-003' 'AnalyticRule' $name $ignored $p } }
    if ([string]::IsNullOrWhiteSpace($Rule.DisplayName)) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-001' 'AnalyticRule' $name 'Analytic rule displayName (or name) is required.' $p }
    elseif ($Rule.DisplayName.Length -gt 256) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-002' 'AnalyticRule' $name "DisplayName length ($($Rule.DisplayName.Length)) exceeds Sentinel's 256-character limit." $p }

    $validKinds = $script:DroverRuleKinds
    if (-not [string]::IsNullOrWhiteSpace($Rule.Kind) -and -not ($validKinds -contains $Rule.Kind)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-AR-021' 'AnalyticRule' $name "Unsupported analytic rule kind '$($Rule.Kind)' (allowed: $($validKinds -join ', '))." $p
    }

    $isMsic = ($Rule.Kind -ieq 'MicrosoftSecurityIncidentCreation')
    if (-not $isMsic -and -not $script:DroverValidSeverities.Contains($Rule.Severity)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-AR-003' 'AnalyticRule' $name "Invalid severity '$($Rule.Severity)' (allowed: Informational, Low, Medium, High)." $p
    }
    if ($isMsic -and [string]::IsNullOrWhiteSpace($Rule.ProductFilter)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-AR-020' 'AnalyticRule' $name 'productFilter is required for MicrosoftSecurityIncidentCreation analytic rules.' $p
    }

    $isSched = ($Rule.Kind -ieq 'Scheduled')
    if ($isSched -or $Rule.Kind -ieq 'NRT') {
        if ([string]::IsNullOrWhiteSpace($Rule.Query)) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-004' 'AnalyticRule' $name 'KQL query is required for Scheduled/NRT analytic rules.' $p
        }
        else {
            if ($Rule.Query.Length -gt 10000) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-005' 'AnalyticRule' $name "KQL query length ($($Rule.Query.Length)) exceeds Sentinel's 10,000-character limit." $p
            }
            Test-DroverKqlStatic -Query $Rule.Query -ResourceType 'AnalyticRule' -ResourceName $name -SourcePath $p -Report $Report -SchemaCache $SchemaCache -EntityMappings @($Rule.EntityMappings)
        }
    }

    if ($isSched) {
        if (-not $script:DroverValidTriggerOps.Contains($Rule.TriggerOperator)) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-006' 'AnalyticRule' $name "Invalid triggerOperator '$($Rule.TriggerOperator)' (allowed: GreaterThan, LessThan, Equal, NotEqual)." $p
        }
        if ($Rule.TriggerThreshold -lt 0 -or $Rule.TriggerThreshold -gt 10000) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-023' 'AnalyticRule' $name "triggerThreshold ($($Rule.TriggerThreshold)) must be between 0 and 10,000." $p
        }
        $freq = [TimeSpan]::Zero; $period = [TimeSpan]::Zero
        $fOk = TryParse-DroverIsoDuration $Rule.QueryFrequency ([ref]$freq)
        $pOk = TryParse-DroverIsoDuration $Rule.QueryPeriod ([ref]$period)
        if (-not $fOk) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-007' 'AnalyticRule' $name "Invalid ISO-8601 queryFrequency '$($Rule.QueryFrequency)' (examples: PT5M, PT1H, P1D, or shorthand 5m, 1h, 1d)." $p }
        if (-not $pOk) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-008' 'AnalyticRule' $name "Invalid ISO-8601 queryPeriod '$($Rule.QueryPeriod)' (examples: PT5M, PT1H, P1D, or shorthand 5m, 1h, 1d)." $p }
        if ($fOk -and $pOk) {
            if ($freq -lt [TimeSpan]::FromMinutes(5) -or $freq -gt [TimeSpan]::FromDays(14)) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-011' 'AnalyticRule' $name "queryFrequency '$($Rule.QueryFrequency)' is out of Sentinel's allowed range (PT5M to P14D)." $p }
            if ($period -lt [TimeSpan]::FromMinutes(5) -or $period -gt [TimeSpan]::FromDays(14)) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-012' 'AnalyticRule' $name "queryPeriod '$($Rule.QueryPeriod)' is out of Sentinel's allowed range (PT5M to P14D)." $p }
            if ($freq -gt $period) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-013' 'AnalyticRule' $name "queryFrequency ('$($Rule.QueryFrequency)') cannot exceed queryPeriod ('$($Rule.QueryPeriod)')." $p }
        }
    }

    if (-not $isMsic -and -not [string]::IsNullOrWhiteSpace($Rule.SuppressionDuration)) {
        $suppTs = [TimeSpan]::Zero
        if (-not (TryParse-DroverIsoDuration $Rule.SuppressionDuration ([ref]$suppTs))) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-026' 'AnalyticRule' $name "Invalid ISO-8601 suppressionDuration '$($Rule.SuppressionDuration)' (examples: PT5M, PT5H, P1D)." $p
        }
        elseif ($Rule.SuppressionEnabled -and ($suppTs -lt [TimeSpan]::FromMinutes(5) -or $suppTs -gt [TimeSpan]::FromDays(1))) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-026' 'AnalyticRule' $name "suppressionDuration '$($Rule.SuppressionDuration)' must be between PT5M and P1D when suppression is enabled." $p
        }
    }

    $emList = @($Rule.EntityMappings | Where-Object { $null -ne $_ })
    if ($emList.Count -gt 10) {
        Add-DroverValidationIssue $Report 'Error' 'DR-AR-015' 'AnalyticRule' $name "entityMappings has $($emList.Count) entries, exceeding Sentinel's limit of 10 entity mappings per rule." $p
    }
    for ($emIdx = 0; $emIdx -lt $emList.Count; $emIdx++) {
        $em = $emList[$emIdx]
        if (-not ($em -is [System.Collections.IDictionary]) -and -not ($em -is [PSCustomObject])) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-025' 'AnalyticRule' $name "entityMappings[$emIdx] must be an object with 'entityType' and 'fieldMappings'." $p
            continue
        }
        $et = [string](Get-DroverDictValue $em @('entityType') '')
        if ([string]::IsNullOrWhiteSpace($et)) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-025' 'AnalyticRule' $name "entityMappings[$emIdx] is missing required 'entityType'." $p
        }
        elseif (-not $script:DroverEntityIdentifiers.ContainsKey($et)) {
            Add-DroverValidationIssue $Report 'Warning' 'DR-AR-016' 'AnalyticRule' $name "Unrecognised entityType '$et'." $p
        }
        $fms = Get-DroverDictList $em @('fieldMappings')
        if ($VerbosePreference -ne 'SilentlyContinue') {
            Write-DroverVerbose "Entity mapping type: $($em.GetType().FullName)"
            Write-DroverVerbose "Field mappings count: $($fms.Count)"
            foreach ($fm in $fms) {
                Write-DroverVerbose "Field mapping type: $($fm.GetType().FullName)"
                Write-DroverVerbose "Field mapping contents: $($fm | ConvertTo-Json -Depth 5 -Compress)"
            }
        }
        if ($fms.Count -eq 0) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-017' 'AnalyticRule' $name "entityMappings[$emIdx] ('$et') must define at least one fieldMappings entry." $p
        }
        elseif ($fms.Count -gt 3) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-017' 'AnalyticRule' $name "entityMappings[$emIdx] ('$et') has $($fms.Count) fieldMappings, exceeding Sentinel's limit of 3 per entity." $p
        }
        for ($fmIdx = 0; $fmIdx -lt $fms.Count; $fmIdx++) {
            $fm = $fms[$fmIdx]
            $fmId = [string](Get-DroverDictValue $fm @('identifier') '')
            $fmCol = [string](Get-DroverDictValue $fm @('columnName') '')
            if ([string]::IsNullOrWhiteSpace($fmId) -or [string]::IsNullOrWhiteSpace($fmCol)) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-025' 'AnalyticRule' $name "entityMappings[$emIdx].fieldMappings[$fmIdx] ('$et') requires both 'identifier' and 'columnName'." $p
            }
            elseif ($et -and $script:DroverEntityIdentifiers.ContainsKey($et) -and $script:DroverEntityIdentifiers[$et].Count -gt 0 -and $script:DroverEntityIdentifiers[$et] -notcontains $fmId) {
                Add-DroverValidationIssue $Report 'Warning' 'DR-AR-027' 'AnalyticRule' $name "Unrecognised identifier '$fmId' for entityType '$et' (known: $($script:DroverEntityIdentifiers[$et] -join ', '))." $p
            }
        }
    }

    foreach ($t in @($Rule.Tactics)) {
        if (-not $script:DroverValidTactics.Contains($t)) {
            Add-DroverValidationIssue $Report 'Warning' 'DR-AR-014' 'AnalyticRule' $name "Unrecognised MITRE tactic '$t'." $p
        }
    }
    foreach ($msg in (Get-DroverMitreIssues -Tactics @($Rule.Tactics) -Techniques (@($Rule.Techniques) + @($Rule.SubTechniques)))) {
        Add-DroverValidationIssue $Report 'Warning' 'DR-AR-019' 'AnalyticRule' $name $msg $p
    }
    Test-DroverRuleDetails -Rule $Rule -Name $name -IsMsic $isMsic -Report $Report
    $wProp = $Rule.PSObject.Properties['Warnings']
    if ($wProp -and $wProp.Value) {
        foreach ($rw in @($wProp.Value)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$rw)) {
                Add-DroverValidationIssue $Report 'Warning' 'DR-CV-001' 'AnalyticRule' $name ([string]$rw) $p
            }
        }
    }
}

function Invoke-DroverValidateHuntingQuery {
    param([object]$Hunt, [PSCustomObject]$Report, [object]$SchemaCache = $null)
    $hName = [string](Get-DroverDictValue $Hunt @('DisplayName') '')
    $disp = if ([string]::IsNullOrWhiteSpace($hName)) { '(unnamed)' } else { $hName }
    $hSrc = Get-DroverDictValue $Hunt @('SourcePath') $null
    foreach ($problem in (Get-DroverContentKeyProblems 'HuntingQuery' $hSrc)) { Add-DroverValidationIssue $Report 'Error' 'DR-LD-002' 'HuntingQuery' $disp $problem $hSrc }
    $hQuery = [string](Get-DroverDictValue $Hunt @('Query') '')
    if ([string]::IsNullOrWhiteSpace($hName)) { Add-DroverValidationIssue $Report 'Error' 'DR-HQ-001' 'HuntingQuery' '(unnamed)' 'Hunting query displayName is required.' $hSrc }
    if ([string]::IsNullOrWhiteSpace($hQuery)) { Add-DroverValidationIssue $Report 'Error' 'DR-HQ-002' 'HuntingQuery' $disp 'Hunting query KQL is required.' $hSrc }
    else { Test-DroverKqlStatic -Query $hQuery -ResourceType 'HuntingQuery' -ResourceName $disp -SourcePath $hSrc -Report $Report -SchemaCache $SchemaCache }
    $hCategory = ([string](Get-DroverDictValue $Hunt @('Category') '')).Trim()
    if ($hCategory -and $hCategory -ine 'Hunting Queries') {
        Add-DroverValidationIssue $Report 'Warning' 'DR-HQ-003' 'HuntingQuery' $disp "Category '$hCategory' is not used. Sentinel only shows hunting queries in the category 'Hunting Queries', so this one is deployed there." $hSrc
    }
    $wProp = $Hunt.PSObject.Properties['Warnings']
    if ($wProp -and $wProp.Value) {
        foreach ($hw in @($wProp.Value)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$hw)) {
                Add-DroverValidationIssue $Report 'Warning' 'DR-CV-001' 'HuntingQuery' $disp ([string]$hw) $hSrc
            }
        }
    }
}

function Invoke-DroverValidateThreatIntel {
    param([object]$Indicator, [PSCustomObject]$Report)
    $pat = [string](Get-DroverDictValue $Indicator @('Pattern') '')
    $indName = [string](Get-DroverDictValue $Indicator @('Name', 'RawValue') '(unnamed)')
    $indSrc = Get-DroverDictValue $Indicator @('SourcePath') $null
    if ([string]::IsNullOrWhiteSpace($pat) -or -not ($pat.Trim() -match '^\[.+\]$')) {
        Add-DroverValidationIssue $Report 'Error' 'DR-TI-001' 'ThreatIntel' $indName "Invalid STIX 2.1 pattern '$pat'. Expected bracketed STIX observation expression." $indSrc
    }
    elseif ($pat -match "ipv4-addr:value\s*=\s*'([^']+)'") {
        $ipVal = $Matches[1]
        $parts = $ipVal.Split('/')
        $ipPart = $parts[0]
        $cidrOk = $true
        if ($parts.Length -eq 2) {
            $prefix = 0
            $cidrOk = $parts[1].Length -gt 0 -and -not ($parts[1].Length -gt 1 -and $parts[1].StartsWith('0')) -and [int]::TryParse($parts[1], [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$prefix) -and $prefix -ge 0 -and $prefix -le 32
        } elseif ($parts.Length -gt 2) { $cidrOk = $false }
        if (-not $cidrOk -or -not ($ipPart -match '^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$')) {
            Add-DroverValidationIssue $Report 'Error' 'DR-TI-004' 'ThreatIntel' $indName "Invalid IPv4 address '$ipVal' in STIX pattern." $indSrc
        }
    }
    elseif ($pat -match "ipv6-addr:value\s*=\s*'([^']+)'") {
        $ipVal = $Matches[1]
        $parts = $ipVal.Split('/')
        $parsedIp = $null
        $cidrOk = $true
        if ($parts.Length -eq 2) {
            $prefix = 0
            $cidrOk = $parts[1].Length -gt 0 -and -not ($parts[1].Length -gt 1 -and $parts[1].StartsWith('0')) -and [int]::TryParse($parts[1], [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$prefix) -and $prefix -ge 0 -and $prefix -le 128
        } elseif ($parts.Length -gt 2) { $cidrOk = $false }
        if (-not $cidrOk -or $parts[0].Contains('%') -or -not ([System.Net.IPAddress]::TryParse($parts[0], [ref]$parsedIp) -and $parsedIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6)) {
            Add-DroverValidationIssue $Report 'Error' 'DR-TI-004' 'ThreatIntel' $indName "Invalid IPv6 address '$ipVal' in STIX pattern." $indSrc
        }
    }
    elseif ($pat -match "file:hashes\.'?(MD5|SHA-1|SHA-256|SHA-512)'?\s*=\s*'([^']+)'") {
        $alg = $Matches[1].ToUpperInvariant(); $hv = $Matches[2]
        $expLen = switch ($alg) { 'MD5' { 32 } 'SHA-1' { 40 } 'SHA-256' { 64 } 'SHA-512' { 128 } }
        if ($hv.Length -ne $expLen -or -not ($hv -match '^[0-9A-Fa-f]+$')) {
            Add-DroverValidationIssue $Report 'Error' 'DR-TI-004' 'ThreatIntel' $indName "Invalid $alg hash '$hv' (expected $expLen hex characters)." $indSrc
        }
    }
    elseif ($pat -match "mac-addr:value\s*=\s*'([^']+)'") {
        $macVal = $Matches[1]
        if (-not ($macVal -match '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$')) {
            Add-DroverValidationIssue $Report 'Error' 'DR-TI-004' 'ThreatIntel' $indName "Invalid MAC address '$macVal' in STIX pattern (expected six colon-separated hex octets)." $indSrc
        }
    }
    elseif ($pat -match "url:value\s*=\s*'([^']+)'") {
        $urlVal = $Matches[1]
        $parsedUri = $null
        $urlOk = (-not ($urlVal -match '\s')) -and [Uri]::TryCreate($urlVal, [UriKind]::Absolute, [ref]$parsedUri) -and $parsedUri.Scheme.Length -ge 2
        if ($urlOk -and $parsedUri.Scheme.ToLowerInvariant() -in @('http', 'https', 'ftp', 'ftps', 'ws', 'wss')) {
            $urlOk = $urlVal.StartsWith("$($parsedUri.Scheme)://", [StringComparison]::OrdinalIgnoreCase) -and -not [string]::IsNullOrEmpty($parsedUri.Host) -and $parsedUri.HostNameType -ne [UriHostNameType]::Unknown
            if ($urlOk -and $parsedUri.HostNameType -notin @([UriHostNameType]::IPv4, [UriHostNameType]::IPv6)) {
                $h = $parsedUri.Host.TrimEnd('.')
                $urlOk = (-not [string]::IsNullOrEmpty($h)) -and ($h.Length -le 253) -and (-not $h.Contains('..')) -and ($h -match '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$')
            }
        }
        if (-not $urlOk) {
            Add-DroverValidationIssue $Report 'Error' 'DR-TI-004' 'ThreatIntel' $indName "Invalid URL '$urlVal' in url:value pattern." $indSrc
        }
    }
    $conf = [int](Get-DroverDictValue $Indicator @('Confidence') 0)
    if ($conf -lt 0 -or $conf -gt 100) { Add-DroverValidationIssue $Report 'Error' 'DR-TI-002' 'ThreatIntel' $indName 'Confidence must be between 0 and 100.' $indSrc }
    $vfObj = Get-DroverDictValue $Indicator @('ValidFrom') $null
    $vuObj = Get-DroverDictValue $Indicator @('ValidUntil') $null
    if ($null -ne $vfObj -and $null -ne $vuObj) {
        try {
            $vfTs = [DateTimeOffset]$vfObj
            $vuTs = [DateTimeOffset]$vuObj
            if ($vuTs -le $vfTs) {
                Add-DroverValidationIssue $Report 'Warning' 'DR-TI-003' 'ThreatIntel' $indName 'Indicator valid_until is earlier than or equal to valid_from.' $indSrc
            }
            elseif ($vuTs -lt [DateTimeOffset]::UtcNow -and -not (ConvertTo-DroverBool (Get-DroverDictValue $Indicator @('Revoked')) $false)) {
                Add-DroverValidationIssue $Report 'Warning' 'DR-TI-007' 'ThreatIntel' $indName "Indicator expired at $($vuTs.UtcDateTime.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)) and is not revoked." $indSrc
            }
        } catch { }
    }
    $tlpVal = [string](Get-DroverDictValue $Indicator @('TlpLevel') '')
    if (-not [string]::IsNullOrWhiteSpace($tlpVal) -and $null -eq (Resolve-DroverTlpMarkingRef $tlpVal)) {
        Add-DroverValidationIssue $Report 'Warning' 'DR-TI-006' 'ThreatIntel' $indName "Unrecognised TLP level '$tlpVal'." $indSrc
    }
    $patType = [string](Get-DroverDictValue $Indicator @('PatternType') '')
    if (-not [string]::IsNullOrWhiteSpace($patType) -and $patType -ine 'stix') { Add-DroverValidationIssue $Report 'Error' 'DR-TI-008' 'ThreatIntel' $indName "Unsupported STIX pattern_type '$patType' (Sentinel requires 'stix')." $indSrc }
}

function Invoke-DroverValidateWatchlist {
    param([object]$Watchlist, [PSCustomObject]$Report, [System.Collections.Generic.HashSet[string]]$SeenAliases = $null)
    $wlAlias = [string](Get-DroverDictValue $Watchlist @('Alias') '')
    $wlKey = [string](Get-DroverDictValue $Watchlist @('ItemsSearchKey') '')
    $wlSrc = Get-DroverDictValue $Watchlist @('SourcePath') $null
    if (-not ($wlAlias -cmatch '^[A-Za-z][A-Za-z0-9_]{0,63}\z')) {
        Add-DroverValidationIssue $Report 'Error' 'DR-WL-001' 'Watchlist' $wlAlias "Invalid watchlist alias '$wlAlias'." $wlSrc
    }
    elseif ($null -ne $SeenAliases -and -not $SeenAliases.Add($wlAlias)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-WL-004' 'Watchlist' $wlAlias "Duplicate watchlist alias '$wlAlias' in bundle." $wlSrc
    }
    $wlName = [string](Get-DroverDictValue $Watchlist @('DisplayName') '')
    if ($wlName.Length -gt 255) {
        Add-DroverValidationIssue $Report 'Warning' 'DR-WL-009' 'Watchlist' $wlAlias "Watchlist displayName length ($($wlName.Length)) exceeds Sentinel's 255-character limit." $wlSrc
    }
    $wlDuration = [string](Get-DroverDictValue $Watchlist @('DefaultDuration') '')
    $wlSpan = [TimeSpan]::Zero
    if ($wlDuration -and -not (TryParse-DroverIsoDuration $wlDuration ([ref]$wlSpan))) {
        Add-DroverValidationIssue $Report 'Error' 'DR-WL-008' 'Watchlist' $wlAlias "Invalid ISO-8601 defaultDuration '$wlDuration' (examples: P14D, P30D)." $wlSrc
    }
    $wlBytes = [System.Text.Encoding]::UTF8.GetByteCount([string](Get-DroverDictValue $Watchlist @('RawCsvContent') ''))
    if ($wlBytes -gt 3800000) {
        $wlMb = ($wlBytes / 1000000.0).ToString('F1', [System.Globalization.CultureInfo]::InvariantCulture)
        Add-DroverValidationIssue $Report 'Error' 'DR-WL-009' 'Watchlist' $wlAlias "Watchlist CSV is $wlMb MB, over Sentinel's 3.8 MB inline limit. Split it, or deploy it with the drover CLI, which uploads large watchlists item by item." $wlSrc
    }
    $wlHeader = [string](Get-DroverDictValue $Watchlist @('HeaderIssue') '')
    if ($wlHeader) { Add-DroverValidationIssue $Report 'Error' 'DR-WL-010' 'Watchlist' $wlAlias $wlHeader $wlSrc }
    if ([string]::IsNullOrWhiteSpace($wlKey)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-WL-002' 'Watchlist' $wlAlias 'itemsSearchKey is required.' $wlSrc
    }
    else {
        $wlItems = Get-DroverDictList $Watchlist @('Items')
        if ($wlItems.Count -eq 0) {
            Add-DroverValidationIssue $Report 'Warning' 'DR-WL-007' 'Watchlist' $wlAlias 'Watchlist contains no items.' $wlSrc
        }
        else {
            $firstKeys = if ($wlItems[0] -is [System.Collections.IDictionary]) { @($wlItems[0].Keys) } else { @($wlItems[0].PSObject.Properties.Name) }
            $hasBlankCol = $false
            foreach ($fk in $firstKeys) { if ([string]::IsNullOrWhiteSpace([string]$fk)) { $hasBlankCol = $true; break } }
            if ($hasBlankCol) {
                Add-DroverValidationIssue $Report 'Error' 'DR-WL-010' 'Watchlist' $wlAlias 'Watchlist contains an empty or blank column header.' $wlSrc
            }
            $matchedKey = $firstKeys | Where-Object { $_ -ieq $wlKey } | Select-Object -First 1 -Wait
            if (-not $matchedKey) {
                Add-DroverValidationIssue $Report 'Error' 'DR-WL-003' 'Watchlist' $wlAlias "itemsSearchKey '$wlKey' does not exist in watchlist columns ($($firstKeys -join ', '))." $wlSrc
            }
            else {
                $seenSearchKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                $blankRows = 0; $dupKeys = 0
                foreach ($row in $wlItems) {
                    $val = if ($row -is [System.Collections.IDictionary]) { $row[$matchedKey] } else { $row.$matchedKey }
                    $strVal = if ($null -eq $val) { '' } else { ([string]$val).Trim() }
                    if ([string]::IsNullOrEmpty($strVal)) { $blankRows++ }
                    elseif (-not $seenSearchKeys.Add($strVal)) { $dupKeys++ }
                }
                if ($blankRows -gt 0) { Add-DroverValidationIssue $Report 'Error' 'DR-WL-005' 'Watchlist' $wlAlias "$blankRows row(s) have a missing or blank itemsSearchKey '$wlKey' value." $wlSrc }
                if ($dupKeys -gt 0) { Add-DroverValidationIssue $Report 'Warning' 'DR-WL-006' 'Watchlist' $wlAlias "Found $dupKeys duplicate itemsSearchKey '$wlKey' value(s)." $wlSrc }
            }
        }
    }
}

function Invoke-DroverValidateAutomationRule {
    param([object]$Rule, [PSCustomObject]$Report)
    $aName = [string](Get-DroverDictValue $Rule @('DisplayName') '')
    $aSrc = Get-DroverDictValue $Rule @('SourcePath') $null
    foreach ($problem in (Get-DroverContentKeyProblems 'AutomationRule' $aSrc)) { Add-DroverValidationIssue $Report 'Error' 'DR-LD-002' 'AutomationRule' $(if ($aName) { $aName } else { '(unnamed)' }) $problem $aSrc }
    $aOrder = [int](Get-DroverDictValue $Rule @('Order') 0)
    $aActions = Get-DroverDictList $Rule @('Actions')
    $aTrigOn = [string](Get-DroverDictValue $Rule @('TriggersOn') '')
    $aTrigWhen = [string](Get-DroverDictValue $Rule @('TriggersWhen') '')
    if ([string]::IsNullOrWhiteSpace($aName)) { Add-DroverValidationIssue $Report 'Error' 'DR-AU-001' 'AutomationRule' '(unnamed)' 'Automation rule displayName is required.' $aSrc }
    if ($aOrder -lt 1 -or $aOrder -gt 1000) { Add-DroverValidationIssue $Report 'Error' 'DR-AU-002' 'AutomationRule' $aName 'Order must be between 1 and 1000.' $aSrc }
    if ($aActions.Count -eq 0) { Add-DroverValidationIssue $Report 'Error' 'DR-AU-003' 'AutomationRule' $aName 'Automation rule must contain at least one action.' $aSrc }
    if (-not [string]::IsNullOrWhiteSpace($aTrigOn) -and $aTrigOn -notin @('Incidents', 'Alerts')) { Add-DroverValidationIssue $Report 'Error' 'DR-AU-004' 'AutomationRule' $aName "Invalid triggersOn '$aTrigOn'." $aSrc }
    if (-not [string]::IsNullOrWhiteSpace($aTrigWhen) -and $aTrigWhen -notin @('Created', 'Updated')) { Add-DroverValidationIssue $Report 'Error' 'DR-AU-004' 'AutomationRule' $aName "Invalid triggersWhen '$aTrigWhen'." $aSrc }
    $aExpires = Get-DroverDictValue $Rule @('ExpirationTimeUtc')
    $aWhen = [DateTimeOffset]::MinValue
    if ($aExpires -is [string] -and $aExpires.Trim() -and -not [DateTimeOffset]::TryParse($aExpires, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$aWhen)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-AU-004' 'AutomationRule' $aName "Invalid expirationTimeUtc '$aExpires' (expected ISO-8601, for example 2027-01-31T00:00:00Z)." $aSrc
    }
    # Azure rejects anything else, but only once part of the bundle is already deployed
    $oneOf = {
        param([string]$Field, [string]$Value, [string[]]$Allowed)
        if (-not [string]::IsNullOrWhiteSpace($Value) -and $Allowed -notcontains $Value.Trim()) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AU-009' 'AutomationRule' $aName "Invalid $Field '$Value'. Allowed: $($Allowed -join ', ')." $aSrc
        }
    }
    $seenOrders = [System.Collections.Generic.HashSet[string]]::new()
    for ($ai = 0; $ai -lt $aActions.Count; $ai++) {
        $act = $aActions[$ai]
        $actOrder = [string](Get-DroverDictValue $act @('order') 1)
        if (-not $seenOrders.Add($actOrder)) { Add-DroverValidationIssue $Report 'Warning' 'DR-AU-007' 'AutomationRule' $aName "Duplicate automation action order $actOrder." $aSrc }
        $actType = [string](Get-DroverDictValue $act @('actionType') 'ModifyProperties')
        # Settings sit in actionConfiguration (ARM form) or directly on the action (short form)
        $actCfg = Get-DroverDictValue $act @('actionConfiguration')
        $from = if ($null -ne $actCfg) { $actCfg } else { $act }
        if ($actType -ieq 'RunPlaybook') {
            if (-not ([string](Get-DroverDictValue $from @('logicAppResourceId') '')).TrimStart().StartsWith('/subscriptions/', [StringComparison]::OrdinalIgnoreCase)) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AU-005' 'AutomationRule' $aName "RunPlaybook action at actions[$ai] requires an ARM logicAppResourceId starting with '/subscriptions/'." $aSrc
            }
        }
        elseif ($actType -ieq 'AddIncidentTask') {
            $titleKey = if ($null -ne $actCfg) { 'title' } else { 'taskTitle' }
            if ([string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $from @($titleKey) ''))) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AU-006' 'AutomationRule' $aName "AddIncidentTask action at actions[$ai] requires a non-empty $titleKey." $aSrc
            }
            if ($aTrigOn -ieq 'Alerts') { Add-DroverValidationIssue $Report 'Error' 'DR-AU-006' 'AutomationRule' $aName "AddIncidentTask actions are only supported when triggersOn is 'Incidents'." $aSrc }
        }
        elseif ($actType -ieq 'ModifyProperties') {
            & $oneOf "actions[$ai].severity" (Get-DroverDictValue $from @('severity') '') @('High', 'Medium', 'Low', 'Informational')
            & $oneOf "actions[$ai].status" (Get-DroverDictValue $from @('status') '') @('New', 'Active', 'Closed')
            & $oneOf "actions[$ai].classification" (Get-DroverDictValue $from @('classification') '') @('Undetermined', 'TruePositive', 'BenignPositive', 'FalsePositive')
            & $oneOf "actions[$ai].classificationReason" (Get-DroverDictValue $from @('classificationReason') '') @('SuspiciousActivity', 'SuspiciousButExpected', 'IncorrectAlertLogic', 'InaccurateData')
            $sets = @('severity', 'status', 'classification', 'ownerObjectId', 'owner', 'labels' | Where-Object { @(Get-DroverDictList $from @($_) | ForEach-Object { $_ } | Where-Object { $_ }).Count -gt 0 })
            if ($sets.Count -eq 0) { Add-DroverValidationIssue $Report 'Warning' 'DR-AU-007' 'AutomationRule' $aName "ModifyProperties action at actions[$ai] does not set any incident properties or labels." $aSrc }
        }
        else {
            Add-DroverValidationIssue $Report 'Error' 'DR-AU-005' 'AutomationRule' $aName "Unsupported automation actionType '$actType' at actions[$ai] (allowed: ModifyProperties, RunPlaybook, AddIncidentTask)." $aSrc
        }
    }
    $aConds = Get-DroverDictList $Rule @('Conditions')
    for ($ci = 0; $ci -lt $aConds.Count; $ci++) {
        $cond = $aConds[$ci]
        $rawJson = [string](Get-DroverDictValue $cond @('RawJson', 'rawJson') '')
        if (-not [string]::IsNullOrWhiteSpace($rawJson)) {
            try {
                $parsedCond = ConvertFrom-DroverJson $rawJson
                if (-not ($parsedCond -is [System.Collections.IDictionary])) {
                    Add-DroverValidationIssue $Report 'Error' 'DR-AU-008' 'AutomationRule' $aName "conditions[$ci].rawJson must be a JSON object." $aSrc
                }
            }
            catch {
                Add-DroverValidationIssue $Report 'Error' 'DR-AU-008' 'AutomationRule' $aName "conditions[$ci].rawJson is not valid JSON: $($_.Exception.Message)" $aSrc
            }
            continue
        }
        $condProps = Get-DroverDictValue $cond @('conditionProperties')
        $propSrc = if ($condProps -is [System.Collections.IDictionary]) { $condProps } else { $cond }
        $condType = [string](Get-DroverDictValue $cond @('ConditionType', 'conditionType') '')
        & $oneOf "conditions[$ci].conditionType" $condType @('Property', 'PropertyChanged', 'PropertyArray', 'PropertyArrayChanged', 'Boolean')
        if ($condType -in 'PropertyArray', 'Boolean') {
            if ($null -eq $condProps) { Add-DroverValidationIssue $Report 'Error' 'DR-AU-008' 'AutomationRule' $aName "conditions[$ci] is of type '$condType', which has no short form. Give it as conditionProperties or rawJson." $aSrc }
            continue
        }
        $propName = [string](Get-DroverDictValue $propSrc @('propertyName', 'arrayType') '')
        $changeType = [string](Get-DroverDictValue $propSrc @('changeType') '')
        if ($condType -ieq 'PropertyArrayChanged' -and $propName.Trim()) {
            & $oneOf "conditions[$ci].propertyName" $propName @('Alerts', 'Comments', 'Labels', 'Tactics')
            & $oneOf "conditions[$ci].changeType" $changeType @('Added')
            continue
        }
        if ($condType -ieq 'PropertyChanged') { & $oneOf "conditions[$ci].changeType" $changeType @('ChangedFrom', 'ChangedTo') }
        $propVals = Get-DroverDictList $propSrc @('PropertyValues', 'propertyValues')
        if ([string]::IsNullOrWhiteSpace($propName)) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AU-008' 'AutomationRule' $aName "conditions[$ci] is missing required propertyName." $aSrc
        }
        elseif (($condType -ine 'PropertyChanged') -and $propVals.Count -eq 0) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AU-008' 'AutomationRule' $aName "conditions[$ci] ('$propName') requires at least one propertyValues entry." $aSrc
        }
        & $oneOf "conditions[$ci].operator" (Get-DroverDictValue $propSrc @('operator') '') @('Equals', 'NotEquals', 'Contains', 'NotContains', 'StartsWith', 'NotStartsWith', 'EndsWith', 'NotEndsWith')
    }
}

function Invoke-DroverValidateWorkbook {
    param([object]$Workbook, [PSCustomObject]$Report)
    $wbName = [string](Get-DroverDictValue $Workbook @('DisplayName') '')
    $wbSrc = Get-DroverDictValue $Workbook @('SourcePath') $null
    $sd = [string](Get-DroverDictValue $Workbook @('SerializedData') '')
    if ([string]::IsNullOrWhiteSpace($wbName)) { Add-DroverValidationIssue $Report 'Error' 'DR-WB-001' 'Workbook' '(unnamed)' 'Workbook displayName is required.' $wbSrc }
    if ([string]::IsNullOrWhiteSpace($sd)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-WB-002' 'Workbook' $wbName 'Workbook serializedData is required.' $wbSrc
    }
    else {
        try {
            $parsedWb = ConvertFrom-DroverJson $sd
            if (-not ($parsedWb -is [System.Collections.IDictionary])) {
                Add-DroverValidationIssue $Report 'Error' 'DR-WB-002' 'Workbook' $wbName 'Workbook serializedData must be a JSON object.' $wbSrc
            }
        }
        catch { Add-DroverValidationIssue $Report 'Error' 'DR-WB-002' 'Workbook' $wbName "Workbook serializedData is not valid JSON: $($_.Exception.Message)" $wbSrc }
    }
}

function Test-DroverExchangeUrlEntry {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $s = $Value.Trim()
    if ($s.Length -gt 2048 -or ($s -match '\s')) { return $false }
    if ($s.Contains('://')) {
        $schemeEnd = $s.IndexOf('://')
        $scheme = $s.Substring(0, $schemeEnd)
        if ($scheme -ine 'http' -and $scheme -ine 'https') { return $false }
        $s = $s.Substring($schemeEnd + 3)
        if ([string]::IsNullOrEmpty($s)) { return $false }
    }
    $cutIdx = $s.IndexOfAny([char[]]@('/', '?', '#'))
    $authority = if ($cutIdx -ge 0) { $s.Substring(0, $cutIdx) } else { $s }
    if ([string]::IsNullOrEmpty($authority)) { return $false }
    $colonIdx = $authority.LastIndexOf(':')
    $hostPart = $authority
    if ($colonIdx -ge 0) {
        $portStr = $authority.Substring($colonIdx + 1)
        $port = 0
        if (-not ([int]::TryParse($portStr, [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$port) -and $port -ge 1 -and $port -le 65535)) { return $false }
        $hostPart = $authority.Substring(0, $colonIdx)
    }
    $hostPart = $hostPart.TrimEnd('.')
    if ($hostPart.StartsWith('*.')) { $hostPart = $hostPart.Substring(2) }
    if ([string]::IsNullOrEmpty($hostPart) -or $hostPart.Length -gt 253 -or $hostPart.Contains('..') -or -not $hostPart.Contains('.')) { return $false }
    return ($hostPart -match '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$')
}

function Invoke-DroverValidateExchangeBlockEntry {
    param([object]$Entry, [PSCustomObject]$Report)
    $val = [string](Get-DroverDictValue $Entry @('Value') '')
    $listType = [string](Get-DroverDictValue $Entry @('ListType') 'Sender')
    $src = Get-DroverDictValue $Entry @('SourcePath') $null
    $disp = if ([string]::IsNullOrWhiteSpace($val)) { '(empty)' } else { $val }
    if ([string]::IsNullOrWhiteSpace($val)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-EX-001' 'ExchangeBlockDomain' $disp 'Exchange block entry value is required.' $src
        return
    }
    if ($listType -ieq 'Url') {
        if (-not (Test-DroverExchangeUrlEntry $val)) {
            Add-DroverValidationIssue $Report 'Error' 'DR-EX-001' 'ExchangeBlockDomain' $disp "Invalid Exchange URL block entry '$val' (expected a domain/host or http(s) URL, optional TABL wildcard)." $src
        }
    }
}

function Invoke-DroverValidateParser {
    param([object]$Parser, [PSCustomObject]$Report, [object]$SchemaCache = $null, [System.Collections.Generic.HashSet[string]]$SeenAliases = $null)
    $alias = [string](Get-DroverDictValue $Parser @('FunctionAlias') '')
    $pDispName = [string](Get-DroverDictValue $Parser @('DisplayName') '')
    $pSrc = Get-DroverDictValue $Parser @('SourcePath') $null
    $pQuery = [string](Get-DroverDictValue $Parser @('Query') '')
    $disp = if (-not [string]::IsNullOrWhiteSpace($alias)) { $alias } elseif (-not [string]::IsNullOrWhiteSpace($pDispName)) { $pDispName } else { '(unnamed)' }
    foreach ($problem in (Get-DroverContentKeyProblems 'KqlParser' $pSrc)) { Add-DroverValidationIssue $Report 'Error' 'DR-LD-002' 'KqlParser' $disp $problem $pSrc }
    if ([string]::IsNullOrWhiteSpace($alias)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-KP-001' 'KqlParser' $disp 'FunctionAlias is required.' $pSrc
    }
    elseif (-not ($alias -cmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\z')) {
        Add-DroverValidationIssue $Report 'Error' 'DR-KP-003' 'KqlParser' $disp "Invalid parser functionAlias '$alias' (must be a valid KQL identifier: letters, digits, underscore, starting with a letter or underscore)." $pSrc
    }
    elseif ($null -ne $SeenAliases -and -not $SeenAliases.Add($alias)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-KP-004' 'KqlParser' $disp "Duplicate parser functionAlias '$alias' in bundle." $pSrc
    }
    if ([string]::IsNullOrWhiteSpace($pQuery)) { Add-DroverValidationIssue $Report 'Error' 'DR-KP-002' 'KqlParser' $disp 'Parser query is required.' $pSrc }
    else { Test-DroverKqlStatic -Query $pQuery -ResourceType 'KqlParser' -ResourceName $disp -SourcePath $pSrc -Report $Report -SchemaCache $SchemaCache -FunctionParameters ([string](Get-DroverDictValue $Parser @('FunctionParameters') '')) }
}

function Invoke-DroverValidateBundle {
    param(
        [PSCustomObject]$Bundle,
        [object]$SchemaCache = $null,
        [object]$LiveClient = $null,
        [switch]$TestQuery
    )

    $report = New-DroverValidationReport
    $seenIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $seenNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($r in @($Bundle.AnalyticRules)) {
        Invoke-DroverValidateAnalyticRule -Rule $r -Report $report -SchemaCache $SchemaCache
        $rid = Resolve-DroverRuleId $r
        if (-not $seenIds.Add($rid)) { Add-DroverValidationIssue $report 'Error' 'DR-AR-009' 'AnalyticRule' $r.DisplayName "Duplicate resolved rule ID '$rid'." $r.SourcePath }
        if ($r.DisplayName -and -not $seenNames.Add($r.DisplayName)) { Add-DroverValidationIssue $report 'Warning' 'DR-AR-010' 'AnalyticRule' $r.DisplayName "Duplicate analytic rule displayName '$($r.DisplayName)'." $r.SourcePath }
    }

    $seenHuntNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $seenHuntIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($h in @($Bundle.HuntingQueries)) {
        Invoke-DroverValidateHuntingQuery -Hunt $h -Report $report -SchemaCache $SchemaCache
        # A solution has its queries as files and in its package, under different IDs
        $sameName = $h.DisplayName -and -not $seenHuntNames.Add($h.DisplayName)
        $huntId = Resolve-DroverSearchId $h 'hunt'
        if (-not $seenHuntIds.Add($huntId)) { Add-DroverValidationIssue $report 'Warning' 'DR-HQ-004' 'HuntingQuery' $h.DisplayName "Another hunting query has the same ID '$huntId', so only one of them stays deployed. Without an id, it comes from the name." (Get-DroverDictValue $h @('SourcePath')) }
        elseif ($sameName) { Add-DroverValidationIssue $report 'Warning' 'DR-HQ-004' 'HuntingQuery' $h.DisplayName "Duplicate hunting query displayName '$($h.DisplayName)'. Each one is deployed." (Get-DroverDictValue $h @('SourcePath')) }
    }

    foreach ($ind in @($Bundle.ThreatIntelIndicators)) {
        Invoke-DroverValidateThreatIntel -Indicator $ind -Report $report
    }

    $seenWlAliases = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($wl in @($Bundle.Watchlists)) {
        Invoke-DroverValidateWatchlist -Watchlist $wl -Report $report -SeenAliases $seenWlAliases
    }

    $seenAutomationIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($a in @($Bundle.AutomationRules)) {
        Invoke-DroverValidateAutomationRule -Rule $a -Report $report
        if ($null -eq $a) { continue }
        $aid = Resolve-DroverAutomationRuleId $a
        if (-not $seenAutomationIds.Add($aid)) { Add-DroverValidationIssue $report 'Error' 'DR-AU-010' 'AutomationRule' $a.DisplayName "Another automation rule has the same ID '$aid', so only one of them would stay deployed." (Get-DroverDictValue $a @('SourcePath')) }
    }

    foreach ($wb in (Get-DroverDictList $Bundle @('Workbooks'))) {
        Invoke-DroverValidateWorkbook -Workbook $wb -Report $report
    }

    $seenParserAliases = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @($Bundle.Parsers)) {
        Invoke-DroverValidateParser -Parser $p -Report $report -SchemaCache $SchemaCache -SeenAliases $seenParserAliases
    }

    foreach ($ex in (Get-DroverDictList $Bundle @('ExchangeBlockedDomains'))) {
        Invoke-DroverValidateExchangeBlockEntry -Entry $ex -Report $report
    }

    foreach ($w in @($Bundle.LoadWarnings)) {
        Add-DroverValidationIssue $report 'Warning' 'DR-LD-001' 'Bundle' $Bundle.Name $w
    }

    if ($TestQuery -and $LiveClient) {
        foreach ($r in @($Bundle.AnalyticRules)) {
            if ($r.Query -and ($r.Kind -ieq 'Scheduled' -or $r.Kind -ieq 'NRT')) {
                $res = Invoke-DroverClient -Client $LiveClient -Action 'TestQuery' -Payload @{ Kql = $r.Query }
                if (-not $res.Succeeded) { Add-DroverValidationIssue $report 'Error' 'DR-KQL-009' 'AnalyticRule' $r.DisplayName "Live Log Analytics -TestQuery failed: $($res.ErrorMessage)" $r.SourcePath }
            }
        }
    }

    return $report
}

function Invoke-DroverDefenderReadinessCheck {
    <# Content that changes behaviour in the unified Defender portal (https://learn.microsoft.com/azure/sentinel/move-to-defender). Same codes as the CLI. #>
    param([object[]]$Rules, [object[]]$AutomationRules = @())
    $r = New-DroverValidationReport
    foreach ($rule in $Rules) {
        if ($null -eq $rule) { continue }
        $add = { param([string]$Severity, [string]$Code, [string]$Message) Add-DroverValidationIssue $r $Severity $Code 'AnalyticRule' $rule.DisplayName $Message $rule.SourcePath }
        $kind = [string](Get-DroverCoalesce $rule.Kind '')
        if ($kind -ieq 'Fusion') {
            & $add 'Warning' 'DR-DEF-001' 'The Fusion rule is disabled on onboarding; the Defender XDR correlation engine replaces it. Remove it from source control so deploys do not re-enable it.'
        }
        elseif ($kind -ieq 'MicrosoftSecurityIncidentCreation') {
            & $add 'Error' 'DR-DEF-002' 'Microsoft incident creation rules are not supported in the Defender portal and are deactivated on onboarding. Defender XDR creates these incidents natively; delete the rule or tune with Defender alert tuning.'
        }
        elseif ($kind -in '', 'Scheduled', 'NRT') {
            $incident = $rule.IncidentConfiguration
            $grouping = Get-DroverDictValue $incident @('GroupingConfiguration')
            if ($rule.Enabled -and -not (ConvertTo-DroverBool (Get-DroverDictValue $incident @('CreateIncident')) $true)) {
                & $add 'Warning' 'DR-DEF-003' 'Alert-only rule (createIncident: false). Its alerts are not visible in the Defender portal; enable incident creation or route the alerts elsewhere.'
            }
            if (ConvertTo-DroverBool (Get-DroverDictValue $grouping @('Enabled')) $false) {
                if (ConvertTo-DroverBool (Get-DroverDictValue $grouping @('ReopenClosedIncident')) $false) {
                    & $add 'Info' 'DR-DEF-004' 'reopenClosedIncident is ignored in the Defender portal: new alerts create new incidents instead.'
                }
                & $add 'Info' 'DR-DEF-005' 'Alert grouping is controlled by the Defender XDR correlation engine after onboarding; incidents may be merged differently.'
            }
        }
    }

    foreach ($auto in $AutomationRules) {
        if ($null -eq $auto) { continue }
        $name = [string](Get-DroverDictValue $auto @('DisplayName') ''); $path = Get-DroverDictValue $auto @('SourcePath')
        $add = { param([string]$Severity, [string]$Code, [string]$Message) Add-DroverValidationIssue $r $Severity $Code 'AutomationRule' $name $Message $path }
        # Conditions can nest (Boolean groups), so walk them all
        $pending = [System.Collections.Generic.Queue[object]]::new()
        foreach ($cond in (Get-DroverDictList $auto @('Conditions'))) {
            $raw = [string](Get-DroverDictValue $cond @('RawJson') '')
            if ($raw.Trim()) { try { $pending.Enqueue((ConvertFrom-DroverJson $raw)) } catch { Write-DroverVerbose "Unreadable condition on '$name': $($_.Exception.Message)" } }
            else { $pending.Enqueue($cond) }
        }
        while ($pending.Count -gt 0) {
            $cond = $pending.Dequeue()
            $body = Get-DroverDictValue $cond @('conditionProperties')
            if ($null -eq $body) { $body = $cond }
            foreach ($inner in (Get-DroverDictList $body @('innerConditions'))) { if ($null -ne $inner) { $pending.Enqueue($inner) } }
            switch ([string](Get-DroverDictValue $body @('propertyName') '')) {
                'IncidentProviderName' { & $add 'Error' 'DR-DEF-010' "Condition on IncidentProviderName: every incident's provider becomes 'Microsoft XDR', so this rule will start matching Defender XDR incidents too. Condition on IncidentRelatedAnalyticRuleIds instead." }
                'IncidentDescription' { & $add 'Error' 'DR-DEF-011' 'Condition on IncidentDescription: SecurityIncident no longer has a Description after onboarding, so this rule stops matching.' }
                'IncidentTitle' { & $add 'Warning' 'DR-DEF-012' 'Condition on IncidentTitle: correlation can rename incidents in the Defender portal. Prefer IncidentRelatedAnalyticRuleIds plus incident tags.' }
                'IncidentUpdatedBySource' {
                    $values = Get-DroverDictList $body @('propertyValues')
                    if (@($values | Where-Object { [string]$_ -match '365|Defender' }).Count -gt 0) { & $add 'Warning' 'DR-DEF-013' "Updated-by value 'Microsoft 365 Defender' is replaced by 'Other' after onboarding." }
                }
            }
        }
        if ([string](Get-DroverDictValue $auto @('TriggersOn') '') -ieq 'Alerts') {
            & $add 'Info' 'DR-DEF-014' 'Alert-trigger automation only acts on Sentinel alerts in the Defender portal; use the Enhanced Alert Trigger for Defender XDR alerts.'
        }
        $actions = Get-DroverDictList $auto @('Actions')
        if ([string](Get-DroverDictValue $auto @('TriggersWhen') '') -ieq 'Updated' -and @($actions | Where-Object { [string](Get-DroverDictValue $_ @('actionType') '') -ieq 'RunPlaybook' }).Count -gt 0) {
            & $add 'Info' 'DR-DEF-015' 'Incident-update triggers are batched (5-10 minutes) in the Defender portal; intermediate state changes are not delivered to the playbook.'
        }
    }
    return $r
}

function Invoke-DroverUpstreamCheck {
    <#
    Checks vendor rules against a workspace. An error means the query cannot run here, so the rule belongs on the skip list.
    A table that is not ingested yet is a warning: the rule would deploy and stay silent. -StrictTables makes that an error.
    #>
    param(
        [object[]]$Rules,
        [object]$SchemaCache,
        [switch]$Gcc,
        [string[]]$Functions = @(),
        [switch]$StrictTables
    )
    $known = @(if ($SchemaCache -and $SchemaCache.Tables) { Get-DroverSchemaTableNames $SchemaCache })
    $verdicts = [System.Collections.Generic.List[object]]::new()
    foreach ($rule in $Rules) {
        $rep = New-DroverValidationReport
        $deps = Get-DroverKqlDependencies $rule.Query
        # An empty export means the tables are unknown, not that there are none
        $missing = @(if ($known.Count -gt 0) { (Resolve-DroverLocalTables $deps $known $Functions).Missing })

        $checks = New-DroverValidationReport
        Invoke-DroverValidateAnalyticRule -Rule $rule -Report $checks -SchemaCache $(if ($known.Count -gt 0) { $SchemaCache } else { $null })
        # Missing tables are reported below, where parsers called by bare name are known not to be tables
        foreach ($i in $checks.Issues) { if ($i.Severity -ne 'Info' -and $i.Message -notlike 'Table ''*'' not found in workspace schema cache.') { $rep.Issues.Add($i) } }

        foreach ($t in $missing) {
            Add-DroverValidationIssue $rep $(if ($StrictTables) { 'Error' } else { 'Warning' }) 'DR-UP-001' 'AnalyticRule' $rule.DisplayName "Table '$t' does not exist in this workspace. The rule would deploy but never fire until its connector is installed." $rule.SourcePath
        }
        if ($Gcc) {
            $defender = @($deps.Tables | Where-Object { $script:DroverDefenderTables.Contains($_) })
            $sentinel = @($deps.Tables | Where-Object { -not $script:DroverDefenderTables.Contains($_) -and $_ -notin 'ThreatIntelIndicators', 'ThreatIntelligenceIndicator', 'Watchlist' })
            if ($defender.Count -gt 0 -and $sentinel.Count -gt 0) {
                Add-DroverValidationIssue $rep 'Error' 'DR-UP-002' 'AnalyticRule' $rule.DisplayName "Joins Defender XDR tables ($($defender -join ', ')) with Sentinel tables. Not supported in GCC environments." $rule.SourcePath
            }
        }
        $verdicts.Add([PSCustomObject]@{
            PSTypeName      = 'Drover.UpstreamRuleVerdict'
            RuleId          = Resolve-DroverRuleId $rule
            DisplayName     = $rule.DisplayName
            SourcePath      = $rule.SourcePath
            TemplateVersion = $rule.TemplateVersion
            Blocking        = ($rep.ErrorCount -gt 0)
            Issues          = $rep.Issues.ToArray()
        })
    }
    return , $verdicts.ToArray()
}

function ConvertTo-DroverSkipList {
    param([object[]]$Verdicts)
    $lines = @($Verdicts | Where-Object Blocking | Sort-Object DisplayName | ForEach-Object {
        $code = @($_.Issues | Where-Object { $_.Severity -eq 'Error' } | ForEach-Object { $_.Code })[0]
        "$(([string]$_.RuleId -replace '[\r\n]+', ' ').Trim())  # $(([string]$_.DisplayName -replace '[\r\n]+', ' ').Trim()): $code"
    })
    return (@("# Drover upstream skip list: rules that failed the upstream check. Remove a line once the rule is fixed.") + $lines -join "`n") + "`n"
}
