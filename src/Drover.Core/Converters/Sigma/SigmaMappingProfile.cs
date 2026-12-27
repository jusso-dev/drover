using Drover.Core.Models;

namespace Drover.Core.Converters.Sigma;

public sealed class SigmaLogSourceMapping
{
    private Dictionary<string, string> _fieldMappings = new(StringComparer.OrdinalIgnoreCase);
    private List<EntityMappingDefinition> _defaultEntities = [];
    public string Table { get; set; } = string.Empty;
    public string? FilterPredicate { get; set; }
    public Dictionary<string, string> FieldMappings { get => _fieldMappings; set => _fieldMappings = DroverInternal.EnsureOrdinalIgnoreCase(value); }
    public List<EntityMappingDefinition> DefaultEntities { get => _defaultEntities; set => _defaultEntities = value ?? []; }
}

public sealed class SigmaMappingOverrideFile
{
    private Dictionary<string, SigmaLogSourceMapping> _logSources = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, string> _globalFieldMappings = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, SigmaLogSourceMapping> LogSources { get => _logSources; set => _logSources = DroverInternal.EnsureOrdinalIgnoreCase(value); }
    public Dictionary<string, string> GlobalFieldMappings { get => _globalFieldMappings; set => _globalFieldMappings = DroverInternal.EnsureOrdinalIgnoreCase(value); }
}

public sealed class SigmaMappingProfile
{
    private static readonly SigmaMappingProfile NativeSingleton = BuildNative();
    private static readonly SigmaMappingProfile XdrSingleton = BuildXdr();
    private static readonly SigmaMappingProfile AsimSingleton = BuildAsim();

    public string Name { get; }
    private readonly Dictionary<string, SigmaLogSourceMapping> _logSources;
    private readonly Dictionary<string, string> _globalFields;
    private readonly SigmaLogSourceMapping _fallback;

    private SigmaMappingProfile(string name, Dictionary<string, SigmaLogSourceMapping>? logSources = null, Dictionary<string, string>? globalFields = null)
    {
        Name = name;
        _logSources = logSources is not null ? new(logSources, StringComparer.OrdinalIgnoreCase) : new(StringComparer.OrdinalIgnoreCase);
        _globalFields = globalFields is not null ? new(globalFields, StringComparer.OrdinalIgnoreCase) : new(StringComparer.OrdinalIgnoreCase);
        _fallback = new() { Table = name.Equals("DefenderXDR", StringComparison.OrdinalIgnoreCase) ? "DeviceEvents" : "SecurityEvent", FieldMappings = _globalFields };
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
    public bool IsFallback(SigmaLogSourceMapping mapping) => ReferenceEquals(mapping, _fallback);

    [System.Runtime.CompilerServices.SkipLocalsInit]
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    public SigmaLogSourceMapping Resolve(string? category, string? product, string? service) =>
        ResolveSpan(category.AsSpan(), product.AsSpan(), service.AsSpan());

    [System.Runtime.CompilerServices.SkipLocalsInit]
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    internal SigmaLogSourceMapping ResolveSpan(ReadOnlySpan<char> category, ReadOnlySpan<char> product, ReadOnlySpan<char> service)
    {
        var hasP = !product.IsWhiteSpace();
        var hasS = !service.IsWhiteSpace();
        var hasC = !category.IsWhiteSpace();
        var span = _logSources.GetAlternateLookup<ReadOnlySpan<char>>();
        Span<char> keyBuf = stackalloc char[128];
        if (hasP && hasS && product.Length + 1 + service.Length <= 128)
        {
            product.CopyTo(keyBuf); keyBuf[product.Length] = '/'; service.CopyTo(keyBuf[(product.Length + 1)..]);
            if (span.TryGetValue(keyBuf[..(product.Length + 1 + service.Length)], out var m0)) return m0;
        }
        else if (hasP && hasS && _logSources.TryGetValue($"{product}/{service}", out var m0b)) return m0b;
        if (hasP && hasC && product.Length + 1 + category.Length <= 128)
        {
            product.CopyTo(keyBuf); keyBuf[product.Length] = '/'; category.CopyTo(keyBuf[(product.Length + 1)..]);
            if (span.TryGetValue(keyBuf[..(product.Length + 1 + category.Length)], out var m1)) return m1;
        }
        else if (hasP && hasC && _logSources.TryGetValue($"{product}/{category}", out var m1b)) return m1b;
        if (hasC && span.TryGetValue(category, out var m)) return m;
        if (hasS && span.TryGetValue(service, out m)) return m;
        if (hasP && span.TryGetValue(product, out m)) return m;
        return _fallback;
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
    public string MapField(SigmaLogSourceMapping source, string sigmaField) =>
        source.FieldMappings.TryGetValue(sigmaField, out var m) ? m
        : _globalFields.TryGetValue(sigmaField, out var g) ? g : sigmaField;

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
    internal string MapFieldSpan(SigmaLogSourceMapping source, ReadOnlySpan<char> sigmaField) =>
        source.FieldMappings.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(sigmaField, out var m) ? m
        : _globalFields.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(sigmaField, out var g) ? g : sigmaField.ToString();

    public void ApplyOverrides(string yamlOrJsonContent)
    {
        SigmaMappingOverrideFile? overrides;
        try { overrides = DroverInternal.YamlCamel.Deserialize<SigmaMappingOverrideFile>(yamlOrJsonContent); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new InvalidDataException($"Failed to parse Sigma mapping override file: {ex.Message}", ex);
        }
        if (overrides is null) return;
        foreach (var (k, v) in overrides.GlobalFieldMappings)
            if (!string.IsNullOrWhiteSpace(k) && !string.IsNullOrWhiteSpace(v)) _globalFields[k] = v;
        foreach (var (k, v) in overrides.LogSources)
        {
            if (string.IsNullOrWhiteSpace(k) || v is null) continue;
            if (string.IsNullOrWhiteSpace(v.Table))
            {
                if (!_logSources.TryGetValue(k, out var existing))
                    throw new InvalidDataException($"Sigma mapping override for new log source '{k}' must specify a non-empty 'table'.");
                var merged = new SigmaLogSourceMapping
                {
                    Table = existing.Table,
                    FilterPredicate = !string.IsNullOrWhiteSpace(v.FilterPredicate) ? v.FilterPredicate : existing.FilterPredicate,
                    FieldMappings = new Dictionary<string, string>(existing.FieldMappings, StringComparer.OrdinalIgnoreCase),
                    DefaultEntities = v.DefaultEntities.Count > 0 ? [.. v.DefaultEntities] : [.. existing.DefaultEntities]
                };
                foreach (var (fk, fv) in v.FieldMappings) merged.FieldMappings[fk] = fv;
                _logSources[k] = merged;
            }
            else
            {
                v.FieldMappings = DroverInternal.EnsureOrdinalIgnoreCase(v.FieldMappings);
                _logSources[k] = v;
            }
        }
    }

    internal static SigmaMappingProfile GetShared(string? profileName) =>
        (profileName?.Trim().ToLowerInvariant()) switch
        {
            "defenderxdr" or "mde" or "defender" => XdrSingleton,
            "asim" => AsimSingleton,
            _ => NativeSingleton
        };

    public static SigmaMappingProfile Create(string? profileName)
    {
        var s = GetShared(profileName);
        return new(s.Name, s._logSources, s._globalFields);
    }

    private static EntityMappingDefinition E(string type, string id, string col) =>
        new() { EntityType = type, FieldMappings = [new() { Identifier = id, ColumnName = col }] };

    private void Add(string[] keys, string table, string? filter, (string K, string V)[] fields, EntityMappingDefinition[]? entities = null)
    {
        var m = new SigmaLogSourceMapping { Table = table, FilterPredicate = filter, DefaultEntities = entities is null ? [] : [.. entities] };
        foreach (var (k, v) in fields) m.FieldMappings[k] = v;
        foreach (var key in keys) _logSources[key] = m;
    }

    private static SigmaMappingProfile BuildNative()
    {
        var p = new SigmaMappingProfile("SentinelNative");
        foreach (var (k, v) in new[] { ("EventID", "EventID"), ("Computer", "Computer"), ("ComputerName", "Computer"), ("User", "Account"), ("TargetUserName", "TargetUserName"), ("SubjectUserName", "SubjectUserName"), ("IpAddress", "IpAddress"), ("SourceIp", "SourceIP"), ("DestinationIp", "DestinationIP") })
            p._globalFields[k] = v;

        p.Add(["windows/process_creation", "process_creation"], "SecurityEvent", "EventID == 4688",
            [("Image", "NewProcessName"), ("NewProcessName", "NewProcessName"), ("ParentImage", "ParentProcessName"), ("ParentProcessName", "ParentProcessName"), ("CommandLine", "CommandLine"), ("ParentCommandLine", "CommandLine"), ("User", "Account"), ("SubjectUserName", "SubjectUserName"), ("OriginalFileName", "Process"), ("IntegrityLevel", "MandatoryLabel"), ("Computer", "Computer")],
            [E("Host", "HostName", "Computer"), E("Account", "FullName", "Account"), E("Process", "CommandLine", "CommandLine")]);

        p.Add(["windows/security"], "SecurityEvent", null,
            [("EventID", "EventID"), ("TargetUserName", "TargetUserName"), ("SubjectUserName", "SubjectUserName"), ("LogonType", "LogonType"), ("IpAddress", "IpAddress"), ("WorkstationName", "WorkstationName"), ("ServiceName", "ServiceName"), ("Status", "Status")],
            [E("Host", "HostName", "Computer"), E("Account", "FullName", "Account")]);

        p.Add(["windows/powershell", "ps_script", "windows/ps_script"], "Event", "EventLog == 'Microsoft-Windows-PowerShell/Operational'",
            [("ScriptBlockText", "RenderedDescription"), ("Payload", "RenderedDescription"), ("HostApplication", "RenderedDescription"), ("EventID", "EventID")],
            [E("Host", "HostName", "Computer")]);

        p.Add(["windows/ps_module", "ps_module"], "Event", "EventLog == 'Microsoft-Windows-PowerShell/Operational' and EventID == 4103",
            [("Payload", "RenderedDescription"), ("ContextInfo", "RenderedDescription"), ("EventID", "EventID")],
            [E("Host", "HostName", "Computer")]);

        p.Add(["windows/ps_classic_start", "ps_classic_start", "windows/ps_classic_provider_start"], "Event", "EventLog == 'Windows PowerShell'",
            [("Data", "RenderedDescription"), ("EventID", "EventID")],
            [E("Host", "HostName", "Computer")]);

        p.Add(["windows/sysmon"], "Event", "Source == 'Microsoft-Windows-Sysmon'",
            [("EventID", "EventID"), ("Image", "RenderedDescription"), ("CommandLine", "RenderedDescription"), ("TargetFilename", "RenderedDescription")],
            [E("Host", "HostName", "Computer")]);

        p.Add(["azure/signinlogs"], "SigninLogs", null,
            [("ResultType", "ResultType"), ("UserPrincipalName", "UserPrincipalName"), ("AppDisplayName", "AppDisplayName"), ("IPAddress", "IPAddress"), ("ConditionalAccessStatus", "ConditionalAccessStatus"), ("RiskLevelDuringSignIn", "RiskLevelDuringSignIn")],
            [E("Account", "FullName", "UserPrincipalName"), E("IP", "Address", "IPAddress")]);

        p.Add(["azure/auditlogs"], "AuditLogs", null,
            [("properties.message", "OperationName"), ("OperationName", "OperationName"), ("Category", "Category"), ("Result", "Result"), ("InitiatedBy", "InitiatedBy")]);

        p.Add(["azure/pim"], "AuditLogs", "Category == 'RoleManagement'",
            [("properties.message", "OperationName"), ("OperationName", "OperationName"), ("Result", "Result"), ("InitiatedBy", "InitiatedBy")]);

        p.Add(["azure/riskdetection"], "AADUserRiskEvents", null,
            [("riskEventType", "RiskEventType"), ("riskLevel", "RiskLevel"), ("userPrincipalName", "UserPrincipalName"), ("ipAddress", "IpAddress")],
            [E("Account", "FullName", "UserPrincipalName"), E("IP", "Address", "IpAddress")]);

        p.Add(["azure/activitylogs"], "AzureActivity", null,
            [("operationName", "OperationNameValue"), ("OperationName", "OperationNameValue"), ("Caller", "Caller"), ("CallerIpAddress", "CallerIpAddress"), ("ActivityStatus", "ActivityStatusValue")],
            [E("Account", "FullName", "Caller"), E("IP", "Address", "CallerIpAddress")]);

        p.Add(["office365/exchange", "m365/exchange", "m365/threat_detection", "office365/threat_detection"], "OfficeActivity", "OfficeWorkload == 'Exchange'",
            [("Operation", "Operation"), ("UserId", "UserId"), ("ClientIP", "ClientIP"), ("Parameters", "Parameters")],
            [E("Account", "FullName", "UserId"), E("IP", "Address", "ClientIP")]);

        p.Add(["dns_query", "dns", "windows/dns_query"], "DnsEvents", null,
            [("QueryName", "Name"), ("query", "Name"), ("QueryType", "QueryType"), ("ClientIP", "ClientIP")],
            [E("DNS", "DomainName", "Name"), E("IP", "Address", "ClientIP")]);

        p.Add(["aws/cloudtrail"], "AWSCloudTrail", null,
            [("eventSource", "EventSource"), ("eventName", "EventName"), ("userIdentity.type", "UserIdentityType"), ("userIdentity.arn", "UserIdentityArn"), ("sourceIPAddress", "SourceIpAddress"), ("errorCode", "ErrorCode")],
            [E("IP", "Address", "SourceIpAddress")]);

        p.Add(["firewall"], "CommonSecurityLog", null,
            [("src_ip", "SourceIP"), ("dst_ip", "DestinationIP"), ("src_port", "SourcePort"), ("dst_port", "DestinationPort"), ("action", "DeviceAction")],
            [E("IP", "Address", "SourceIP")]);

        p.Add(["proxy"], "CommonSecurityLog", null,
            [("c-uri", "RequestURL"), ("cs-host", "DestinationHostName"), ("cs-method", "RequestMethod"), ("c-useragent", "RequestClientApplication"), ("c-ip", "SourceIP"), ("r-ip", "DestinationIP")],
            [E("URL", "Url", "RequestURL"), E("IP", "Address", "SourceIP")]);

        p.Add(["linux/auditd", "linux"], "Syslog", null,
            [("type", "SyslogMessage"), ("exe", "SyslogMessage"), ("comm", "ProcessName"), ("key", "SyslogMessage")],
            [E("Host", "HostName", "Computer")]);

        p.Add(["webserver"], "W3CIISLog", null,
            [("cs-uri-stem", "csUriStem"), ("cs-uri-query", "csUriQuery"), ("cs-method", "csMethod"), ("cs-user-agent", "csUserAgent"), ("c-ip", "cIP"), ("sc-status", "scStatus")]);

        return p;
    }

    private static SigmaMappingProfile BuildXdr()
    {
        var x = new SigmaMappingProfile("DefenderXDR", NativeSingleton._logSources);
        x.Add(["windows/process_creation", "linux/process_creation", "macos/process_creation", "process_creation"], "DeviceProcessEvents", null,
            [("Image", "FolderPath"), ("OriginalFileName", "ProcessVersionInfoOriginalFileName"), ("Product", "ProcessVersionInfoProductName"), ("Description", "ProcessVersionInfoFileDescription"), ("CommandLine", "ProcessCommandLine"), ("ParentImage", "InitiatingProcessFolderPath"), ("ParentCommandLine", "InitiatingProcessCommandLine"), ("User", "AccountName"), ("Hashes", "SHA256"), ("sha256", "SHA256"), ("md5", "MD5"), ("sha1", "SHA1"), ("IntegrityLevel", "ProcessIntegrityLevel"), ("CurrentDirectory", "FolderPath"), ("Computer", "DeviceName")],
            [E("Host", "HostName", "DeviceName"), E("Account", "Name", "AccountName"), E("Process", "CommandLine", "ProcessCommandLine")]);

        x.Add(["windows/network_connection", "linux/network_connection", "macos/network_connection", "network_connection"], "DeviceNetworkEvents", null,
            [("Image", "InitiatingProcessFolderPath"), ("DestinationIp", "RemoteIP"), ("DestinationPort", "RemotePort"), ("DestinationHostname", "RemoteUrl"), ("SourceIp", "LocalIP"), ("SourcePort", "LocalPort"), ("User", "InitiatingProcessAccountName")],
            [E("Host", "HostName", "DeviceName"), E("IP", "Address", "RemoteIP")]);

        x.Add(["windows/dns_query", "linux/dns_query", "macos/dns_query", "dns_query", "dns"], "DeviceNetworkEvents", "ActionType == 'DnsConnectionInspected'",
            [("QueryName", "RemoteUrl"), ("query", "RemoteUrl"), ("Image", "InitiatingProcessFolderPath"), ("ClientIP", "LocalIP"), ("DestinationIp", "RemoteIP")],
            [E("Host", "HostName", "DeviceName"), E("DNS", "DomainName", "RemoteUrl")]);

        x.Add(["windows/file_event", "linux/file_event", "macos/file_event", "file_event"], "DeviceFileEvents", null,
            [("TargetFilename", "FolderPath"), ("Image", "InitiatingProcessFolderPath"), ("User", "InitiatingProcessAccountName"), ("Hashes", "SHA256")],
            [E("Host", "HostName", "DeviceName"), E("File", "Name", "FileName")]);

        x.Add(["windows/registry_set", "windows/registry_event", "windows/registry_add", "registry_set", "registry_event"], "DeviceRegistryEvents", null,
            [("TargetObject", "RegistryKey"), ("Details", "RegistryValueData"), ("Image", "InitiatingProcessFolderPath"), ("EventType", "ActionType")],
            [E("Host", "HostName", "DeviceName"), E("RegistryKey", "Key", "RegistryKey")]);

        x.Add(["windows/image_load", "linux/image_load", "macos/image_load", "image_load"], "DeviceImageLoadEvents", null,
            [("ImageLoaded", "FolderPath"), ("Image", "InitiatingProcessFolderPath"), ("Signed", "IsSigned"), ("Hashes", "SHA256")],
            [E("Host", "HostName", "DeviceName"), E("File", "Name", "FileName")]);
        return x;
    }

    private static SigmaMappingProfile BuildAsim()
    {
        var a = new SigmaMappingProfile("ASIM", NativeSingleton._logSources);
        a.Add(["windows/process_creation", "process_creation"], "_Im_ProcessCreate", null,
            [("Image", "TargetProcessName"), ("CommandLine", "TargetProcessCommandLine"), ("ParentImage", "ActingProcessName"), ("ParentCommandLine", "ActingProcessCommandLine"), ("User", "TargetUsername"), ("OriginalFileName", "TargetProcessFilename"), ("Computer", "DvcHostname")],
            [E("Host", "HostName", "DvcHostname"), E("Account", "FullName", "TargetUsername"), E("Process", "CommandLine", "TargetProcessCommandLine")]);

        a.Add(["dns_query", "dns", "windows/dns_query"], "_Im_Dns", null,
            [("QueryName", "DnsQuery"), ("query", "DnsQuery"), ("QueryType", "DnsQueryTypeName"), ("ClientIP", "SrcIpAddr")],
            [E("DNS", "DomainName", "DnsQuery"), E("IP", "Address", "SrcIpAddr")]);

        a.Add(["firewall", "network_connection", "windows/network_connection"], "_Im_NetworkSession", null,
            [("SourceIp", "SrcIpAddr"), ("DestinationIp", "DstIpAddr"), ("SourcePort", "SrcPortNumber"), ("DestinationPort", "DstPortNumber"), ("src_ip", "SrcIpAddr"), ("dst_ip", "DstIpAddr")],
            [E("IP", "Address", "DstIpAddr")]);
        return a;
    }
}
