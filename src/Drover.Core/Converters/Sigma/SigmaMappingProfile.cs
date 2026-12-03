using Drover.Core.Models;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace Drover.Core.Converters.Sigma;

public sealed class SigmaLogSourceMapping
{
    public string Table { get; set; } = string.Empty;
    public string? FilterPredicate { get; set; }
    public Dictionary<string, string> FieldMappings { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<EntityMappingDefinition> DefaultEntities { get; set; } = [];
}

public sealed class SigmaMappingOverrideFile
{
    public Dictionary<string, SigmaLogSourceMapping> LogSources { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> GlobalFieldMappings { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed class SigmaMappingProfile
{
    public string Name { get; }
    private readonly Dictionary<string, SigmaLogSourceMapping> _logSources = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _globalFields = new(StringComparer.OrdinalIgnoreCase);

    private SigmaMappingProfile(string name) => Name = name;

    public SigmaLogSourceMapping Resolve(string? category, string? product, string? service)
    {
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(product) && !string.IsNullOrWhiteSpace(service))
            candidates.Add($"{product}/{service}");
        if (!string.IsNullOrWhiteSpace(product) && !string.IsNullOrWhiteSpace(category))
            candidates.Add($"{product}/{category}");
        if (!string.IsNullOrWhiteSpace(category))
            candidates.Add(category);
        if (!string.IsNullOrWhiteSpace(service))
            candidates.Add(service);
        if (!string.IsNullOrWhiteSpace(product))
            candidates.Add(product);

        foreach (var key in candidates)
        {
            if (_logSources.TryGetValue(key, out var mapping))
            {
                return mapping;
            }
        }

        // Sensible fallback
        return new SigmaLogSourceMapping
        {
            Table = Name.Equals("DefenderXDR", StringComparison.OrdinalIgnoreCase) ? "DeviceEvents" : "SecurityEvent",
            FieldMappings = new Dictionary<string, string>(_globalFields, StringComparer.OrdinalIgnoreCase)
        };
    }

    public string MapField(SigmaLogSourceMapping source, string sigmaField)
    {
        if (source.FieldMappings.TryGetValue(sigmaField, out var mapped))
            return mapped;
        if (_globalFields.TryGetValue(sigmaField, out var globalMapped))
            return globalMapped;
        return sigmaField;
    }

    public void ApplyOverrides(string yamlOrJsonContent)
    {
        var deserializer = new DeserializerBuilder()
            .WithNamingConvention(CamelCaseNamingConvention.Instance)
            .IgnoreUnmatchedProperties()
            .Build();

        var overrides = deserializer.Deserialize<SigmaMappingOverrideFile>(yamlOrJsonContent);
        if (overrides is null) return;

        foreach (var kvp in overrides.GlobalFieldMappings)
        {
            _globalFields[kvp.Key] = kvp.Value;
        }

        foreach (var kvp in overrides.LogSources)
        {
            _logSources[kvp.Key] = kvp.Value;
        }
    }

    public static SigmaMappingProfile Create(string? profileName)
    {
        return (profileName?.Trim().ToLowerInvariant()) switch
        {
            "defenderxdr" or "mde" or "defender" => CreateDefenderXdr(),
            "asim" => CreateAsim(),
            _ => CreateSentinelNative()
        };
    }

    private static SigmaMappingProfile CreateSentinelNative()
    {
        var p = new SigmaMappingProfile("SentinelNative");

        p._globalFields["EventID"] = "EventID";
        p._globalFields["Computer"] = "Computer";
        p._globalFields["ComputerName"] = "Computer";
        p._globalFields["User"] = "Account";
        p._globalFields["TargetUserName"] = "TargetUserName";
        p._globalFields["SubjectUserName"] = "SubjectUserName";
        p._globalFields["IpAddress"] = "IpAddress";
        p._globalFields["SourceIp"] = "SourceIP";
        p._globalFields["DestinationIp"] = "DestinationIP";

        var processCreation = new SigmaLogSourceMapping
        {
            Table = "SecurityEvent",
            FilterPredicate = "EventID == 4688",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["Image"] = "NewProcessName",
                ["NewProcessName"] = "NewProcessName",
                ["ParentImage"] = "ParentProcessName",
                ["ParentProcessName"] = "ParentProcessName",
                ["CommandLine"] = "CommandLine",
                ["ParentCommandLine"] = "CommandLine",
                ["User"] = "Account",
                ["SubjectUserName"] = "SubjectUserName",
                ["OriginalFileName"] = "Process",
                ["IntegrityLevel"] = "MandatoryLabel",
                ["Computer"] = "Computer"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Host",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "HostName", ColumnName = "Computer" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "Account",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "FullName", ColumnName = "Account" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "Process",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "CommandLine", ColumnName = "CommandLine" }]
                }
            ]
        };

        p._logSources["windows/process_creation"] = processCreation;
        p._logSources["process_creation"] = processCreation;

        p._logSources["windows/security"] = new SigmaLogSourceMapping
        {
            Table = "SecurityEvent",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["EventID"] = "EventID",
                ["TargetUserName"] = "TargetUserName",
                ["SubjectUserName"] = "SubjectUserName",
                ["LogonType"] = "LogonType",
                ["IpAddress"] = "IpAddress",
                ["WorkstationName"] = "WorkstationName",
                ["ServiceName"] = "ServiceName",
                ["Status"] = "Status"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Host",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "HostName", ColumnName = "Computer" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "Account",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "FullName", ColumnName = "Account" }]
                }
            ]
        };

        p._logSources["windows/powershell"] = new SigmaLogSourceMapping
        {
            Table = "Event",
            FilterPredicate = "EventLog == 'Microsoft-Windows-PowerShell/Operational'",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["ScriptBlockText"] = "RenderedDescription",
                ["Payload"] = "RenderedDescription",
                ["HostApplication"] = "RenderedDescription",
                ["EventID"] = "EventID"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Host",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "HostName", ColumnName = "Computer" }]
                }
            ]
        };
        p._logSources["ps_script"] = p._logSources["windows/powershell"];
        p._logSources["windows/ps_script"] = p._logSources["windows/powershell"];

        p._logSources["azure/signinlogs"] = new SigmaLogSourceMapping
        {
            Table = "SigninLogs",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["ResultType"] = "ResultType",
                ["UserPrincipalName"] = "UserPrincipalName",
                ["AppDisplayName"] = "AppDisplayName",
                ["IPAddress"] = "IPAddress",
                ["ConditionalAccessStatus"] = "ConditionalAccessStatus",
                ["RiskLevelDuringSignIn"] = "RiskLevelDuringSignIn"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Account",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "FullName", ColumnName = "UserPrincipalName" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "IP",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Address", ColumnName = "IPAddress" }]
                }
            ]
        };

        p._logSources["azure/auditlogs"] = new SigmaLogSourceMapping
        {
            Table = "AuditLogs",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["properties.message"] = "OperationName",
                ["OperationName"] = "OperationName",
                ["Category"] = "Category",
                ["Result"] = "Result",
                ["InitiatedBy"] = "InitiatedBy"
            }
        };

        p._logSources["azure/activitylogs"] = new SigmaLogSourceMapping
        {
            Table = "AzureActivity",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["operationName"] = "OperationNameValue",
                ["OperationName"] = "OperationNameValue",
                ["Caller"] = "Caller",
                ["CallerIpAddress"] = "CallerIpAddress",
                ["ActivityStatus"] = "ActivityStatusValue"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Account",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "FullName", ColumnName = "Caller" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "IP",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Address", ColumnName = "CallerIpAddress" }]
                }
            ]
        };

        p._logSources["office365/exchange"] = new SigmaLogSourceMapping
        {
            Table = "OfficeActivity",
            FilterPredicate = "OfficeWorkload == 'Exchange'",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["Operation"] = "Operation",
                ["UserId"] = "UserId",
                ["ClientIP"] = "ClientIP",
                ["Parameters"] = "Parameters"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Account",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "FullName", ColumnName = "UserId" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "IP",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Address", ColumnName = "ClientIP" }]
                }
            ]
        };
        p._logSources["m365/exchange"] = p._logSources["office365/exchange"];

        p._logSources["dns_query"] = new SigmaLogSourceMapping
        {
            Table = "DnsEvents",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["QueryName"] = "Name",
                ["query"] = "Name",
                ["QueryType"] = "QueryType",
                ["ClientIP"] = "ClientIP"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "DNS",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "DomainName", ColumnName = "Name" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "IP",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Address", ColumnName = "ClientIP" }]
                }
            ]
        };
        p._logSources["dns"] = p._logSources["dns_query"];
        p._logSources["windows/dns_query"] = p._logSources["dns_query"];

        p._logSources["aws/cloudtrail"] = new SigmaLogSourceMapping
        {
            Table = "AWSCloudTrail",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["eventSource"] = "EventSource",
                ["eventName"] = "EventName",
                ["userIdentity.type"] = "UserIdentityType",
                ["userIdentity.arn"] = "UserIdentityArn",
                ["sourceIPAddress"] = "SourceIpAddress",
                ["errorCode"] = "ErrorCode"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "IP",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Address", ColumnName = "SourceIpAddress" }]
                }
            ]
        };

        p._logSources["firewall"] = new SigmaLogSourceMapping
        {
            Table = "CommonSecurityLog",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["src_ip"] = "SourceIP",
                ["dst_ip"] = "DestinationIP",
                ["src_port"] = "SourcePort",
                ["dst_port"] = "DestinationPort",
                ["action"] = "DeviceAction"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "IP",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Address", ColumnName = "SourceIP" }]
                }
            ]
        };
        p._logSources["proxy"] = new SigmaLogSourceMapping
        {
            Table = "CommonSecurityLog",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["c-uri"] = "RequestURL",
                ["cs-host"] = "DestinationHostName",
                ["cs-method"] = "RequestMethod",
                ["c-useragent"] = "RequestClientApplication",
                ["c-ip"] = "SourceIP",
                ["r-ip"] = "DestinationIP"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "URL",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Url", ColumnName = "RequestURL" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "IP",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Address", ColumnName = "SourceIP" }]
                }
            ]
        };

        p._logSources["linux/auditd"] = new SigmaLogSourceMapping
        {
            Table = "Syslog",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["type"] = "SyslogMessage",
                ["exe"] = "SyslogMessage",
                ["comm"] = "ProcessName",
                ["key"] = "SyslogMessage"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Host",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "HostName", ColumnName = "Computer" }]
                }
            ]
        };
        p._logSources["linux"] = p._logSources["linux/auditd"];

        p._logSources["webserver"] = new SigmaLogSourceMapping
        {
            Table = "W3CIISLog",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["cs-uri-stem"] = "csUriStem",
                ["cs-uri-query"] = "csUriQuery",
                ["cs-method"] = "csMethod",
                ["cs-user-agent"] = "csUserAgent",
                ["c-ip"] = "cIP",
                ["sc-status"] = "scStatus"
            }
        };

        return p;
    }

    private static SigmaMappingProfile CreateDefenderXdr()
    {
        var p = CreateSentinelNative();
        var xdr = new SigmaMappingProfile("DefenderXDR");

        // Carry over cloud log sources
        foreach (var kvp in p._logSources)
        {
            xdr._logSources[kvp.Key] = kvp.Value;
        }

        var proc = new SigmaLogSourceMapping
        {
            Table = "DeviceProcessEvents",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["Image"] = "FolderPath",
                ["OriginalFileName"] = "ProcessVersionInfoOriginalFileName",
                ["Product"] = "ProcessVersionInfoProductName",
                ["Description"] = "ProcessVersionInfoFileDescription",
                ["CommandLine"] = "ProcessCommandLine",
                ["ParentImage"] = "InitiatingProcessFolderPath",
                ["ParentCommandLine"] = "InitiatingProcessCommandLine",
                ["User"] = "AccountName",
                ["Hashes"] = "SHA256",
                ["sha256"] = "SHA256",
                ["md5"] = "MD5",
                ["sha1"] = "SHA1",
                ["IntegrityLevel"] = "ProcessIntegrityLevel",
                ["CurrentDirectory"] = "FolderPath",
                ["Computer"] = "DeviceName"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Host",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "HostName", ColumnName = "DeviceName" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "Account",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Name", ColumnName = "AccountName" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "Process",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "CommandLine", ColumnName = "ProcessCommandLine" }]
                }
            ]
        };

        xdr._logSources["windows/process_creation"] = proc;
        xdr._logSources["linux/process_creation"] = proc;
        xdr._logSources["macos/process_creation"] = proc;
        xdr._logSources["process_creation"] = proc;

        var net = new SigmaLogSourceMapping
        {
            Table = "DeviceNetworkEvents",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["Image"] = "InitiatingProcessFolderPath",
                ["DestinationIp"] = "RemoteIP",
                ["DestinationPort"] = "RemotePort",
                ["DestinationHostname"] = "RemoteUrl",
                ["SourceIp"] = "LocalIP",
                ["SourcePort"] = "LocalPort",
                ["User"] = "InitiatingProcessAccountName"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Host",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "HostName", ColumnName = "DeviceName" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "IP",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Address", ColumnName = "RemoteIP" }]
                }
            ]
        };
        xdr._logSources["windows/network_connection"] = net;
        xdr._logSources["network_connection"] = net;

        var file = new SigmaLogSourceMapping
        {
            Table = "DeviceFileEvents",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["TargetFilename"] = "FolderPath",
                ["Image"] = "InitiatingProcessFolderPath",
                ["User"] = "InitiatingProcessAccountName",
                ["Hashes"] = "SHA256"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Host",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "HostName", ColumnName = "DeviceName" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "File",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Name", ColumnName = "FileName" }]
                }
            ]
        };
        xdr._logSources["windows/file_event"] = file;
        xdr._logSources["file_event"] = file;

        var reg = new SigmaLogSourceMapping
        {
            Table = "DeviceRegistryEvents",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["TargetObject"] = "RegistryKey",
                ["Details"] = "RegistryValueData",
                ["Image"] = "InitiatingProcessFolderPath",
                ["EventType"] = "ActionType"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Host",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "HostName", ColumnName = "DeviceName" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "RegistryKey",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Key", ColumnName = "RegistryKey" }]
                }
            ]
        };
        xdr._logSources["windows/registry_set"] = reg;
        xdr._logSources["windows/registry_event"] = reg;
        xdr._logSources["windows/registry_add"] = reg;
        xdr._logSources["registry_set"] = reg;
        xdr._logSources["registry_event"] = reg;

        xdr._logSources["windows/image_load"] = new SigmaLogSourceMapping
        {
            Table = "DeviceImageLoadEvents",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["ImageLoaded"] = "FolderPath",
                ["Image"] = "InitiatingProcessFolderPath",
                ["Signed"] = "IsSigned",
                ["Hashes"] = "SHA256"
            }
        };

        return xdr;
    }

    private static SigmaMappingProfile CreateAsim()
    {
        var p = CreateSentinelNative();
        var asim = new SigmaMappingProfile("ASIM");
        foreach (var kvp in p._logSources)
        {
            asim._logSources[kvp.Key] = kvp.Value;
        }

        var proc = new SigmaLogSourceMapping
        {
            Table = "_Im_ProcessCreate",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["Image"] = "TargetProcessName",
                ["CommandLine"] = "TargetProcessCommandLine",
                ["ParentImage"] = "ActingProcessName",
                ["ParentCommandLine"] = "ActingProcessCommandLine",
                ["User"] = "TargetUsername",
                ["OriginalFileName"] = "TargetProcessFilename",
                ["Computer"] = "DvcHostname"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Host",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "HostName", ColumnName = "DvcHostname" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "Account",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "FullName", ColumnName = "TargetUsername" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "Process",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "CommandLine", ColumnName = "TargetProcessCommandLine" }]
                }
            ]
        };
        asim._logSources["windows/process_creation"] = proc;
        asim._logSources["process_creation"] = proc;

        var dns = new SigmaLogSourceMapping
        {
            Table = "_Im_Dns",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["QueryName"] = "DnsQuery",
                ["query"] = "DnsQuery",
                ["QueryType"] = "DnsQueryTypeName",
                ["ClientIP"] = "SrcIpAddr"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "DNS",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "DomainName", ColumnName = "DnsQuery" }]
                },
                new EntityMappingDefinition
                {
                    EntityType = "IP",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Address", ColumnName = "SrcIpAddr" }]
                }
            ]
        };
        asim._logSources["dns_query"] = dns;
        asim._logSources["dns"] = dns;
        asim._logSources["windows/dns_query"] = dns;

        var net = new SigmaLogSourceMapping
        {
            Table = "_Im_NetworkSession",
            FieldMappings = new(StringComparer.OrdinalIgnoreCase)
            {
                ["SourceIp"] = "SrcIpAddr",
                ["DestinationIp"] = "DstIpAddr",
                ["SourcePort"] = "SrcPortNumber",
                ["DestinationPort"] = "DstPortNumber",
                ["src_ip"] = "SrcIpAddr",
                ["dst_ip"] = "DstIpAddr"
            },
            DefaultEntities =
            [
                new EntityMappingDefinition
                {
                    EntityType = "IP",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Address", ColumnName = "DstIpAddr" }]
                }
            ]
        };
        asim._logSources["firewall"] = net;
        asim._logSources["network_connection"] = net;
        asim._logSources["windows/network_connection"] = net;

        return asim;
    }
}
