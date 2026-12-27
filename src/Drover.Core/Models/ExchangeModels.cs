namespace Drover.Core.Models;

public sealed class ExchangeTenantTarget
{
    public string TenantId { get; set; } = "";
    public string? Organization { get; set; }
    public string? Cloud { get; set; }
    public string? AdminApiEndpointOverride { get; set; }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(TenantId) || !string.IsNullOrWhiteSpace(Organization);

    public string ResolvedTenantSegment => !string.IsNullOrWhiteSpace(TenantId) ? TenantId.Trim() : (Organization?.Trim() ?? "");

    public string AdminApiEndpoint
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(AdminApiEndpointOverride))
            {
                var ov = AdminApiEndpointOverride.Trim().TrimEnd('/');
                if (!Uri.TryCreate(ov, UriKind.Absolute, out var u) ||
                    (!u.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
                     !(u.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && u.IsLoopback)))
                {
                    throw new ArgumentException($"Refusing insecure or invalid Exchange Admin API endpoint override '{AdminApiEndpointOverride}' (HTTPS required).");
                }
                return ov;
            }
            var c = Cloud?.Trim().TrimEnd('/').ToLowerInvariant() ?? "";
            return c switch
            {
                "" or "commercial" or "public" or "azurepublic" or "azurecloud" or "https://outlook.office365.com" => "https://outlook.office365.com",
                "usgov" or "azureusgovernment" or "gcc" or "gcchigh" or "dod" or "https://outlook.office365.us" => "https://outlook.office365.us",
                _ => throw new ArgumentException($"Unknown Exchange Online cloud '{Cloud}'. Expected: Commercial or USGov.")
            };
        }
    }

    public string TokenScope => $"{AdminApiEndpoint}/.default";
}

public sealed class ExchangeBlockEntry
{
    /// <summary>Normalized lowercase domain (e.g. evil.example) or sender email (e.g. bad@evil.example).</summary>
    public string Value { get; set; } = "";
    /// <summary><c>Domain</c>, <c>Email</c>, or <c>Url</c>.</summary>
    public string EntryType { get; set; } = "Domain";
    /// <summary>Exchange Tenant Allow/Block List type: <c>Sender</c> (domains &amp; addresses) or <c>Url</c>.</summary>
    public string ListType { get; set; } = "Sender";
    public string? Notes { get; set; }
    /// <summary>UTC expiration time. Null means no expiration (<c>-NoExpiration</c>).</summary>
    public DateTimeOffset? ExpirationDate { get; set; }
    /// <summary>When true, removes/unblocks the entry instead of blocking it.</summary>
    public bool Remove { get; set; }
    public string? SourcePath { get; set; }
}

public sealed class ExchangeBlockItemInfo
{
    public string Identity { get; set; } = "";
    public string Value { get; set; } = "";
    public string ListType { get; set; } = "Sender";
    public string Action { get; set; } = "Block";
    public DateTimeOffset? ExpirationDate { get; set; }
    public string? Notes { get; set; }
    public bool SysManaged { get; set; }
}

public sealed class ManifestExchangeConfig
{
    public string? TenantId { get; set; }
    public string? Organization { get; set; }
    public string? Cloud { get; set; }
}

public sealed class ExchangeBlockSourceConfig
{
    public string Path { get; set; } = "";
    public string ListType { get; set; } = "Sender";
    public string? Notes { get; set; }
    public int? ExpirationDays { get; set; }
    public bool NoExpiration { get; set; } = true;
}
