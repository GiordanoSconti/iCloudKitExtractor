using iCloudKitExtractor.Protocol;

namespace iCloudKitExtractor.Models;

/// <summary>
/// Dominio del backup letto dai record <c>N:</c> (Domain) — nome in chiaro + conteggi
/// cumulativi, senza scaricare i fileList. Usato dal download selettivo per App.
/// </summary>
public sealed class BackupDomainInfo
{
    public string DomainName { get; init; } = string.Empty;
    public long FileCount { get; init; }
    public long DirectoryCount { get; init; }
    /// <summary>Asset MMCS dichiarati (= file con contenuto da scaricare).</summary>
    public long AssetCount { get; init; }
    public long EmptyFileCount { get; init; }
    public long SymLinkCount { get; init; }
    /// <summary>Dimensione del blob fileList (non dei file dell'App).</summary>
    public long FileListSizeBytes { get; init; }
    /// <summary>False: record Domain senza fileList scaricabile in questo snapshot.</summary>
    public bool HasFileList { get; init; }

    public bool IsAppDomain => BackupDomainFilter.IsAppDomain(DomainName);

    /// <summary><c>App</c>, <c>App group</c>, <c>App plugin</c> oppure <c>System</c>.</summary>
    public string Kind => BackupDomainFilter.DescribeKind(DomainName);

    /// <summary>Nome senza prefisso <c>AppDomain*-</c> (bundle id / group id).</summary>
    public string BundleLabel => BackupDomainFilter.StripAppPrefix(DomainName);

    /// <summary>Ordina vicini container, gruppi e plugin dello stesso vendor.</summary>
    public string SortKey => BackupDomainFilter.BuildSortKey(DomainName);

    public string CountsLabel =>
        $"{FileCount:N0} files, {AssetCount:N0} assets" +
        (HasFileList ? "" : ", no fileList");
}

/// <summary>
/// Filtro per dominio del download selettivo (<see cref="DownloadJob.DomainFilter"/>).
/// Confronto <see cref="StringComparer.Ordinal"/> sul nome dominio completo.
/// </summary>
public static class BackupDomainFilter
{
    public const string AppPrefix = "AppDomain-";
    public const string AppGroupPrefix = "AppDomainGroup-";
    public const string AppPluginPrefix = "AppDomainPlugin-";

    /// <summary>Container App, App Group o estensione (plugin).</summary>
    public static bool IsAppDomain(string? domain) =>
        !string.IsNullOrWhiteSpace(domain)
        && (domain.StartsWith(AppPrefix, StringComparison.Ordinal)
            || domain.StartsWith(AppGroupPrefix, StringComparison.Ordinal)
            || domain.StartsWith(AppPluginPrefix, StringComparison.Ordinal));

    public static string DescribeKind(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return "System";
        if (domain.StartsWith(AppGroupPrefix, StringComparison.Ordinal))
            return "App group";
        if (domain.StartsWith(AppPluginPrefix, StringComparison.Ordinal))
            return "App plugin";
        if (domain.StartsWith(AppPrefix, StringComparison.Ordinal))
            return "App";
        return "System";
    }

    public static string StripAppPrefix(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return string.Empty;
        foreach (var prefix in new[] { AppGroupPrefix, AppPluginPrefix, AppPrefix })
        {
            if (domain.StartsWith(prefix, StringComparison.Ordinal))
                return domain[prefix.Length..];
        }

        return domain;
    }

    public static string BuildSortKey(string? domain)
    {
        var label = StripAppPrefix(domain);
        if (label.StartsWith("group.", StringComparison.OrdinalIgnoreCase))
            label = label["group.".Length..];
        return label.ToLowerInvariant();
    }

    /// <summary>
    /// Null = nessun filtro (backup completo). Un set vuoto o di soli spazi vale null.
    /// </summary>
    public static HashSet<string>? Normalize(IEnumerable<string>? domains)
    {
        if (domains is null)
            return null;
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var d in domains)
        {
            if (!string.IsNullOrWhiteSpace(d))
                set.Add(d.Trim());
        }

        return set.Count == 0 ? null : set;
    }

    /// <summary>True se non c'è filtro oppure il dominio è tra quelli scelti.</summary>
    public static bool Matches(IReadOnlySet<string>? filter, string? domain) =>
        filter is null
        || (!string.IsNullOrWhiteSpace(domain) && filter.Contains(domain.Trim()));

    /// <summary>
    /// Un elemento per nome dominio (più record <c>N:</c> dello stesso dominio sommati),
    /// App prima dei domini di sistema.
    /// </summary>
    public static List<BackupDomainInfo> Summarize(
        IEnumerable<DomainFileListParser.DomainRecord>? records)
    {
        var result = new List<BackupDomainInfo>();
        if (records is null)
            return result;

        foreach (var group in records
                     .Where(static r => !string.IsNullOrWhiteSpace(r.DomainName))
                     .GroupBy(static r => r.DomainName.Trim(), StringComparer.Ordinal))
        {
            result.Add(new BackupDomainInfo
            {
                DomainName = group.Key,
                FileCount = group.Sum(static r => r.CumulativeFileCount),
                DirectoryCount = group.Sum(static r => r.CumulativeDirectoryCount),
                AssetCount = group.Sum(static r => r.CumulativeAssetCount),
                EmptyFileCount = group.Sum(static r => r.CumulativeEmptyFileCount),
                SymLinkCount = group.Sum(static r => r.CumulativeSymLinkCount),
                FileListSizeBytes = group.Sum(static r => r.FileList?.SizeBytes ?? 0L),
                HasFileList = group.Any(static r => r.FileList is not null),
            });
        }

        return result
            .OrderBy(static d => d.IsAppDomain ? 0 : 1)
            .ThenBy(static d => d.SortKey, StringComparer.Ordinal)
            .ThenBy(static d => d.DomainName, StringComparer.Ordinal)
            .ToList();
    }
}
