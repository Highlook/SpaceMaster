using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Analyzers;

public sealed record VolumeSnapshot(
    string SnapshotVersion,
    DateTime TimestampUtc,
    string VolumeId,
    string CanonicalRoot,
    string ProfileName,
    string RulesVersion,
    bool IsElevated,
    int SkippedRegionCount,
    IReadOnlyDictionary<string, long> DirectoryBytesByPath,
    IReadOnlyDictionary<string, long> AppBytesByName,
    bool TraversedEntireDrive = true,
    bool BudgetExceeded = false,
    bool IsPartial = false,
    string? FilterExpression = null
);

public sealed class SnapshotDiffService
{
    public const string CurrentSnapshotVersion = "2.1";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    public VolumeSnapshot CreateSnapshot(ScanReport report, string? filterExpression = null)
    {
        ArgumentNullException.ThrowIfNull(report);

        var dirMap = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        foreach (IndexedVolumeEntry entry in report.IndexedEntries ?? [])
        {
            if (entry.IsDirectory && !string.IsNullOrWhiteSpace(entry.CanonicalPath))
            {
                dirMap[ProtectedPathCatalog.CanonicalizePath(entry.CanonicalPath)] = Math.Max(0L, entry.LogicalBytes);
            }
        }

        // Also capture candidate container roots so rule-only scans can still track growth
        foreach (ScanCandidateItem c in report.CleanupCandidates)
        {
            if (c.Kind is TargetKind.DirectoryContents or TargetKind.DirectoryFilePattern or TargetKind.SupersededDirectory)
            {
                string norm = ProtectedPathCatalog.CanonicalizePath(c.TargetPath);
                if (!string.IsNullOrEmpty(norm) && !dirMap.ContainsKey(norm))
                {
                    dirMap[norm] = Math.Max(0L, c.EstimatedBytes);
                }
            }
        }

        var appMap = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        foreach (AppSpaceBreakdown bd in report.AppBreakdowns ?? [])
        {
            appMap[bd.AppName] = Math.Max(0L, bd.AllocatedBytes > 0 ? bd.AllocatedBytes : bd.LogicalBytes);
        }

        string volumeId = report.Session?.Volume.CompositeId
            ?? $"PATH:{ProtectedPathCatalog.CanonicalizePath(report.TargetDriveRoot).ToUpperInvariant()}";

        return new VolumeSnapshot(
            SnapshotVersion: CurrentSnapshotVersion,
            TimestampUtc: report.TimestampUtc,
            VolumeId: volumeId,
            CanonicalRoot: ProtectedPathCatalog.CanonicalizePath(report.TargetDriveRoot),
            ProfileName: report.Session?.ProfileName ?? "Deep",
            RulesVersion: report.Session?.RulesVersion ?? "2.0",
            IsElevated: report.IsElevated,
            SkippedRegionCount: report.InventorySummary?.SkippedRegionsCount ?? 0,
            DirectoryBytesByPath: dirMap,
            AppBytesByName: appMap,
            TraversedEntireDrive: report.InventorySummary != null,
            BudgetExceeded: report.InventorySummary?.BudgetExceeded ?? false,
            IsPartial: report.InventorySummary?.IsPartial ?? false,
            FilterExpression: string.IsNullOrWhiteSpace(filterExpression) ? null : filterExpression.Trim());
    }

    public SnapshotDiffReport Compare(VolumeSnapshot baseline, VolumeSnapshot current)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(current);

        // Strict comparability invariants (T09 + B06): never report scope/permission gaps as "cleaned" or "grown"!
        if (!string.Equals(baseline.VolumeId, current.VolumeId, StringComparison.OrdinalIgnoreCase))
        {
            return Incomparable(baseline,
                $"卷标识不一致（基线: {baseline.VolumeId}，当前: {current.VolumeId}），可能同盘符更换了磁盘，无法对比。");
        }

        if (!string.Equals(
            ProtectedPathCatalog.CanonicalizePath(baseline.CanonicalRoot),
            ProtectedPathCatalog.CanonicalizePath(current.CanonicalRoot),
            StringComparison.OrdinalIgnoreCase))
        {
            return Incomparable(baseline,
                $"扫描根路径不一致（基线: {baseline.CanonicalRoot}，当前: {current.CanonicalRoot}），无法对比。");
        }

        if (!string.Equals(baseline.RulesVersion, current.RulesVersion, StringComparison.OrdinalIgnoreCase))
        {
            return Incomparable(baseline,
                $"规则版本不兼容（基线: {baseline.RulesVersion}，当前: {current.RulesVersion}），需重建基线。");
        }

        // B06: Compare normalized scan profile, traversal scope, filter expression, elevation (both directions!), budget, and skipped count
        string baseProfile = NormalizeProfileName(baseline.ProfileName);
        string currProfile = NormalizeProfileName(current.ProfileName);
        if (!string.Equals(baseProfile, currProfile, StringComparison.OrdinalIgnoreCase))
        {
            return Incomparable(baseline,
                $"扫描档位不一致（基线: {baseline.ProfileName}，当前: {current.ProfileName}），扫描覆盖范围不同，不可直接对比。");
        }

        if (baseline.TraversedEntireDrive != current.TraversedEntireDrive)
        {
            return Incomparable(baseline,
                "遍历范围不一致（一次做了全盘索引，另一次仅规则扫描），不可推断增长或减少。");
        }

        if (!string.Equals(baseline.FilterExpression ?? string.Empty, current.FilterExpression ?? string.Empty, StringComparison.OrdinalIgnoreCase))
        {
            return Incomparable(baseline,
                $"过滤表达式不一致（基线: '{baseline.FilterExpression}'，当前: '{current.FilterExpression}'），不可对比。");
        }

        if (baseline.IsElevated != current.IsElevated)
        {
            return Incomparable(baseline,
                $"权限覆盖发生变化（基线管理员={baseline.IsElevated}，当前管理员={current.IsElevated}），可见范围不一致，不可将差异误报为清理或增长。");
        }

        if (baseline.BudgetExceeded || current.BudgetExceeded)
        {
            return Incomparable(baseline,
                "其中一次扫描达到索引预算上限（未完整扫描），不可做可靠对比。");
        }

        if (baseline.SkippedRegionCount != current.SkippedRegionCount)
        {
            return Incomparable(baseline,
                $"跳过/不可访问区域数量变化（基线 {baseline.SkippedRegionCount} → 当前 {current.SkippedRegionCount}），覆盖范围不可比。");
        }

        var entries = new List<SnapshotDiffEntry>();
        var allPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string p in baseline.DirectoryBytesByPath.Keys) allPaths.Add(p);
        foreach (string p in current.DirectoryBytesByPath.Keys) allPaths.Add(p);

        long totalDelta = 0L;
        foreach (string path in allPaths)
        {
            bool inBase = baseline.DirectoryBytesByPath.TryGetValue(path, out long prevBytes);
            bool inCurr = current.DirectoryBytesByPath.TryGetValue(path, out long currBytes);
            long delta = currBytes - prevBytes;
            if (delta == 0) continue;

            string kind;
            string note;
            if (!inBase && inCurr)
            {
                kind = "Added";
                note = $"新增目录，当前占用 {Execution.AuditReportWriter.FormatBytes(currBytes)}";
            }
            else if (inBase && !inCurr)
            {
                kind = "Shrunk";
                note = $"未再命中或已缩小（基线 {Execution.AuditReportWriter.FormatBytes(prevBytes)}）";
            }
            else if (delta > 0)
            {
                kind = "Grown";
                note = $"较基线增长 {Execution.AuditReportWriter.FormatBytes(delta)}";
            }
            else
            {
                kind = "Shrunk";
                note = $"较基线减少 {Execution.AuditReportWriter.FormatBytes(-delta)}";
            }

            totalDelta += delta;
            entries.Add(new SnapshotDiffEntry(
                Path: path,
                OwnerApp: Path.GetFileName(path.TrimEnd('\\')),
                ChangeKind: kind,
                PreviousBytes: prevBytes,
                CurrentBytes: currBytes,
                DeltaBytes: delta,
                Note: note));
        }

        return new SnapshotDiffReport(
            IsComparable: true,
            IncomparableReason: null,
            BaselineTimestampUtc: baseline.TimestampUtc,
            BaselineVolumeId: baseline.VolumeId,
            Entries: entries.OrderByDescending(e => Math.Abs(e.DeltaBytes)).ToArray(),
            TotalDeltaBytes: totalDelta);
    }

    public string SaveSnapshot(VolumeSnapshot snapshot, string baseDirectory, string customerId)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        string dir = GetIsolatedDirectory(baseDirectory, customerId, snapshot.VolumeId);
        Directory.CreateDirectory(dir);
        string file = Path.Combine(dir, $"snapshot_{snapshot.TimestampUtc:yyyyMMdd_HHmmss}.json");
        string json = JsonSerializer.Serialize(snapshot, JsonOptions);
        File.WriteAllText(file, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return file;
    }

    public void SaveSnapshotToFile(VolumeSnapshot snapshot, string filePath)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        string full = Path.GetFullPath(filePath);
        string? dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(full, JsonSerializer.Serialize(snapshot, JsonOptions), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    public VolumeSnapshot? LoadSnapshotFromFile(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) return null;
        string json = File.ReadAllText(filePath, Encoding.UTF8);
        return JsonSerializer.Deserialize<VolumeSnapshot>(json, JsonOptions);
    }

    public VolumeSnapshot? LoadLatestSnapshot(string baseDirectory, string customerId, string volumeId)
    {
        string dir = GetIsolatedDirectory(baseDirectory, customerId, volumeId);
        if (!Directory.Exists(dir)) return null;
        string? latest = Directory.EnumerateFiles(dir, "snapshot_*.json")
            .OrderByDescending(f => f, StringComparer.OrdinalIgnoreCase)
            .FirstOrDefault();
        return latest != null ? LoadSnapshotFromFile(latest) : null;
    }

    public int PruneExpiredSnapshots(string baseDirectory, int maxAgeDays = 30)
    {
        if (!Directory.Exists(baseDirectory)) return 0;
        DateTime cutoff = DateTime.UtcNow.AddDays(-Math.Max(1, maxAgeDays));
        int deleted = 0;
        foreach (string file in Directory.EnumerateFiles(baseDirectory, "snapshot_*.json", SearchOption.AllDirectories))
        {
            try
            {
                if (File.GetLastWriteTimeUtc(file) < cutoff)
                {
                    File.Delete(file);
                    deleted++;
                }
            }
            catch { }
        }
        return deleted;
    }

    public static string GetIsolatedDirectory(string baseDirectory, string customerId, string volumeId)
    {
        string safeCustomer = string.IsNullOrWhiteSpace(customerId) ? "default" : customerId.Trim();
        string cHash = ComputeShortHash(safeCustomer);
        string vHash = ComputeShortHash(volumeId ?? "unknown");
        return Path.Combine(baseDirectory, $"cust_{cHash}", $"vol_{vHash}");
    }

    private static string ComputeShortHash(string value)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(value.ToUpperInvariant()));
        return Convert.ToHexString(hash)[..12].ToLowerInvariant();
    }

    private static string NormalizeProfileName(string? name)
    {
        string trimmed = (name ?? string.Empty).Trim().ToLowerInvariant();
        return trimmed switch
        {
            "quick" or "快速扫描" => "quick",
            "deep" or "深度分析" => "deep",
            "exhaustive" or "技师穷举" => "exhaustive",
            _ => trimmed
        };
    }

    private static SnapshotDiffReport Incomparable(VolumeSnapshot baseline, string reason) =>
        new(
            IsComparable: false,
            IncomparableReason: reason,
            BaselineTimestampUtc: baseline.TimestampUtc,
            BaselineVolumeId: baseline.VolumeId,
            Entries: [],
            TotalDeltaBytes: 0L);
}
