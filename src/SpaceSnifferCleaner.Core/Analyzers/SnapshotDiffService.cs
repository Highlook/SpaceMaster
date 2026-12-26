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
    IReadOnlyDictionary<string, long> AppBytesByName
);

public sealed class SnapshotDiffService
{
    public const string CurrentSnapshotVersion = "2.0";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    public VolumeSnapshot CreateSnapshot(ScanReport report)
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
            AppBytesByName: appMap);
    }

    public SnapshotDiffReport Compare(VolumeSnapshot baseline, VolumeSnapshot current)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(current);

        // Strict comparability invariants (T09): never report missing coverage as "cleaned"!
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

        if (baseline.IsElevated && !current.IsElevated)
        {
            return Incomparable(baseline,
                "权限覆盖发生变化（基线为管理员权限，当前为标准用户），部分受限目录未扫描，不可将减少量误报为已清理。");
        }

        if (current.SkippedRegionCount > baseline.SkippedRegionCount + 10)
        {
            return Incomparable(baseline,
                $"跳过区域显著增加（基线 {baseline.SkippedRegionCount} → 当前 {current.SkippedRegionCount}），覆盖范围不可比。");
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

    private static SnapshotDiffReport Incomparable(VolumeSnapshot baseline, string reason) =>
        new(
            IsComparable: false,
            IncomparableReason: reason,
            BaselineTimestampUtc: baseline.TimestampUtc,
            BaselineVolumeId: baseline.VolumeId,
            Entries: [],
            TotalDeltaBytes: 0L);
}
