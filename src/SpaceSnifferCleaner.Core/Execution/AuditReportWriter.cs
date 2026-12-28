using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.Core.Execution;

public sealed class AuditReportWriter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string ResolveOutputDirectory(string? outputDirectory) =>
        string.IsNullOrWhiteSpace(outputDirectory)
            ? GetDefaultLogDirectory()
            : Path.GetFullPath(outputDirectory);

    public static string GenerateBatchId(DateTime timestampUtc)
    {
        string stamp = timestampUtc.ToLocalTime().ToString("yyyyMMdd_HHmmss_fff");
        string nonce = Guid.NewGuid().ToString("N")[..8];
        return $"{stamp}_{nonce}";
    }

    public static (bool IsWritable, string? ErrorMessage) ValidateDestinationWritable(string? outputDirectory)
    {
        string dir;
        try
        {
            dir = ResolveOutputDirectory(outputDirectory);
        }
        catch (Exception ex)
        {
            return (false, $"审计输出路径无效: {ex.Message}");
        }

        if (File.Exists(dir))
        {
            return (false, $"审计输出路径已被普通文件占用，无法创建目录: {dir}");
        }

        try
        {
            Directory.CreateDirectory(dir);
            string probePath = Path.Combine(dir, $".probe_{Guid.NewGuid():N}.tmp");
            using (FileStream fs = new(probePath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.WriteByte(0);
            }
            try { File.Delete(probePath); } catch { }
            return (true, null);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    public const string PersistenceFailureWarningPrefix = "警告：审计报告落盘失败";

    private static bool IsFileAlreadyExistsException(IOException ex) =>
        ex.HResult is unchecked((int)0x80070050) // ERROR_FILE_EXISTS
            or unchecked((int)0x800700B7);       // ERROR_ALREADY_EXISTS

    public (string JsonPath, string MarkdownPath) Write(
        CleanupAuditReport report,
        string? outputDirectory = null)
    {
        CleanupAuditReport finalized = WriteAndFinalize(report, outputDirectory);
        return (finalized.JsonReportPath!, finalized.MarkdownReportPath!);
    }

    public CleanupAuditReport WriteAndFinalize(
        CleanupAuditReport report,
        string? outputDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(report);

        string dir = ResolveOutputDirectory(outputDirectory);
        if (File.Exists(dir))
        {
            throw new IOException($"审计输出路径已被普通文件占用，无法创建目录: {dir}");
        }

        Directory.CreateDirectory(dir);

        string? historicalError = !string.IsNullOrWhiteSpace(report.InitialAuditPersistenceError)
            ? report.InitialAuditPersistenceError
            : (report.AuditPersistenceFailed && !string.IsNullOrWhiteSpace(report.AuditPersistenceError)
                ? report.AuditPersistenceError
                : null);

        IReadOnlyList<string> cleanedGuidance = (report.RecoveryGuidance ?? [])
            .Where(g => !string.IsNullOrWhiteSpace(g) &&
                        !g.TrimStart().StartsWith(PersistenceFailureWarningPrefix, StringComparison.Ordinal))
            .ToArray();

        string? originBatchId = !string.IsNullOrWhiteSpace(report.OriginalAuditBatchId)
            ? report.OriginalAuditBatchId
            : (!string.IsNullOrWhiteSpace(report.AuditBatchId) ? report.AuditBatchId : null);

        var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

        for (int attempt = 0; attempt < 32; attempt++)
        {
            string batchId = (attempt == 0 && !string.IsNullOrWhiteSpace(report.AuditBatchId))
                ? report.AuditBatchId!
                : GenerateBatchId(report.TimestampUtc);
            string jsonPath = Path.Combine(dir, $"audit_{batchId}.json");
            string mdPath = Path.Combine(dir, $"audit_{batchId}.md");

            if (File.Exists(jsonPath) || Directory.Exists(jsonPath) ||
                File.Exists(mdPath) || Directory.Exists(mdPath))
            {
                continue;
            }

            CleanupAuditReport finalized = report with
            {
                JsonReportPath = jsonPath,
                MarkdownReportPath = mdPath,
                AuditBatchId = batchId,
                OriginalAuditBatchId = originBatchId ?? batchId,
                AuditPersistenceFailed = false,
                AuditPersistenceError = null,
                InitialAuditPersistenceError = historicalError,
                RecoveryGuidance = cleanedGuidance
            };

            string json = JsonSerializer.Serialize(finalized, JsonOptions);
            string markdown = BuildMarkdown(finalized);

            string tmpJson = Path.Combine(dir, $".tmp_{batchId}_{Guid.NewGuid():N}.json");
            string tmpMd = Path.Combine(dir, $".tmp_{batchId}_{Guid.NewGuid():N}.md");
            try
            {
                File.WriteAllText(tmpJson, json, utf8);
                File.WriteAllText(tmpMd, markdown, utf8);

                // Reserve paired paths exclusively; retry ONLY on genuine filename collision
                File.Move(tmpJson, jsonPath, overwrite: false);
                try
                {
                    File.Move(tmpMd, mdPath, overwrite: false);
                }
                catch (IOException mdEx) when (IsFileAlreadyExistsException(mdEx) || File.Exists(mdPath) || Directory.Exists(mdPath))
                {
                    try { File.Delete(jsonPath); } catch { }
                    continue;
                }
                catch
                {
                    try { File.Delete(jsonPath); } catch { }
                    throw;
                }

                return finalized;
            }
            catch (IOException ex) when (IsFileAlreadyExistsException(ex) || File.Exists(jsonPath) || Directory.Exists(jsonPath))
            {
                // Genuine collision on jsonPath; retry with a fresh nonce
            }
            finally
            {
                try { if (File.Exists(tmpJson)) File.Delete(tmpJson); } catch { }
                try { if (File.Exists(tmpMd)) File.Delete(tmpMd); } catch { }
            }
        }

        throw new IOException("无法为审计报告分配唯一文件名（多次碰撞）。");
    }

    public static string GetDefaultLogDirectory()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Path.GetTempPath();
        }

        return Path.Combine(localAppData, "SpaceSnifferCleaner", "Logs");
    }

    public static string BuildMarkdown(CleanupAuditReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# SpaceSniffer Cleaner 清理审计报告");
        sb.AppendLine();
        if (!string.IsNullOrWhiteSpace(report.AuditBatchId))
        {
            sb.AppendLine($"- **审计批次 ID**: `{report.AuditBatchId}`");
        }
        if (!string.IsNullOrWhiteSpace(report.OriginalAuditBatchId) &&
            !string.Equals(report.OriginalAuditBatchId, report.AuditBatchId, StringComparison.OrdinalIgnoreCase))
        {
            sb.AppendLine($"- **原始执行批次 ID**: `{report.OriginalAuditBatchId}`（因目标目录已存在同名报告，已自动避让并保留原文件）");
        }
        if (!string.IsNullOrWhiteSpace(report.InitialAuditPersistenceError))
        {
            sb.AppendLine("- **历史首次落盘记录**: 首次自动落盘曾失败，当前报告已通过补存成功保存（未重复执行清理）");
        }
        sb.AppendLine($"- **时间 (UTC)**: {report.TimestampUtc:yyyy-MM-dd HH:mm:ss}Z");
        sb.AppendLine($"- **目标盘符**: `{report.TargetDriveRoot}`");
        sb.AppendLine($"- **运行模式**: {(report.IsDryRun ? "只读预览（未删除任何文件）" : "实际执行")}{(report.WasCancelled ? "（中途已取消）" : string.Empty)}");
        sb.AppendLine($"- **管理员权限**: {(report.IsElevated ? "是" : "否")}");
        sb.AppendLine($"- **L1 删除模式**: `{report.L1DeletionMode}` | **L2 删除模式**: `{report.L2DeletionMode}`");
        sb.AppendLine($"- **磁盘总容量**: {FormatBytes(report.DriveTotalBytes)}");
        sb.AppendLine($"- **清理前可用空间**: {FormatBytes(report.DriveFreeBytesBefore)}");
        sb.AppendLine($"- **清理后可用空间**: {FormatBytes(report.DriveFreeBytesAfter)}");
        sb.AppendLine($"- **原始选中唯一量**: {FormatBytes(report.RawSelectedBytes)} | **可执行预估**: {FormatBytes(report.EstimatedReclaimBytes)}");
        sb.AppendLine($"- **拟移入回收站**: {FormatBytes(report.PlannedRecycleBytes)} | **拟立即释放**: {FormatBytes(report.PlannedImmediateReleaseBytes)}");
        sb.AppendLine($"- **实际移入回收站**: {FormatBytes(report.ActualRecycledBytes)} | **实际永久删除**: {FormatBytes(report.ActualPermanentDeletedBytes)}");
        sb.AppendLine($"- **项目累计处理**: {FormatBytes(report.ActualItemReclaimedBytes)}");
        sb.AppendLine($"- **盘符可用空间净变化**: {FormatSignedBytes(report.ActualDriveDeltaBytes)}");
        sb.AppendLine($"- **已处理文件数**: {report.TotalDeletedFiles} | **跳过/锁定项**: {report.TotalSkippedItems} | **安全拦截项**: {report.TotalBlockedItems} | **未开始**: {report.TotalNotStartedItems} | **系统引导**: {report.TotalGuidedItems}");
        sb.AppendLine();

        if (report.RecoveryGuidance.Count > 0)
        {
            sb.AppendLine("## 恢复与回退说明");
            foreach (string line in report.RecoveryGuidance)
            {
                sb.AppendLine($"- {line}");
            }

            sb.AppendLine();
        }

        sb.AppendLine("## 明细记录");
        sb.AppendLine();
        sb.AppendLine("| 类别 | 风险等级 | 模式 | 状态 | 清理前 | 清理后 | 回收 | 删除文件 | 跳过 | 路径 | 说明 |");
        sb.AppendLine("|---|---|---|---|---:|---:|---:|---:|---:|---|---|");

        foreach (CleanupExecutionItemResult item in report.Items)
        {
            bool isMixed = (item.RecycledFiles > 0 && item.PermanentDeletedFiles > 0) ||
                           item.Status.Contains("Mixed", StringComparison.OrdinalIgnoreCase);
            string modeText = isMixed ? "混合(回收+永久)" : item.EffectiveMode.ToString();
            string afterText = item.IsAfterBytesUnknown ? "未知" : FormatBytes(item.AfterBytes);
            string reclaimedText = item.IsReclaimedBytesUnknown ? "未知" : FormatBytes(item.ReclaimedBytes);
            sb.AppendLine(
                $"| {EscapeMd(item.Category)} | {item.Tier} | {modeText} | {EscapeMd(item.Status)} | " +
                $"{FormatBytes(item.BeforeBytes)} | {afterText} | {reclaimedText} | " +
                $"{item.DeletedFiles} | {item.SkippedLockedItems} | `{EscapeMd(item.TargetPath)}` | {EscapeMd(item.Message)} |");
        }

        bool hasFileDetails = report.Items.Any(i => i.FileDetails is { Count: > 0 });
        if (hasFileDetails)
        {
            sb.AppendLine();
            sb.AppendLine("## 逐文件动作明细");
            sb.AppendLine();
            sb.AppendLine("| 类别 | 动作与可恢复性 | 大小 | 文件路径 |");
            sb.AppendLine("|---|---|---:|---|");
            foreach (CleanupExecutionItemResult item in report.Items)
            {
                if (item.FileDetails == null || item.FileDetails.Count == 0) continue;
                foreach (CleanupFileActionDetail detail in item.FileDetails)
                {
                    string tag = detail.Mode == DeletionMode.MoveToRecycleBin
                        ? "[移入回收站-可还原]"
                        : "[永久删除-不可恢复]";
                    sb.AppendLine(
                        $"| {EscapeMd(item.Category)} | {tag} | {FormatBytes(detail.SizeBytes)} | `{EscapeMd(detail.CanonicalPath)}` |");
                }
            }
        }

        return sb.ToString();
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 0) bytes = 0;
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024L * 1024) return $"{bytes / 1024d:F2} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / (1024d * 1024):F2} MB";
        return $"{bytes / (1024d * 1024 * 1024):F2} GB";
    }

    private static string FormatSignedBytes(long bytes)
    {
        return bytes < 0 ? $"-{FormatBytes(-bytes)}" : $"+{FormatBytes(bytes)}";
    }

    private static string EscapeMd(string? text)
    {
        if (string.IsNullOrEmpty(text)) return string.Empty;
        return text.Replace("|", "\\|", StringComparison.Ordinal).Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);
    }
}
