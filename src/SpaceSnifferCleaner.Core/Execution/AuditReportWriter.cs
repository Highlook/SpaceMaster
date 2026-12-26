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

    public (string JsonPath, string MarkdownPath) Write(
        CleanupAuditReport report,
        string? outputDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(report);

        string dir = string.IsNullOrWhiteSpace(outputDirectory)
            ? GetDefaultLogDirectory()
            : Path.GetFullPath(outputDirectory);

        Directory.CreateDirectory(dir);

        string stamp = report.TimestampUtc.ToLocalTime().ToString("yyyyMMdd_HHmmss");
        string jsonPath = Path.Combine(dir, $"audit_{stamp}.json");
        string mdPath = Path.Combine(dir, $"audit_{stamp}.md");

        CleanupAuditReport finalized = report with
        {
            JsonReportPath = jsonPath,
            MarkdownReportPath = mdPath
        };

        string json = JsonSerializer.Serialize(finalized, JsonOptions);
        File.WriteAllText(jsonPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        string markdown = BuildMarkdown(finalized);
        File.WriteAllText(mdPath, markdown, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        return (jsonPath, mdPath);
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
            sb.AppendLine(
                $"| {EscapeMd(item.Category)} | {item.Tier} | {item.EffectiveMode} | {EscapeMd(item.Status)} | " +
                $"{FormatBytes(item.BeforeBytes)} | {FormatBytes(item.AfterBytes)} | {FormatBytes(item.ReclaimedBytes)} | " +
                $"{item.DeletedFiles} | {item.SkippedLockedItems} | `{EscapeMd(item.TargetPath)}` | {EscapeMd(item.Message)} |");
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
