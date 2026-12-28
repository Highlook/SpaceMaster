using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.Core.Execution;

public static class DiagnosticReportExporter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    // Matches both unescaped (C:\Users\ZhangSan\...) and JSON-escaped (C:\\Users\\ZhangSan\\...) paths
    private static readonly Regex UsersPathRegex = new(
        @"(?<prefix>[A-Za-z]:\\\\?Users\\\\?)(?<user>[^\\/\r\n""]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static string RedactSensitiveText(string? input, bool redactPersonalInfo = true)
    {
        if (string.IsNullOrEmpty(input) || !redactPersonalInfo)
        {
            return input ?? string.Empty;
        }

        string result = UsersPathRegex.Replace(input, m =>
        {
            string user = m.Groups["user"].Value;
            if (user.Equals("Public", StringComparison.OrdinalIgnoreCase) ||
                user.Equals("Default", StringComparison.OrdinalIgnoreCase))
            {
                return m.Value;
            }
            return $"{m.Groups["prefix"].Value}<已脱敏用户>";
        });

        // Redact personal folder subpaths & filenames (handles both single and JSON-escaped double backslashes)
        foreach (string folder in new[] { "Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music", "OneDrive", "WeChat Files", "xwechat_files", "Tencent Files" })
        {
            result = Regex.Replace(
                result,
                $@"(\\\\?{Regex.Escape(folder)}\\\\?)(?:[^|\r\n`""]+)",
                $"$1<个人内容已脱敏>",
                RegexOptions.IgnoreCase);
        }

        return result;
    }

    public static string ExportClientMarkdown(
        ScanReport scanReport,
        CleanupAuditReport? auditReport = null,
        bool redactPersonalInfo = true)
    {
        ArgumentNullException.ThrowIfNull(scanReport);
        var sb = new StringBuilder();
        sb.AppendLine("# 磁盘空间诊断与清理简明报告（客户版）");
        sb.AppendLine();
        sb.AppendLine($"- **目标盘符**：`{scanReport.TargetDriveRoot}`");
        sb.AppendLine($"- **诊断时间**：{scanReport.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"- **磁盘容量 / 当前可用**：{AuditReportWriter.FormatBytes(scanReport.DriveTotalBytes)} / {AuditReportWriter.FormatBytes(scanReport.DriveFreeBytes)}");
        sb.AppendLine($"- **诊断模式**：{scanReport.Session?.ProfileName ?? "深度分析"}");
        if (redactPersonalInfo)
        {
            sb.AppendLine("- **隐私保护**：本报告已自动脱敏系统用户名、个人目录与私人文件名，不包含文件内容、密码或令牌。");
        }
        sb.AppendLine();

        sb.AppendLine("## 一、主要空间占用摘要");
        if (scanReport.SpaceAccounting != null)
        {
            var sa = scanReport.SpaceAccounting;
            sb.AppendLine($"- 已解释唯一空间：{AuditReportWriter.FormatBytes(sa.ExplainedUniqueAllocatedBytes)}（覆盖率 {sa.CoveragePercent:F1}%）");
            if (sa.UnexplainedBytes > 0)
            {
                sb.AppendLine($"- 未解释空间（含受限系统区域等，不代表可删除）：{AuditReportWriter.FormatBytes(sa.UnexplainedBytes)}");
            }
            if (sa.HasAccountingConflict && !string.IsNullOrWhiteSpace(sa.ConflictNote))
            {
                sb.AppendLine($"- 统计提示：{sa.ConflictNote}");
            }
        }

        var topApps = (scanReport.AppBreakdowns ?? []).Take(8).ToList();
        if (topApps.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("| 应用 / 归属 | 占用空间 | 项目数 |");
            sb.AppendLine("|---|---:|---:|");
            foreach (AppSpaceBreakdown app in topApps)
            {
                sb.AppendLine($"| {RedactSensitiveText(app.AppName, redactPersonalInfo)} | {AuditReportWriter.FormatBytes(app.AllocatedBytes)} | {app.ItemCount:N0} |");
            }
        }
        sb.AppendLine();

        if (auditReport != null)
        {
            sb.AppendLine("## 二、本次处理结果");
            sb.AppendLine($"- **执行类型**：{(auditReport.IsDryRun ? "仅只读预览（未改动任何文件）" : auditReport.WasCancelled ? "实际执行（中途已取消）" : "实际执行")}");
            sb.AppendLine($"- **已移入回收站（可还原）**：{AuditReportWriter.FormatBytes(auditReport.ActualRecycledBytes)}");
            sb.AppendLine($"- **已永久清理**：{AuditReportWriter.FormatBytes(auditReport.ActualPermanentDeletedBytes)}");
            if (auditReport.Items.Any(i => i.IsReclaimedBytesUnknown))
            {
                sb.AppendLine("- **释放量未知项**：存在系统维护后查失败/超时/取消的条目，其释放量未计入上述已确认永久清理字节。");
            }
            var mixedItems = auditReport.Items
                .Where(i => (i.RecycledFiles > 0 && i.PermanentDeletedFiles > 0) ||
                            i.Status.Contains("Mixed", StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (mixedItems.Count > 0)
            {
                sb.AppendLine($"- **混合处理明细**：共 {mixedItems.Count} 个项目同时包含可还原回收与永久删除文件。");
                foreach (CleanupExecutionItemResult mi in mixedItems)
                {
                    sb.AppendLine($"  - {RedactSensitiveText(mi.Category, redactPersonalInfo)}：{RedactSensitiveText(mi.Message, redactPersonalInfo)}");
                }
            }
            sb.AppendLine($"- **磁盘实际可用变化**：{(auditReport.ActualDriveDeltaBytes < 0 ? "-" : "+")}{AuditReportWriter.FormatBytes(Math.Abs(auditReport.ActualDriveDeltaBytes))}");
            sb.AppendLine($"- **跳过/锁定项**：{auditReport.TotalSkippedItems} | **安全拦截项**：{auditReport.TotalBlockedItems} | **未开始**：{auditReport.TotalNotStartedItems}");
            sb.AppendLine();
            sb.AppendLine("## 三、恢复与安全说明");
            foreach (string line in auditReport.RecoveryGuidance)
            {
                sb.AppendLine($"- {RedactSensitiveText(line, redactPersonalInfo)}");
            }
        }
        else
        {
            long recEst = scanReport.CleanupCandidates
                .Where(c => c.IsDeletable && c.Tier == RiskTier.L1_SafeCleanup && !c.RequiresExplicitSelection)
                .Sum(c => Math.Max(0L, c.EstimatedBytes));
            sb.AppendLine("## 二、可核实清理建议");
            sb.AppendLine($"- 推荐核对项预估空间：{AuditReportWriter.FormatBytes(recEst)}（尚未执行任何删除，建议优先移至回收站）。");
            sb.AppendLine("- 所有个人文档、桌面、下载、微信/QQ 聊天记录与软件安装目录均已受保护，不进入清理队列。");
        }

        return sb.ToString();
    }

    public static string ExportTechnicalJson(
        ScanReport scanReport,
        CleanupAuditReport? auditReport = null,
        string? toolVersion = null,
        bool redactPersonalInfo = true)
    {
        ArgumentNullException.ThrowIfNull(scanReport);
        string resolvedToolVersion = string.IsNullOrWhiteSpace(toolVersion)
            ? (typeof(DiagnosticReportExporter).Assembly.GetName().Version?.ToString(3) ?? "2.5.0")
            : toolVersion;
        var payload = new
        {
            SchemaVersion = "2.1",
            ToolVersion = resolvedToolVersion,
            RedactedPersonalInfo = redactPersonalInfo,
            GeneratedAtUtc = DateTime.UtcNow,
            Session = scanReport.Session,
            StageStatuses = scanReport.StageStatuses,
            SpaceAccounting = scanReport.SpaceAccounting,
            SmallFileClusters = scanReport.SmallFileClusters,
            AppBreakdowns = scanReport.AppBreakdowns,
            SnapshotDiff = scanReport.SnapshotDiff,
            ScanReport = scanReport,
            AuditReport = auditReport
        };
        string json = JsonSerializer.Serialize(payload, JsonOptions);
        return redactPersonalInfo ? RedactSensitiveText(json, redactPersonalInfo: true) : json;
    }
}
