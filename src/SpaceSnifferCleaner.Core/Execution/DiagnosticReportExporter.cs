using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Execution;

public static class DiagnosticReportExporter
{
    private const string RedactedUserPlaceholder = "<已脱敏用户>";
    private const string RedactedFilePlaceholder = "<个人文件名已脱敏>";
    private const string RedactedDirPlaceholder = "<个人目录已脱敏>";
    private const string RedactedContentPlaceholder = "<个人内容已脱敏>";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() }
    };

    private static readonly string[] PersonalFolderNames =
    [
        "Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music",
        "OneDrive", "WeChat Files", "xwechat_files", "Tencent Files",
        "桌面", "文档", "下载", "图片", "视频", "音乐"
    ];

    private static readonly string[] PathPropertyNames =
    [
        "CanonicalPath", "FullPath", "TargetPath", "ParentPath", "Path", "RootPath", "PrimaryPath", "RetainedCanonicalPath", "InstallLocation"
    ];

    // Matches both unescaped (C:\Users\ZhangSan\...) and JSON-escaped (C:\\Users\\ZhangSan\\...) paths
    private static readonly Regex UsersPathRegex = new(
        @"(?<prefix>[A-Za-z]:\\\\?Users\\\\?)(?<user>[^\\/\r\n""]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex SystemRootPathRegex = new(
        @"^[A-Za-z]:\\(?:Windows|Program Files|Program Files \(x86\)|ProgramData)(?:\\|$)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static string RedactSensitiveText(string? input, bool redactPersonalInfo = true)
    {
        if (string.IsNullOrEmpty(input) || !redactPersonalInfo)
        {
            return input ?? string.Empty;
        }

        string trimmed = input.TrimStart();
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            try
            {
                JsonNode? node = JsonNode.Parse(input);
                if (node != null)
                {
                    RedactJsonNode(node);
                    return node.ToJsonString(JsonOptions);
                }
            }
            catch (JsonException)
            {
                // Fall through to plain-text redaction
            }
        }

        return RedactPlainText(input);
    }

    private static string RedactPlainText(string? input, IReadOnlyList<string>? extraProtectedRoots = null)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input ?? string.Empty;
        }

        return DiagnosticPrivacySanitizer.RedactFreeText(input, extraProtectedRoots);
    }

    private static IReadOnlyList<string> CollectExtraProtectedRoots(ScanReport? scanReport)
    {
        if (scanReport?.IndexedEntries == null || scanReport.IndexedEntries.Count == 0)
        {
            return [];
        }

        return scanReport.IndexedEntries
            .Where(e => e.IsProtected && !IsSystemInstallOrOsPath(e.CanonicalPath) && !IsPersonalOrUserSensitivePath(e.CanonicalPath))
            .Select(e => e.IsDirectory ? e.CanonicalPath : (string.IsNullOrWhiteSpace(e.ParentPath) ? e.CanonicalPath : e.ParentPath))
            .Where(p => !string.IsNullOrWhiteSpace(p) && p.Length >= 4)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private static bool IsPersonalProtectionReason(string? reason)
    {
        if (string.IsNullOrWhiteSpace(reason))
        {
            return false;
        }

        return reason.Contains("personal", StringComparison.OrdinalIgnoreCase) ||
               reason.Contains("个人", StringComparison.Ordinal);
    }

    private static bool IsSystemInstallOrOsPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string normalized = path.Replace("\\\\", "\\", StringComparison.Ordinal).Replace('/', '\\');
        return SystemRootPathRegex.IsMatch(normalized);
    }

    private static bool IsPersonalOrUserSensitivePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string normalized = path.Replace("\\\\", "\\", StringComparison.Ordinal).Replace('/', '\\');
        if (UsersPathRegex.IsMatch(normalized))
        {
            Match m = UsersPathRegex.Match(normalized);
            string user = m.Groups["user"].Value;
            if (!user.Equals("Public", StringComparison.OrdinalIgnoreCase) &&
                !user.Equals("Default", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        foreach (string folder in PersonalFolderNames)
        {
            if (normalized.Contains($"\\{folder}\\", StringComparison.OrdinalIgnoreCase) ||
                normalized.EndsWith($"\\{folder}", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string RedactProtectedPath(string? path, bool isDirectory)
    {
        if (string.IsNullOrEmpty(path))
        {
            return path ?? string.Empty;
        }

        string plain = RedactPlainText(path);
        if (!string.Equals(plain, path, StringComparison.Ordinal))
        {
            return plain;
        }

        // Custom / non-default personal path (e.g., D:\CustomerDocs\税务清单.xlsx)
        int lastSep = Math.Max(path.LastIndexOf('\\'), path.LastIndexOf('/'));
        if (lastSep >= 0 && lastSep + 1 < path.Length)
        {
            string root = path[..(lastSep + 1)];
            return root + (isDirectory ? RedactedDirPlaceholder : RedactedFilePlaceholder);
        }

        return isDirectory ? RedactedDirPlaceholder : RedactedFilePlaceholder;
    }

    private static void RedactJsonNode(JsonNode node)
    {
        if (node is JsonArray arr)
        {
            for (int i = 0; i < arr.Count; i++)
            {
                JsonNode? item = arr[i];
                if (item == null) continue;
                if (item is JsonValue val && val.TryGetValue(out string? strVal))
                {
                    arr[i] = RedactPlainText(strVal);
                }
                else
                {
                    RedactJsonNode(item);
                }
            }
            return;
        }

        if (node is not JsonObject obj)
        {
            return;
        }

        bool isProtectedFlag = obj.TryGetPropertyValue("IsProtected", out JsonNode? protNode) &&
                               protNode is JsonValue pv && pv.TryGetValue(out bool protBool) && protBool;
        bool isProtectedPersonalFlag = obj.TryGetPropertyValue("IsInProtectedPersonalPath", out JsonNode? persNode) &&
                                       persNode is JsonValue ppv && ppv.TryGetValue(out bool persBool) && persBool;
        bool isDir = obj.TryGetPropertyValue("IsDirectory", out JsonNode? dirNode) &&
                     dirNode is JsonValue dv && dv.TryGetValue(out bool dirBool) && dirBool;

        string? protReason = obj.TryGetPropertyValue("ProtectionReason", out JsonNode? reasonNode) &&
                             reasonNode is JsonValue rv && rv.TryGetValue(out string? rs)
            ? rs
            : null;

        bool hasPersonalPath = false;
        bool isPureSystemPath = false;
        foreach (string propName in PathPropertyNames)
        {
            if (obj.TryGetPropertyValue(propName, out JsonNode? pNode) &&
                pNode is JsonValue pVal && pVal.TryGetValue(out string? pStr) &&
                !string.IsNullOrEmpty(pStr))
            {
                if (IsPersonalOrUserSensitivePath(pStr))
                {
                    hasPersonalPath = true;
                }
                else if (IsSystemInstallOrOsPath(pStr))
                {
                    isPureSystemPath = true;
                }
            }
        }

        bool redactSiblings = isProtectedPersonalFlag ||
                              IsPersonalProtectionReason(protReason) ||
                              hasPersonalPath ||
                              (isProtectedFlag && !isPureSystemPath);

        string[] keys = obj.Select(kv => kv.Key).ToArray();
        foreach (string key in keys)
        {
            JsonNode? child = obj[key];
            if (child == null) continue;

            if (child is JsonValue cVal && cVal.TryGetValue(out string? cStr))
            {
                if (redactSiblings && (key == "Name" || key == "DisplayName" || key == "FileName"))
                {
                    obj[key] = isDir ? RedactedDirPlaceholder : RedactedFilePlaceholder;
                }
                else if (redactSiblings && PathPropertyNames.Contains(key, StringComparer.Ordinal))
                {
                    bool treatAsDir = isDir || key is "ParentPath" or "RootPath" or "PrimaryPath" or "InstallLocation";
                    obj[key] = RedactProtectedPath(cStr, treatAsDir);
                }
                else
                {
                    obj[key] = RedactPlainText(cStr);
                }
            }
            else
            {
                RedactJsonNode(child);
            }
        }
    }

    public static ScanReport RedactScanReport(ScanReport report, IReadOnlyList<string>? extraProtectedRoots = null)
    {
        ArgumentNullException.ThrowIfNull(report);
        IReadOnlyList<string> roots = extraProtectedRoots ?? CollectExtraProtectedRoots(report);

        IndexedVolumeEntry[]? redactedIndexed = report.IndexedEntries?.Select(e =>
        {
            bool isSys = IsSystemInstallOrOsPath(e.CanonicalPath);
            bool redactNameAndPath = IsPersonalProtectionReason(e.ProtectionReason) ||
                                     IsPersonalOrUserSensitivePath(e.CanonicalPath) ||
                                     IsPersonalOrUserSensitivePath(e.ParentPath) ||
                                     DiagnosticPrivacySanitizer.IsUnderAnyRoot(e.CanonicalPath, roots) ||
                                     (e.IsProtected && !isSys);
            return e with
            {
                CanonicalPath = redactNameAndPath ? RedactProtectedPath(e.CanonicalPath, e.IsDirectory) : RedactPlainText(e.CanonicalPath, roots),
                Name = redactNameAndPath ? (e.IsDirectory ? RedactedDirPlaceholder : RedactedFilePlaceholder) : RedactPlainText(e.Name, roots),
                ParentPath = redactNameAndPath ? RedactProtectedPath(e.ParentPath, isDirectory: true) : RedactPlainText(e.ParentPath, roots),
                OwnerEvidence = RedactPlainText(e.OwnerEvidence, roots)
            };
        }).ToArray();

        SmallFileCluster[]? redactedClusters = report.SmallFileClusters?.Select(c =>
        {
            bool sensitive = c.IsProtectedOrReadOnly && !IsSystemInstallOrOsPath(c.RootPath) ||
                             IsPersonalOrUserSensitivePath(c.RootPath) ||
                             DiagnosticPrivacySanitizer.IsUnderAnyRoot(c.RootPath, roots);
            return c with
            {
                RootPath = sensitive ? RedactProtectedPath(c.RootPath, isDirectory: true) : RedactPlainText(c.RootPath, roots),
                DisplayName = sensitive ? RedactedDirPlaceholder : RedactPlainText(c.DisplayName, roots),
                OwnerEvidence = RedactPlainText(c.OwnerEvidence, roots),
                SamplePaths = c.SamplePaths.Select(p => sensitive ? RedactProtectedPath(p, isDirectory: false) : RedactPlainText(p, roots)).ToArray(),
                Explanation = RedactPlainText(c.Explanation, roots)
            };
        }).ToArray();

        ScanCandidateItem RedactCandidate(ScanCandidateItem c)
        {
            bool sensitive = IsPersonalOrUserSensitivePath(c.TargetPath) ||
                             DiagnosticPrivacySanitizer.IsUnderAnyRoot(c.TargetPath, roots);
            return c with
            {
                TargetPath = sensitive ? RedactProtectedPath(c.TargetPath, c.Kind != TargetKind.SingleFile) : RedactPlainText(c.TargetPath, roots),
                DisplayName = sensitive ? RedactedFilePlaceholder : RedactPlainText(c.DisplayName, roots),
                Evidence = RedactPlainText(c.Evidence, roots),
                StatusNote = RedactPlainText(c.StatusNote, roots)
            };
        }

        DuplicateGroup[] redactedDups = report.DuplicateGroups.Select(g => g with
        {
            Files = g.Files.Select(f =>
            {
                bool sensitive = f.IsInProtectedPersonalPath ||
                                 IsPersonalOrUserSensitivePath(f.FullPath) ||
                                 DiagnosticPrivacySanitizer.IsUnderAnyRoot(f.FullPath, roots);
                return f with
                {
                    FullPath = sensitive ? RedactProtectedPath(f.FullPath, isDirectory: false) : RedactPlainText(f.FullPath, roots)
                };
            }).ToArray()
        }).ToArray();

        DeadFileCandidate[] redactedDead = report.DeadFileCandidates.Select(d =>
        {
            bool sensitive = IsPersonalOrUserSensitivePath(d.FullPath) ||
                             DiagnosticPrivacySanitizer.IsUnderAnyRoot(d.FullPath, roots);
            return d with
            {
                FullPath = sensitive ? RedactProtectedPath(d.FullPath, isDirectory: false) : RedactPlainText(d.FullPath, roots),
                Reason = RedactPlainText(d.Reason, roots)
            };
        }).ToArray();

        SpaceSnifferEntry[] redactedSs = report.SpaceSnifferEntries.Select(s =>
        {
            bool sensitive = IsPersonalOrUserSensitivePath(s.Path) ||
                             IsPersonalOrUserSensitivePath(s.ParentPath) ||
                             DiagnosticPrivacySanitizer.IsUnderAnyRoot(s.Path, roots);
            return s with
            {
                Path = sensitive ? RedactProtectedPath(s.Path, s.IsDirectory) : RedactPlainText(s.Path, roots),
                ParentPath = s.ParentPath != null ? RedactPlainText(s.ParentPath, roots) : null
            };
        }).ToArray();

        AppSpaceBreakdown[]? redactedApps = report.AppBreakdowns?.Select(a => a with
        {
            AppName = RedactPlainText(a.AppName, roots),
            Roots = a.Roots.Select(r => RedactPlainText(r, roots)).ToArray()
        }).ToArray();

        InstalledSoftwareEntry[] redactedInstalled = report.InstalledSoftware.Select(sw => sw with
        {
            InstallLocation = RedactPlainText(sw.InstallLocation, roots)
        }).ToArray();

        VolumeInventorySummary? redactedSummary = report.InventorySummary == null ? null : report.InventorySummary with
        {
            SkippedRegions = report.InventorySummary.SkippedRegions.Select(sr => sr with
            {
                Path = RedactPlainText(sr.Path, roots),
                Detail = RedactPlainText(sr.Detail, roots)
            }).ToArray()
        };

        return report with
        {
            TargetDriveRoot = RedactPlainText(report.TargetDriveRoot, roots),
            CleanupCandidates = report.CleanupCandidates.Select(RedactCandidate).ToArray(),
            LargeSuspiciousItems = report.LargeSuspiciousItems.Select(RedactCandidate).ToArray(),
            UnknownPlugins = report.UnknownPlugins.Select(RedactCandidate).ToArray(),
            DuplicateGroups = redactedDups,
            DeadFileCandidates = redactedDead,
            SpaceSnifferEntries = redactedSs,
            AppBreakdowns = redactedApps,
            InstalledSoftware = redactedInstalled,
            IndexedEntries = redactedIndexed,
            SmallFileClusters = redactedClusters,
            InventorySummary = redactedSummary,
            SnapshotDiff = RedactSnapshotDiff(report.SnapshotDiff),
            Warnings = report.Warnings.Select(w => RedactPlainText(w, roots)).ToArray()
        };
    }

    public static CleanupAuditReport? RedactAuditReport(CleanupAuditReport? report, IReadOnlyList<string>? extraProtectedRoots = null)
    {
        if (report == null) return null;

        bool isPreflightBlock = report.Items.Any(i =>
            string.Equals(i.Status, "BlockedAuditDestinationUnavailable", StringComparison.OrdinalIgnoreCase));

        string? safeCurrentErr = report.AuditPersistenceError != null
            ? DiagnosticPrivacySanitizer.ClassifyAuditPersistenceError(report.AuditPersistenceError, isPreflight: isPreflightBlock).SafeCurrentMessage
            : null;

        string? safeHistoricalErr = report.InitialAuditPersistenceError != null
            ? DiagnosticPrivacySanitizer.ClassifyAuditPersistenceError(report.InitialAuditPersistenceError, isPreflight: isPreflightBlock).SafeHistoricalMessage
            : null;

        string? safeJsonPath = DiagnosticPrivacySanitizer.SanitizeAuditReportPath(report.JsonReportPath, report.AuditBatchId, "json");
        string? safeMdPath = DiagnosticPrivacySanitizer.SanitizeAuditReportPath(report.MarkdownReportPath, report.AuditBatchId, "md");

        string[] safeGuidance = (report.RecoveryGuidance ?? []).Select(line =>
        {
            string trimmed = (line ?? string.Empty).TrimStart();
            if (trimmed.StartsWith(AuditReportWriter.PersistenceFailureWarningPrefix, StringComparison.Ordinal))
            {
                return DiagnosticPrivacySanitizer.ClassifyAuditPersistenceError(
                    report.AuditPersistenceError ?? report.InitialAuditPersistenceError ?? trimmed,
                    isPreflight: false).SafeGuidanceLine;
            }
            if (trimmed.StartsWith("审计目录不可写", StringComparison.Ordinal))
            {
                return DiagnosticPrivacySanitizer.ClassifyAuditPersistenceError(
                    report.AuditPersistenceError ?? report.InitialAuditPersistenceError ?? trimmed,
                    isPreflight: true).SafeGuidanceLine;
            }
            return RedactPlainText(line, extraProtectedRoots);
        }).ToArray();

        return report with
        {
            TargetDriveRoot = RedactPlainText(report.TargetDriveRoot, extraProtectedRoots),
            JsonReportPath = safeJsonPath,
            MarkdownReportPath = safeMdPath,
            AuditPersistenceError = safeCurrentErr,
            InitialAuditPersistenceError = safeHistoricalErr,
            RecoveryGuidance = safeGuidance,
            Items = report.Items.Select(i =>
            {
                bool sensitive = IsPersonalOrUserSensitivePath(i.TargetPath) ||
                                 DiagnosticPrivacySanitizer.IsUnderAnyRoot(i.TargetPath, extraProtectedRoots);
                string safeMsg = string.Equals(i.Status, "BlockedAuditDestinationUnavailable", StringComparison.OrdinalIgnoreCase)
                    ? DiagnosticPrivacySanitizer.ClassifyAuditPersistenceError(
                        report.AuditPersistenceError ?? report.InitialAuditPersistenceError ?? i.Message,
                        isPreflight: true).SafeCurrentMessage
                    : RedactPlainText(i.Message, extraProtectedRoots);
                return i with
                {
                    TargetPath = sensitive ? RedactProtectedPath(i.TargetPath, isDirectory: true) : RedactPlainText(i.TargetPath, extraProtectedRoots),
                    Message = safeMsg,
                    FileDetails = i.FileDetails?.Select(fd =>
                    {
                        bool fdSensitive = IsPersonalOrUserSensitivePath(fd.CanonicalPath) ||
                                           DiagnosticPrivacySanitizer.IsUnderAnyRoot(fd.CanonicalPath, extraProtectedRoots);
                        return fd with
                        {
                            CanonicalPath = fdSensitive ? RedactProtectedPath(fd.CanonicalPath, isDirectory: false) : RedactPlainText(fd.CanonicalPath, extraProtectedRoots)
                        };
                    }).ToArray()
                };
            }).ToArray()
        };
    }

    public static CleanupPlan? RedactPlan(CleanupPlan? plan)
    {
        if (plan == null) return null;
        return plan with
        {
            TargetDriveRoot = RedactPlainText(plan.TargetDriveRoot),
            RejectionMessage = plan.RejectionMessage != null ? RedactPlainText(plan.RejectionMessage) : null,
            Warnings = plan.Warnings.Select(w => RedactPlainText(w)).ToArray(),
            FrozenExcludedPaths = plan.FrozenExcludedPaths?.Select(p => RedactPlainText(p)).ToArray(),
            Items = plan.Items.Select(i => i with
            {
                DisplayName = IsPersonalOrUserSensitivePath(i.TargetPath) ? RedactedFilePlaceholder : RedactPlainText(i.DisplayName),
                TargetPath = IsPersonalOrUserSensitivePath(i.TargetPath) ? RedactProtectedPath(i.TargetPath, i.Kind != TargetKind.SingleFile) : RedactPlainText(i.TargetPath),
                Reason = RedactPlainText(i.Reason),
                PrunedProtectedPaths = i.PrunedProtectedPaths.Select(p => RedactPlainText(p)).ToArray(),
                ExpandedFiles = i.ExpandedFiles.Select(f => f with
                {
                    CanonicalPath = IsPersonalOrUserSensitivePath(f.CanonicalPath) ? RedactProtectedPath(f.CanonicalPath, isDirectory: false) : RedactPlainText(f.CanonicalPath)
                }).ToArray(),
                SkippedLongPathEntries = i.SkippedLongPathEntries?.Select(p => RedactPlainText(p)).ToArray() ?? [],
                SkippedLongPathRecords = i.SkippedLongPathRecords?.Select(r => r with
                {
                    CanonicalPath = RedactPlainText(r.CanonicalPath),
                    Reason = RedactPlainText(r.Reason),
                    OriginalEntry = null
                }).ToArray() ?? []
            }).ToArray()
        };
    }

    public static SnapshotDiffReport? RedactSnapshotDiff(SnapshotDiffReport? diff)
    {
        if (diff == null) return null;
        return diff with
        {
            Entries = diff.Entries.Select(e => e with
            {
                Path = IsPersonalOrUserSensitivePath(e.Path) ? RedactProtectedPath(e.Path, isDirectory: true) : RedactPlainText(e.Path),
                OwnerApp = RedactPlainText(e.OwnerApp),
                Note = RedactPlainText(e.Note)
            }).ToArray()
        };
    }

    public static string ExportClientMarkdown(
        ScanReport scanReport,
        CleanupAuditReport? auditReport = null,
        bool redactPersonalInfo = true)
    {
        ArgumentNullException.ThrowIfNull(scanReport);
        IReadOnlyList<string> extraRoots = redactPersonalInfo ? CollectExtraProtectedRoots(scanReport) : [];
        ScanReport effectiveScan = redactPersonalInfo ? RedactScanReport(scanReport, extraRoots) : scanReport;
        CleanupAuditReport? effectiveAudit = redactPersonalInfo ? RedactAuditReport(auditReport, extraRoots) : auditReport;

        var sb = new StringBuilder();
        sb.AppendLine("# 磁盘空间诊断与清理简明报告（客户版）");
        sb.AppendLine();
        sb.AppendLine($"- **目标盘符**：`{effectiveScan.TargetDriveRoot}`");
        sb.AppendLine($"- **诊断时间**：{effectiveScan.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"- **磁盘容量 / 当前可用**：{AuditReportWriter.FormatBytes(effectiveScan.DriveTotalBytes)} / {AuditReportWriter.FormatBytes(effectiveScan.DriveFreeBytes)}");
        sb.AppendLine($"- **诊断模式**：{effectiveScan.Session?.ProfileName ?? "深度分析"}");
        if (redactPersonalInfo)
        {
            sb.AppendLine("- **隐私保护**：本报告已自动脱敏系统用户名、个人目录与私人文件名，不包含文件内容、密码或令牌。");
        }
        sb.AppendLine();

        sb.AppendLine("## 一、主要空间占用摘要");
        if (effectiveScan.SpaceAccounting != null)
        {
            var sa = effectiveScan.SpaceAccounting;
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

        var topApps = (effectiveScan.AppBreakdowns ?? []).Take(8).ToList();
        if (topApps.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("| 应用 / 归属 | 占用空间 | 项目数 |");
            sb.AppendLine("|---|---:|---:|");
            foreach (AppSpaceBreakdown app in topApps)
            {
                sb.AppendLine($"| {app.AppName} | {AuditReportWriter.FormatBytes(app.AllocatedBytes)} | {app.ItemCount:N0} |");
            }
        }
        sb.AppendLine();

        if (effectiveAudit != null)
        {
            sb.AppendLine("## 二、本次处理结果");
            sb.AppendLine($"- **执行类型**：{(effectiveAudit.IsDryRun ? "仅只读预览（未改动任何文件）" : effectiveAudit.WasCancelled ? "实际执行（中途已取消）" : "实际执行")}");
            sb.AppendLine($"- **已移入回收站（可还原）**：{AuditReportWriter.FormatBytes(effectiveAudit.ActualRecycledBytes)}");
            sb.AppendLine($"- **已永久清理**：{AuditReportWriter.FormatBytes(effectiveAudit.ActualPermanentDeletedBytes)}");
            if (effectiveAudit.Items.Any(i => i.IsReclaimedBytesUnknown))
            {
                sb.AppendLine("- **释放量未知项**：存在系统维护后查失败/超时/取消的条目，其释放量未计入上述已确认永久清理字节。");
            }
            var mixedItems = effectiveAudit.Items
                .Where(i => (i.RecycledFiles > 0 && i.PermanentDeletedFiles > 0) ||
                            i.Status.Contains("Mixed", StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (mixedItems.Count > 0)
            {
                sb.AppendLine($"- **混合处理明细**：共 {mixedItems.Count} 个项目同时包含可还原回收与永久删除文件。");
                foreach (CleanupExecutionItemResult mi in mixedItems)
                {
                    sb.AppendLine($"  - {mi.Category}：{mi.Message}");
                }
            }
            sb.AppendLine($"- **磁盘实际可用变化**：{(effectiveAudit.ActualDriveDeltaBytes < 0 ? "-" : "+")}{AuditReportWriter.FormatBytes(Math.Abs(effectiveAudit.ActualDriveDeltaBytes))}");
            sb.AppendLine($"- **跳过/锁定项**：{effectiveAudit.TotalSkippedItems} | **安全拦截项**：{effectiveAudit.TotalBlockedItems} | **未开始**：{effectiveAudit.TotalNotStartedItems}");
            sb.AppendLine();
            sb.AppendLine("## 三、恢复与安全说明");
            foreach (string line in effectiveAudit.RecoveryGuidance)
            {
                sb.AppendLine($"- {line}");
            }
        }
        else
        {
            long recEst = effectiveScan.CleanupCandidates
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
            ? (typeof(DiagnosticReportExporter).Assembly.GetName().Version?.ToString(3) ?? "2.5.3")
            : toolVersion;

        IReadOnlyList<string> extraRoots = redactPersonalInfo ? CollectExtraProtectedRoots(scanReport) : [];
        ScanReport effectiveScan = redactPersonalInfo ? RedactScanReport(scanReport, extraRoots) : scanReport;
        CleanupAuditReport? effectiveAudit = redactPersonalInfo ? RedactAuditReport(auditReport, extraRoots) : auditReport;

        var payload = new
        {
            SchemaVersion = "2.1",
            ToolVersion = resolvedToolVersion,
            RedactedPersonalInfo = redactPersonalInfo,
            GeneratedAtUtc = DateTime.UtcNow,
            Session = effectiveScan.Session,
            StageStatuses = effectiveScan.StageStatuses,
            SpaceAccounting = effectiveScan.SpaceAccounting,
            SmallFileClusters = effectiveScan.SmallFileClusters,
            AppBreakdowns = effectiveScan.AppBreakdowns,
            SnapshotDiff = effectiveScan.SnapshotDiff,
            ScanReport = effectiveScan,
            AuditReport = effectiveAudit
        };
        string json = JsonSerializer.Serialize(payload, JsonOptions);
        return redactPersonalInfo ? RedactSensitiveText(json, redactPersonalInfo: true) : json;
    }
}
