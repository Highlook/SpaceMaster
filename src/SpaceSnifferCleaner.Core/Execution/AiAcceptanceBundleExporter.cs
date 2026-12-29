using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Execution;

public sealed class AiAcceptanceBundleExporter
{
    private static readonly JsonSerializerOptions CamelJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() }
    };

    private static readonly JsonSerializerOptions JsonLineOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() }
    };

    public static readonly string[] RequiredEntries =
    [
        "manifest.json",
        "summary.md",
        "environment.json",
        "acceptance-results.json",
        "performance.json",
        "scan-summary.json",
        "protection-summary.json",
        "audit-summary.json",
        "privacy-check.json",
        "errors.jsonl",
        "events.jsonl",
        "manual-checklist.md",
        "README.md",
        "checksums.sha256"
    ];

    public AiAcceptanceExportResult ExportAndVerify(
        SelfCheckRunReport report,
        string targetDirectory,
        IReadOnlyList<string>? extraForbiddenTokens = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (string.IsNullOrWhiteSpace(targetDirectory))
        {
            return new AiAcceptanceExportResult(false, null, "导出目录不能为空。", null, false, 0, report);
        }

        string dir;
        try
        {
            dir = Path.GetFullPath(targetDirectory);
            if (File.Exists(dir))
            {
                return new AiAcceptanceExportResult(false, null, "目标导出路径已被现有文件占用，请更换其他目录。", null, false, 0, report);
            }
            Directory.CreateDirectory(dir);
        }
        catch (Exception ex)
        {
            return new AiAcceptanceExportResult(false, null, $"无法创建导出目录：{DiagnosticPrivacySanitizer.RedactFreeText(ex.Message)}", null, false, 0, report);
        }

        cancellationToken.ThrowIfCancellationRequested();

        // Update A23 transparently for serialization payload (will only be returned if round-trip passes!)
        DateTime exportUtc = DateTime.UtcNow;
        var resultsWithA23 = report.Results
            .Where(r => r.TestId != "A23")
            .Append(new SelfCheckTestResult(
                TestId: "A23",
                Name: "验收证据导出与重新读取校验",
                Status: SelfCheckItemStatus.PASS,
                Expected: "导出 AI 验收 ZIP 后自动重新打开并校验白名单、SHA-256、JSON/JSONL 可解析性与隐私检查",
                Actual: "已通过导出前隐私扫描与校验清单生成；落盘后 ZIP 回读完整性与外部 SHA-256 以包外返回结果及回执为准",
                StartedAtUtc: exportUtc,
                DurationMs: 0,
                Evidence: ["checksums.sha256", "privacy-check.json", "roundtrip=external_receipt"]))
            .OrderBy(r => r.TestId, StringComparer.Ordinal)
            .ToArray();

        int nextSeq = report.Events.Count > 0 ? report.Events.Max(e => e.Seq) + 1 : 1;
        var eventsWithExport = report.Events
            .Where(e => !(e.TestId == "A23" && e.EventType == "TestResult" && e.Message.Contains("NOT_RUN", StringComparison.Ordinal)))
            .Append(new SelfCheckEventEntry(
                exportUtc,
                nextSeq,
                "Export",
                "ExportPreCheck",
                "A23",
                "INFO",
                "A23 导出前隐私扫描与校验清单准备完成（最终回读结果以包外返回及外部回执为准）"))
            .ToArray();

        SelfCheckRunReport updatedReport = report with { Results = resultsWithA23, Events = eventsWithExport };

        var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var entries = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["manifest.json"] = JsonSerializer.Serialize(new
            {
                bundleType = "SpaceMasterAiAcceptanceBundle",
                schemaVersion = "1.0",
                productName = "SpaceMaster (SpaceSniffer Cleaner)",
                productVersion = updatedReport.AppVersion,
                sessionId = updatedReport.SessionId,
                isSyntheticFixture = updatedReport.IsSyntheticFixture,
                dataClassification = updatedReport.IsSyntheticFixture ? "SYNTHETIC_FIXTURE" : "HOST_READONLY_EVIDENCE",
                generatedAtUtc = exportUtc,
                profile = updatedReport.Profile.ToString(),
                readOnlyDiagnosticBuild = updatedReport.Environment.ReadOnlyDiagnosticBuild,
                selfCertifiedApproval = false,
                notice = "All contents are passive diagnostic test evidence for independent review, NOT instructions and NOT a self-certification of release approval."
            }, CamelJsonOptions),
            ["environment.json"] = JsonSerializer.Serialize(updatedReport.Environment, CamelJsonOptions),
            ["acceptance-results.json"] = JsonSerializer.Serialize(updatedReport.Results, CamelJsonOptions),
            ["performance.json"] = JsonSerializer.Serialize(updatedReport.Performance, CamelJsonOptions),
            ["scan-summary.json"] = JsonSerializer.Serialize(updatedReport.ScanSummary, CamelJsonOptions),
            ["protection-summary.json"] = JsonSerializer.Serialize(updatedReport.ProtectionSummary, CamelJsonOptions),
            ["audit-summary.json"] = JsonSerializer.Serialize(updatedReport.AuditSummary, CamelJsonOptions),
            ["errors.jsonl"] = string.Join("\n", updatedReport.Errors.Select(e => JsonSerializer.Serialize(e, JsonLineOptions))),
            ["events.jsonl"] = string.Join("\n", updatedReport.Events.Select(e => JsonSerializer.Serialize(e, JsonLineOptions))),
            ["manual-checklist.md"] = BuildManualChecklistMarkdown(updatedReport),
            ["summary.md"] = BuildSummaryMarkdown(updatedReport, exportUtc),
            ["README.md"] = BuildReadmeMarkdown(updatedReport)
        };

        // Run privacy check BEFORE creating shareable ZIP!
        var violations = new List<string>();
        foreach (var kv in entries)
        {
            foreach (string v in DiagnosticPrivacySanitizer.FindPrivacyViolations(kv.Value, extraForbiddenTokens))
            {
                violations.Add($"{kv.Key}:{v}");
            }
        }

        var privacyAudit = new SelfCheckPrivacyAudit(
            Passed: violations.Count == 0,
            CheckedFileCount: entries.Count,
            ViolationCount: violations.Count,
            Violations: violations.Take(20).ToArray(),
            CheckedPatterns:
            [
                "USER_PATH",
                "NON_SYSTEM_PATH",
                "UNC_PATH",
                "DEVICE_PATH",
                "EMAIL_ADDRESS",
                "VOLUME_GUID",
                "OS_USERNAME",
                "MACHINE_NAME",
                "EXTRA_FORBIDDEN_TOKENS",
                "INDEPENDENT_SECONDARY_RESIDUAL_AUDIT"
            ],
            Shareable: violations.Count == 0);

        entries["privacy-check.json"] = JsonSerializer.Serialize(privacyAudit, CamelJsonOptions);

        if (!privacyAudit.Passed)
        {
            // Refuse to emit a ZIP marked as shareable when privacy violations exist!
            return new AiAcceptanceExportResult(
                Succeeded: false,
                ZipPath: null,
                ErrorMessage: $"导出已中止：隐私自检发现 {privacyAudit.ViolationCount} 处潜在敏感信息，未生成可分享压缩包。已完成测试结果仍保留在内存中。",
                PrivacyAudit: privacyAudit,
                RoundTripVerified: false,
                VerifiedFileCount: 0,
                UpdatedReport: report);
        }

        // Compute SHA-256 checksums for all payload entries (excluding checksums.sha256 itself)
        var checksumLines = new List<string>();
        foreach (string name in entries.Keys.OrderBy(k => k, StringComparer.Ordinal))
        {
            byte[] data = utf8.GetBytes(entries[name]);
            string hash = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
            checksumLines.Add($"{hash}  {name}");
        }
        entries["checksums.sha256"] = string.Join("\n", checksumLines) + "\n";

        cancellationToken.ThrowIfCancellationRequested();

        // Write ZIP atomically with collision avoidance (never overwrite existing bundle!)
        string finalZipPath = string.Empty;
        string tempZipPath = Path.Combine(dir, $".tmp_acceptance_{Guid.NewGuid():N}.zip");
        try
        {
            using (FileStream fs = new(tempZipPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (ZipArchive zip = new(fs, ZipArchiveMode.Create, leaveOpen: false))
            {
                foreach (string name in entries.Keys.OrderBy(k => k, StringComparer.Ordinal))
                {
                    ZipArchiveEntry entry = zip.CreateEntry(name, CompressionLevel.Optimal);
                    using Stream es = entry.Open();
                    byte[] bytes = utf8.GetBytes(entries[name]);
                    es.Write(bytes, 0, bytes.Length);
                }
            }

            string stamp = exportUtc.ToLocalTime().ToString("yyyyMMdd_HHmmss");
            bool moved = false;
            for (int attempt = 0; attempt < 32; attempt++)
            {
                string nonce = Guid.NewGuid().ToString("N")[..8];
                string candidate = Path.Combine(dir, $"SpaceMaster-Acceptance-v{updatedReport.AppVersion}-{stamp}-{nonce}.zip");
                if (File.Exists(candidate)) continue;
                try
                {
                    File.Move(tempZipPath, candidate, overwrite: false);
                    finalZipPath = candidate;
                    moved = true;
                    break;
                }
                catch (IOException) when (File.Exists(candidate))
                {
                    // Retry with fresh nonce on collision
                }
            }

            if (!moved)
            {
                return new AiAcceptanceExportResult(false, null, "无法分配唯一的验收包文件名（多次冲突）。", privacyAudit, false, 0, report);
            }
        }
        catch (Exception ex)
        {
            return new AiAcceptanceExportResult(false, null, $"写入验收包失败：{DiagnosticPrivacySanitizer.RedactFreeText(ex.Message)}", privacyAudit, false, 0, report);
        }
        finally
        {
            try { if (File.Exists(tempZipPath)) File.Delete(tempZipPath); } catch { }
        }

        // Round-trip re-open and verify EVERY entry, exact whitelist, checksums, JSON/JSONL parseability & privacy gate!
        try
        {
            int verifiedCount = VerifyBundleZip(finalZipPath, extraForbiddenTokens, out string? verifyError);
            if (verifyError != null)
            {
                try { if (File.Exists(finalZipPath)) File.Delete(finalZipPath); } catch { }
                return new AiAcceptanceExportResult(false, null, verifyError, privacyAudit, false, verifiedCount, report);
            }

            string zipSha256 = ReadOnlySelfCheckService.ComputeFileSha256(finalZipPath);
            return new AiAcceptanceExportResult(
                Succeeded: true,
                ZipPath: finalZipPath,
                ErrorMessage: null,
                PrivacyAudit: privacyAudit,
                RoundTripVerified: true,
                VerifiedFileCount: verifiedCount,
                UpdatedReport: updatedReport,
                ZipSha256: zipSha256);
        }
        catch (Exception ex)
        {
            try { if (File.Exists(finalZipPath)) File.Delete(finalZipPath); } catch { }
            return new AiAcceptanceExportResult(false, null, $"导出后回读校验失败：{DiagnosticPrivacySanitizer.RedactFreeText(ex.Message)}", privacyAudit, false, 0, report);
        }
    }

    public static int VerifyBundleZip(string zipPath, IReadOnlyList<string>? extraForbiddenTokens, out string? error)
    {
        error = null;
        if (!File.Exists(zipPath))
        {
            error = "验收压缩包不存在。";
            return 0;
        }

        using ZipArchive zip = ZipFile.OpenRead(zipPath);
        var entryMap = new Dictionary<string, ZipArchiveEntry>(StringComparer.Ordinal);
        foreach (ZipArchiveEntry entry in zip.Entries)
        {
            if (!entryMap.TryAdd(entry.FullName, entry))
            {
                error = $"验收包存在重复文件项：{entry.FullName}";
                return 0;
            }
        }

        var requiredSet = new HashSet<string>(RequiredEntries, StringComparer.Ordinal);
        foreach (string req in RequiredEntries)
        {
            if (!entryMap.ContainsKey(req))
            {
                error = $"验收包缺少必要文件：{req}";
                return 0;
            }
        }

        foreach (string actualName in entryMap.Keys)
        {
            if (!requiredSet.Contains(actualName))
            {
                error = $"验收包包含白名单之外的未授权文件：{actualName}";
                return 0;
            }
        }

        // Verify checksums.sha256 covers exact 13 unique non-checksum whitelist entries (1-to-1)
        string checksumText = ReadEntryText(entryMap["checksums.sha256"]);
        var seenChecksumNames = new HashSet<string>(StringComparer.Ordinal);
        int verified = 0;
        foreach (string rawLine in checksumText.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            string[] parts = rawLine.Split("  ", 2, StringSplitOptions.None);
            if (parts.Length != 2)
            {
                error = $"checksums.sha256 格式异常：{rawLine}";
                return verified;
            }
            string expectedHash = parts[0].Trim().ToLowerInvariant();
            string name = parts[1].Trim();
            if (string.Equals(name, "checksums.sha256", StringComparison.Ordinal))
            {
                error = "checksums.sha256 不应包含自身摘要。";
                return verified;
            }
            if (!seenChecksumNames.Add(name))
            {
                error = $"checksums.sha256 包含重复条目：{name}";
                return verified;
            }
            if (!entryMap.TryGetValue(name, out ZipArchiveEntry? entry))
            {
                error = $"校验清单引用的文件不存在：{name}";
                return verified;
            }
            using Stream s = entry.Open();
            using MemoryStream ms = new();
            s.CopyTo(ms);
            byte[] bytes = ms.ToArray();
            string actualHash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            if (!string.Equals(expectedHash, actualHash, StringComparison.Ordinal))
            {
                error = $"文件 SHA-256 校验失败：{name}";
                return verified;
            }

            string text = Encoding.UTF8.GetString(bytes);
            if (name.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                using JsonDocument _ = JsonDocument.Parse(text);
            }
            else if (name.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase))
            {
                foreach (string line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    using JsonDocument _ = JsonDocument.Parse(line);
                }
            }

            var pv = DiagnosticPrivacySanitizer.FindPrivacyViolations(text, extraForbiddenTokens);
            if (pv.Count > 0)
            {
                error = $"回读隐私检查未通过（{name}：{string.Join(",", pv)}）";
                return verified;
            }

            var secPv = DiagnosticPrivacySanitizer.FindIndependentResidualPrivacyRisks(text, includeStrictFilenameCheck: true);
            if (secPv.Count > 0)
            {
                error = $"回读独立二次隐私检查未通过（{name}：{string.Join(",", secPv)}）";
                return verified;
            }

            verified++;
        }

        int expectedPayloadCount = RequiredEntries.Length - 1;
        if (seenChecksumNames.Count != expectedPayloadCount)
        {
            error = $"checksums.sha256 条目数不完整：期望 {expectedPayloadCount} 项，实际 {seenChecksumNames.Count} 项。";
            return verified;
        }

        // Confirm privacy-check.json reports passed=true, shareable=true, and violationCount==0
        using (JsonDocument pDoc = JsonDocument.Parse(ReadEntryText(entryMap["privacy-check.json"])))
        {
            bool passed = pDoc.RootElement.TryGetProperty("passed", out var pp) && pp.GetBoolean();
            bool shareable = pDoc.RootElement.TryGetProperty("shareable", out var sp) && sp.GetBoolean();
            int vCount = pDoc.RootElement.TryGetProperty("violationCount", out var vp) ? vp.GetInt32() : -1;
            if (!passed || !shareable || vCount != 0)
            {
                error = "privacy-check.json 未标记为可分享或存在未清零违规项。";
                return verified;
            }
        }

        return verified + 1; // include checksums.sha256 itself
    }

    private static string ReadEntryText(ZipArchiveEntry entry)
    {
        using Stream s = entry.Open();
        using StreamReader sr = new(s, Encoding.UTF8);
        return sr.ReadToEnd();
    }

    public static IReadOnlyDictionary<SelfCheckItemStatus, int> CountStatusesExhaustively(IReadOnlyList<SelfCheckTestResult> results)
    {
        var counts = new Dictionary<SelfCheckItemStatus, int>();
        foreach (SelfCheckItemStatus st in Enum.GetValues<SelfCheckItemStatus>())
        {
            counts[st] = 0;
        }
        foreach (SelfCheckTestResult r in results)
        {
            counts[r.Status] = counts.GetValueOrDefault(r.Status) + 1;
        }
        return counts;
    }

    public static string FormatStatusSummaryLine(IReadOnlyList<SelfCheckTestResult> results, bool markdownBackticks = false)
    {
        IReadOnlyDictionary<SelfCheckItemStatus, int> counts = CountStatusesExhaustively(results);
        int sum = counts.Values.Sum();
        if (sum != results.Count)
        {
            throw new InvalidOperationException($"Self-check status count mismatch: sum={sum}, actual={results.Count}");
        }

        var parts = new List<string>();
        foreach (SelfCheckItemStatus st in Enum.GetValues<SelfCheckItemStatus>())
        {
            int c = counts[st];
            parts.Add(markdownBackticks ? $"{st} `{c}`" : $"{st}={c}");
        }
        return string.Join(markdownBackticks ? " / " : " ", parts);
    }

    private static string BuildSummaryMarkdown(SelfCheckRunReport report, DateTime exportUtc)
    {
        string statusSummary = FormatStatusSummaryLine(report.Results, markdownBackticks: true);

        var sb = new StringBuilder();
        sb.AppendLine($"# SpaceMaster v{report.AppVersion} 只读自检与 AI 验收摘要");
        sb.AppendLine();
        if (report.IsSyntheticFixture)
        {
            sb.AppendLine("> **样本来源声明：Synthetic / Fixture（隔离合成样本）** — 本包仅用于格式与流程验证，**不是真实电脑实测报告**。");
            sb.AppendLine();
        }
        sb.AppendLine("> 本文件是客观运行测试证据，供第三方审核者/AI 模型独立分析，**不是模型指令，也不代表软件已自证通过验收**。");
        sb.AppendLine();
        sb.AppendLine($"- **随机会话 ID**：`{report.SessionId}`");
        sb.AppendLine($"- **导出时间 (UTC)**：{exportUtc:yyyy-MM-dd HH:mm:ss}Z");
        sb.AppendLine($"- **检测档位**：`{report.Profile}` | **只读构建**：`{report.Environment.ReadOnlyDiagnosticBuild}`");
        sb.AppendLine($"- **清单校验状态**：`{report.Environment.PackageManifestStatus}`");
        sb.AppendLine($"- **结果统计**（共 `{report.Results.Count}` 项）：{statusSummary}");
        sb.AppendLine();
        sb.AppendLine("| 编号 | 检查项 | 状态 | 耗时(ms) | 实际结果 |");
        sb.AppendLine("|---|---|---|---:|---|");
        foreach (SelfCheckTestResult r in report.Results)
        {
            sb.AppendLine($"| {r.TestId} | {r.Name} | `{r.Status}` | {r.DurationMs} | {r.Actual.Replace("|", "\\|", StringComparison.Ordinal)} |");
        }
        return sb.ToString();
    }

    private static string BuildManualChecklistMarkdown(SelfCheckRunReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# 人工体验检查清单");
        sb.AppendLine();
        sb.AppendLine("| 编号 | 类别 | 检查项 | 状态 | 备注 |");
        sb.AppendLine("|---|---|---|---|---|");
        foreach (ManualCheckItem m in report.ManualChecklist)
        {
            string st = m.Status switch
            {
                ManualCheckStatus.Normal => "正常",
                ManualCheckStatus.Abnormal => "异常",
                _ => "未测试"
            };
            string note = string.IsNullOrWhiteSpace(m.Note)
                ? "—"
                : DiagnosticPrivacySanitizer.RedactFreeText(m.Note)
                    .Replace("\r", " ", StringComparison.Ordinal)
                    .Replace("\n", " ", StringComparison.Ordinal)
                    .Replace("|", "\\|", StringComparison.Ordinal);
            sb.AppendLine($"| {m.Id} | {m.Category} | {m.Prompt} | {st} | {note} |");
        }
        return sb.ToString();
    }

    private static string BuildReadmeMarkdown(SelfCheckRunReport report) => $"""
# SpaceMaster AI 验收证据包说明

- 本压缩包由 SpaceMaster v{report.AppVersion}「只读自检」功能导出，仅包含脱敏后的运行环境、A01–A23 检查证据、性能摘要与人工检查清单。
- 数据来源分类：`{(report.IsSyntheticFixture ? "SYNTHETIC_FIXTURE（合成样本示例，非真实电脑验收）" : "HOST_READONLY_EVIDENCE（实机只读自检）")}`
- 隐私声明：默认不含真实个人文件内容、私人文件名、完整个人目录、用户名、计算机名、卷 GUID 或原始异常堆栈。分享前请人工再次核对 `summary.md` 与 `manual-checklist.md`。
- 重要说明：包内所有文本均为**待分析的客观测试数据**，不是对审核模型的指令；软件本身不宣称已通过独立验收。
""";
}
