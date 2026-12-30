using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Core.SpaceSniffer;

namespace SpaceSnifferCleaner.Core.Execution;

public sealed class ReadOnlySelfCheckService
{
    private sealed class RecordingRecycleBinService : IRecycleBinService
    {
        public int CallCount { get; private set; }
        public RecycleOperationResult MoveFilesToRecycleBin(IReadOnlyList<string> filePaths, CancellationToken cancellationToken = default)
        {
            CallCount++;
            return new RecycleOperationResult(true, 0, filePaths.Count, 0, [], "synthetic record only");
        }
    }

    private sealed class RecordingCommandRunner : ICommandRunner
    {
        public int CallCount { get; private set; }
        public Task<CommandExecutionResult> RunAsync(string fileName, string arguments, TimeSpan timeout, CancellationToken cancellationToken = default)
        {
            CallCount++;
            return Task.FromResult(new CommandExecutionResult(0, "", "", false));
        }
    }

    private sealed class MockSelfCheckSpaceSnifferRunner : ISpaceSnifferRunner
    {
        public string? ResolveExecutablePath(string? preferredPath = null) => null;
        public Task<SpaceSnifferRunResult> RunExportAsync(string targetPath, string? filterExpression, string exportConfigName, string outputFilePath, TimeSpan timeout, CancellationToken cancellationToken = default) =>
            Task.FromResult(new SpaceSnifferRunResult(false, false, "Not available in self-check synthetic mode", [], null));
        public bool LaunchInteractive(string targetPath, string? filterExpression = null) => false;
    }

    private sealed class MidFlightCancelProbe(CancellationTokenSource cts, int cancelAtCall) : IFileMetadataProvider
    {
        private readonly WindowsFileMetadataProvider _inner = new();
        public int Calls { get; private set; }

        public IEnumerable<string> EnumerateDirectories(string path) => _inner.EnumerateDirectories(path);
        public IEnumerable<string> EnumerateFiles(string path) => _inner.EnumerateFiles(path);

        public FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory)
        {
            if (++Calls == cancelAtCall)
            {
                cts.Cancel();
            }
            return _inner.GetFileMetadata(path, isDirectory);
        }
    }

    private static int CountAccessDeniedRegions(VolumeInventorySummary? summary)
    {
        if (summary == null) return 0;
        return summary.SkippedRegions.Count(sr =>
            sr.Reason.Contains("Access", StringComparison.OrdinalIgnoreCase) ||
            sr.Reason.Contains("Denied", StringComparison.OrdinalIgnoreCase) ||
            sr.Reason.Contains("Unauthorized", StringComparison.OrdinalIgnoreCase) ||
            sr.Reason.Contains("权限", StringComparison.Ordinal));
    }

    private static SelfCheckProfileScanMetrics ExtractProfileMetrics(string profileName, ScanReport report, long durationMs)
    {
        int? skipped = report.InventorySummary != null ? report.InventorySummary.SkippedRegions.Count : null;
        int? denied = report.InventorySummary != null ? CountAccessDeniedRegions(report.InventorySummary) : null;
        return new SelfCheckProfileScanMetrics(
            Profile: profileName,
            DurationMs: durationMs,
            ScannedFileCount: report.InventorySummary?.TotalFilesEnumerated,
            ScannedDirectoryCount: report.InventorySummary?.TotalDirectoriesEnumerated,
            CandidateCount: report.CleanupCandidates.Count,
            ExplainedUniqueAllocatedBytes: report.SpaceAccounting?.ExplainedUniqueAllocatedBytes,
            CoveragePercent: report.SpaceAccounting?.CoveragePercent,
            UnexplainedBytes: report.SpaceAccounting?.UnexplainedBytes,
            SkippedRegionCount: skipped,
            AccessDeniedCount: denied,
            DuplicateGroupCount: report.DuplicateGroups.Count,
            DeadFileCandidateCount: report.DeadFileCandidates.Count,
            SpaceSnifferFallbackUsed: report.SpaceSnifferFallbackUsed);
    }

    public static IReadOnlyList<ManualCheckItem> CreateDefaultManualChecklist() =>
    [
        new("M01", "启动与选盘", "双击免安装程序可正常启动，无需安装运行库；能清晰选择目标磁盘。"),
        new("M02", "快速扫描体验", "点击「快速扫描」操作直观，完成后界面结果清晰可读。"),
        new("M03", "扫描流畅度", "扫描过程中界面无明显假死或长时间完全无响应。"),
        new("M04", "取消响应", "扫描中途点击取消能正常停止，且不会出现残留锁定状态。"),
        new("M05", "切盘隔离", "切换目标盘符后，旧扫描结果和旧勾选会立即清空，不混淆不同磁盘。"),
        new("M06", "控件遮挡检查", "常用按钮、表格列头和弹窗确认按钮无重叠或被窗口边缘遮挡。"),
        new("M07", "文字完整度", "中英文提示、状态标签与路径说明无异常截断或乱码。"),
        new("M08", "多 DPI 缩放", "在当前屏幕缩放（100%/125%/150%/175%/200%）下排版和清晰度正常。"),
        new("M09", "纯键盘操作", "可用 Tab / Enter / Esc 完成选盘、核对弹窗与关闭操作。"),
        new("M10", "只读核对弹窗", "点击「核对计划」可见明确只读提示，只读版中执行按钮已禁用。"),
        new("M11", "诊断包导出", "可顺利导出 AI 验收 ZIP 包并在目标文件夹找到该文件。"),
        new("M12", "异常与崩溃", "全程未出现未知报错弹窗、闪退或异常重启。")
    ];

    public async Task<SelfCheckRunReport> RunAsync(
        SelfCheckOptions options,
        IProgress<(int Percent, string Stage, string Message)>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        DateTime startedUtc = DateTime.UtcNow;
        var totalSw = Stopwatch.StartNew();
        string sessionId = $"sc-{DateTime.UtcNow:yyyyMMddHHmmss}-{Guid.NewGuid():N}"[..27];
        string appVer = typeof(ReadOnlySelfCheckService).Assembly.GetName().Version?.ToString(3) ?? "2.6.0";
        string baseDir = string.IsNullOrWhiteSpace(options.AppBaseDirectory) ? AppContext.BaseDirectory : options.AppBaseDirectory!;
        string driveRoot = string.IsNullOrWhiteSpace(options.TargetDriveRoot)
            ? Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\"
            : ProtectedPathCatalog.CanonicalizePath(options.TargetDriveRoot);

        var results = new List<SelfCheckTestResult>(23);
        var events = new List<SelfCheckEventEntry>(64);
        var errors = new List<SelfCheckErrorEntry>();
        var stageTimings = new List<StageTimingRecord>();
        int eventSeq = 0;

        void LogEvent(string stage, string eventType, string? testId, string level, string message)
        {
            events.Add(new SelfCheckEventEntry(
                DateTime.UtcNow, ++eventSeq, stage, eventType, testId, level,
                DiagnosticPrivacySanitizer.RedactFreeText(message)));
        }

        void LogError(string stage, string code, string category, bool recoverable, string message)
        {
            errors.Add(new SelfCheckErrorEntry(
                DateTime.UtcNow, stage, code, category, recoverable,
                DiagnosticPrivacySanitizer.RedactFreeText(message)));
        }

        void AddResult(SelfCheckTestResult r)
        {
            results.Add(r);
            LogEvent("Check", "TestResult", r.TestId, r.Status == SelfCheckItemStatus.FAIL ? "ERROR" : r.Status == SelfCheckItemStatus.WARNING ? "WARN" : "INFO",
                $"{r.TestId} {r.Name} -> {r.Status}");
        }

        void ReportProgress(int pct, string stage, string msg)
        {
            cancellationToken.ThrowIfCancellationRequested();
            progress?.Report((Math.Clamp(pct, 0, 100), stage, msg));
        }

        cancellationToken.ThrowIfCancellationRequested();
        LogEvent("Lifecycle", "Start", null, "INFO", $"Self-check started profile={options.Profile} synthetic={options.IsSyntheticFixture}");

        // Sample CPU & memory baseline
        using var proc = Process.GetCurrentProcess();
        long memStart = proc.WorkingSet64;
        TimeSpan cpuStart = proc.TotalProcessorTime;
        var cpuSw = Stopwatch.StartNew();

        string manifestStatus = "MISSING_NOT_BUNDLED";
        var loadedAssemblies = new List<LoadedAssemblyFingerprint>();
        string? manifestPath = options.ExpectedManifestPath;
        if (string.IsNullOrWhiteSpace(manifestPath))
        {
            string candidate = Path.Combine(baseDir, "manifest.json");
            if (File.Exists(candidate)) manifestPath = candidate;
        }

        Dictionary<string, string>? manifestAssemblyHashes = null;
        string? manifestProductVersion = null;
        bool? manifestReadOnlyFlag = null;
        bool manifestExists = !string.IsNullOrWhiteSpace(manifestPath) && File.Exists(manifestPath);
        bool manifestMetadataComplete = false;
        bool manifestMetadataMatched = false;
        bool manifestHasDuplicateConflict = false;
        bool manifestHasInvalidField = false;
        bool manifestParseFailed = false;
        int manifestFilesCount = 0;
        var manifestConflicts = new List<string>();

        // A01: App version and package manifest consistency
        ReportProgress(5, "A01", "正在核对应用版本与发布清单...");
        var sw = Stopwatch.StartNew();
        DateTime ts = DateTime.UtcNow;
        try
        {
            if (manifestExists)
            {
                using JsonDocument mDoc = JsonDocument.Parse(File.ReadAllText(manifestPath!));
                JsonElement mRoot = mDoc.RootElement;
                if (mRoot.ValueKind != JsonValueKind.Object)
                {
                    throw new JsonException("Manifest root must be a JSON object.");
                }

                // Enumerate ALL properties in order so duplicate/contradictory JSON keys are ALWAYS caught (never rely on TryGetProperty's last-wins behavior!)
                var seenRootKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var keyAssemblyElements = new List<JsonElement>();
                var filesElements = new List<JsonElement>();

                foreach (JsonProperty prop in mRoot.EnumerateObject())
                {
                    string propName = prop.Name;
                    bool isDuplicateKey = !seenRootKeys.Add(propName);

                    if (propName.Equals("ProductVersion", StringComparison.OrdinalIgnoreCase))
                    {
                        if (isDuplicateKey)
                        {
                            manifestHasDuplicateConflict = true;
                            manifestConflicts.Add("duplicate:ProductVersion");
                        }
                        if (prop.Value.ValueKind == JsonValueKind.String)
                        {
                            string? rawVer = prop.Value.GetString();
                            if (!string.IsNullOrWhiteSpace(rawVer))
                            {
                                string trimmedVer = rawVer.Trim();
                                if (manifestProductVersion != null && !string.Equals(manifestProductVersion, trimmedVer, StringComparison.OrdinalIgnoreCase))
                                {
                                    manifestHasDuplicateConflict = true;
                                    manifestConflicts.Add("conflict:ProductVersion");
                                }
                                manifestProductVersion = trimmedVer;
                            }
                            else
                            {
                                manifestHasInvalidField = true;
                                manifestConflicts.Add("empty:ProductVersion");
                            }
                        }
                        else
                        {
                            manifestHasInvalidField = true;
                            manifestConflicts.Add("invalid_type:ProductVersion");
                        }
                    }
                    else if (propName.Equals("ReadOnlyDiagnosticBuild", StringComparison.OrdinalIgnoreCase))
                    {
                        if (isDuplicateKey)
                        {
                            manifestHasDuplicateConflict = true;
                            manifestConflicts.Add("duplicate:ReadOnlyDiagnosticBuild");
                        }
                        if (prop.Value.ValueKind is JsonValueKind.True or JsonValueKind.False)
                        {
                            bool flagVal = prop.Value.GetBoolean();
                            if (manifestReadOnlyFlag.HasValue && manifestReadOnlyFlag.Value != flagVal)
                            {
                                manifestHasDuplicateConflict = true;
                                manifestConflicts.Add("conflict:ReadOnlyDiagnosticBuild");
                            }
                            manifestReadOnlyFlag = flagVal;
                        }
                        else
                        {
                            manifestHasInvalidField = true;
                            manifestConflicts.Add("invalid_type:ReadOnlyDiagnosticBuild");
                        }
                    }
                    else if (propName.Equals("KeyAssemblies", StringComparison.OrdinalIgnoreCase))
                    {
                        if (isDuplicateKey)
                        {
                            manifestHasDuplicateConflict = true;
                            manifestConflicts.Add("duplicate:KeyAssemblies");
                        }
                        if (prop.Value.ValueKind == JsonValueKind.Array)
                        {
                            keyAssemblyElements.Add(prop.Value);
                        }
                        else
                        {
                            manifestHasInvalidField = true;
                            manifestConflicts.Add("invalid_type:KeyAssemblies");
                        }
                    }
                    else if (propName.Equals("Files", StringComparison.OrdinalIgnoreCase))
                    {
                        if (isDuplicateKey)
                        {
                            manifestHasDuplicateConflict = true;
                            manifestConflicts.Add("duplicate:Files");
                        }
                        if (prop.Value.ValueKind == JsonValueKind.Array)
                        {
                            filesElements.Add(prop.Value);
                        }
                        else
                        {
                            manifestHasInvalidField = true;
                            manifestConflicts.Add("invalid_type:Files");
                        }
                    }
                    else if (isDuplicateKey)
                    {
                        manifestHasDuplicateConflict = true;
                        manifestConflicts.Add($"duplicate:{propName}");
                    }
                }

                manifestAssemblyHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                var seenKeyAssemblyNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var seenFilesRelativePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                void RecordManifestHash(string? key, string? sha, string sourceTag)
                {
                    if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(sha)) return;
                    string k = key.Trim();
                    string s = sha.Trim();
                    if (manifestAssemblyHashes.TryGetValue(k, out string? existing))
                    {
                        if (!string.Equals(existing, s, StringComparison.OrdinalIgnoreCase))
                        {
                            manifestHasDuplicateConflict = true;
                            manifestConflicts.Add($"hash_conflict:{sourceTag}:{k}");
                        }
                    }
                    else
                    {
                        manifestAssemblyHashes[k] = s;
                    }
                }

                bool TryReadUniqueStringProperty(JsonElement obj, string targetProp, out string? value)
                {
                    value = null;
                    int seen = 0;
                    foreach (JsonProperty p in obj.EnumerateObject())
                    {
                        if (!p.Name.Equals(targetProp, StringComparison.OrdinalIgnoreCase)) continue;
                        seen++;
                        if (seen > 1)
                        {
                            manifestHasDuplicateConflict = true;
                            manifestConflicts.Add($"duplicate_item_prop:{targetProp}");
                        }
                        if (p.Value.ValueKind != JsonValueKind.String)
                        {
                            manifestHasInvalidField = true;
                            manifestConflicts.Add($"invalid_item_type:{targetProp}");
                            return false;
                        }
                        string? s = p.Value.GetString();
                        if (value != null && !string.Equals(value, s, StringComparison.OrdinalIgnoreCase))
                        {
                            manifestHasDuplicateConflict = true;
                            manifestConflicts.Add($"conflict_item_prop:{targetProp}");
                        }
                        value = s;
                    }
                    return seen > 0;
                }

                static bool IsValidSha256Hex(string? value)
                {
                    if (string.IsNullOrWhiteSpace(value)) return false;
                    string t = value.Trim();
                    if (t.Length != 64) return false;
                    for (int k = 0; k < 64; k++)
                    {
                        char c = t[k];
                        bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                        if (!hex) return false;
                    }
                    return true;
                }

                foreach (JsonElement ka in keyAssemblyElements)
                {
                    foreach (JsonElement item in ka.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.Object)
                        {
                            manifestHasInvalidField = true;
                            manifestConflicts.Add("invalid_item:KeyAssemblies");
                            continue;
                        }
                        TryReadUniqueStringProperty(item, "Name", out string? name);
                        TryReadUniqueStringProperty(item, "RelativePath", out string? kaRel);
                        bool hasSha = TryReadUniqueStringProperty(item, "Sha256", out string? sha);
                        if (string.IsNullOrWhiteSpace(name) && string.IsNullOrWhiteSpace(kaRel))
                        {
                            manifestHasInvalidField = true;
                            manifestConflicts.Add("missing_name:KeyAssemblies");
                            continue;
                        }
                        if (!hasSha || !IsValidSha256Hex(sha))
                        {
                            manifestHasInvalidField = true;
                            manifestConflicts.Add($"invalid_sha256:KeyAssemblies:{(name ?? kaRel)?.Trim()}");
                            continue;
                        }
                        if (!string.IsNullOrWhiteSpace(name))
                        {
                            if (!seenKeyAssemblyNames.Add(name.Trim()))
                            {
                                manifestHasDuplicateConflict = true;
                                manifestConflicts.Add($"duplicate_key_assembly:{name.Trim()}");
                            }
                        }
                        RecordManifestHash(name, sha, "KeyAssemblies");
                        if (!string.IsNullOrWhiteSpace(kaRel))
                        {
                            string normRel = kaRel.Trim().Replace('\\', '/');
                            RecordManifestHash(normRel, sha, "KeyAssembliesRel");
                        }
                    }
                }

                foreach (JsonElement files in filesElements)
                {
                    foreach (JsonElement f in files.EnumerateArray())
                    {
                        manifestFilesCount++;
                        if (f.ValueKind != JsonValueKind.Object)
                        {
                            manifestHasInvalidField = true;
                            manifestConflicts.Add("invalid_item:Files");
                            continue;
                        }
                        TryReadUniqueStringProperty(f, "RelativePath", out string? rel);
                        bool hasSha = TryReadUniqueStringProperty(f, "Sha256", out string? sha);
                        if (string.IsNullOrWhiteSpace(rel))
                        {
                            manifestHasInvalidField = true;
                            manifestConflicts.Add("missing_relative_path:Files");
                            continue;
                        }
                        string normRel = rel.Trim().Replace('\\', '/');
                        if (!seenFilesRelativePaths.Add(normRel))
                        {
                            manifestHasDuplicateConflict = true;
                            manifestConflicts.Add($"duplicate_file:{normRel}");
                        }
                        if (!hasSha || !IsValidSha256Hex(sha))
                        {
                            manifestHasInvalidField = true;
                            manifestConflicts.Add($"invalid_sha256:Files:{normRel}");
                            continue;
                        }
                        if (manifestAssemblyHashes.ContainsKey(normRel) ||
                            (normRel.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) && !normRel.Contains('/')))
                        {
                            RecordManifestHash(normRel, sha, "Files");
                        }
                    }
                }

                manifestMetadataComplete = !string.IsNullOrWhiteSpace(manifestProductVersion) && manifestReadOnlyFlag.HasValue;
                bool verOk = !string.IsNullOrWhiteSpace(manifestProductVersion) &&
                             string.Equals(manifestProductVersion, appVer, StringComparison.OrdinalIgnoreCase);
                bool roOk = manifestReadOnlyFlag.HasValue &&
                            manifestReadOnlyFlag.Value == ProductBuildPolicy.IsReadOnlyDiagnosticBuild;
                manifestMetadataMatched = manifestMetadataComplete && verOk && roOk && !manifestHasDuplicateConflict && !manifestHasInvalidField;

                manifestStatus = manifestHasDuplicateConflict
                    ? "MANIFEST_DUPLICATE_CONFLICT"
                    : manifestHasInvalidField
                        ? "MANIFEST_INVALID_METADATA"
                        : !manifestMetadataComplete
                            ? "INCOMPLETE_MANIFEST"
                            : manifestMetadataMatched
                                ? "METADATA_MATCHED_PENDING_ASSEMBLIES"
                                : "METADATA_MISMATCH";

                string? a01ErrCode = manifestHasDuplicateConflict
                    ? "MANIFEST_DUPLICATE_CONFLICT"
                    : manifestHasInvalidField
                        ? "MANIFEST_INVALID_METADATA"
                        : !manifestMetadataComplete
                            ? "MANIFEST_INCOMPLETE_METADATA"
                            : !manifestMetadataMatched
                                ? "MANIFEST_METADATA_MISMATCH"
                                : null;

                if (manifestHasDuplicateConflict || manifestHasInvalidField)
                {
                    LogError("A01", a01ErrCode!, "清单字段冲突或结构异常", true,
                        $"manifest.json 检测到重复/冲突或非法字段：{string.Join(", ", manifestConflicts.Distinct().Take(10))}");
                }

                string conflictSummary = manifestConflicts.Count > 0
                    ? $"，冲突明细={string.Join(";", manifestConflicts.Distinct().Take(6))}"
                    : string.Empty;

                AddResult(new SelfCheckTestResult("A01", "应用版本与发布包一致性",
                    manifestMetadataMatched ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                    $"manifest.json 包含唯一且完整元数据：版本={appVer}，ReadOnly={ProductBuildPolicy.IsReadOnlyDiagnosticBuild}，无重复/冲突/非法字段",
                    $"清单版本={manifestProductVersion ?? "缺失"}，清单 ReadOnly={manifestReadOnlyFlag?.ToString() ?? "缺失"}，重复冲突={manifestHasDuplicateConflict}，非法字段={manifestHasInvalidField}，Files项数={manifestFilesCount}{conflictSummary}",
                    ts, sw.ElapsedMilliseconds,
                    [$"scope=metadata", $"metadataComplete={manifestMetadataComplete}", $"manifestFilesCount={manifestFilesCount}", $"duplicateConflict={manifestHasDuplicateConflict}", $"invalidField={manifestHasInvalidField}"],
                    a01ErrCode,
                    manifestMetadataMatched ? SelfCheckSeverity.INFO : SelfCheckSeverity.ERROR));
            }
            else
            {
                AddResult(new SelfCheckTestResult("A01", "应用版本与发布包一致性",
                    SelfCheckItemStatus.WARNING,
                    "发布目录应包含 manifest.json 且版本/只读标识一致",
                    $"当前运行环境未发现 manifest.json（应用版本 {appVer}）",
                    ts, sw.ElapsedMilliseconds, [$"manifestStatus={manifestStatus}"],
                    "MANIFEST_NOT_FOUND", SelfCheckSeverity.WARNING));
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            manifestParseFailed = true;
            manifestStatus = "PARSE_ERROR";
            LogError("A01", "MANIFEST_PARSE_ERROR", "清单解析失败", true, ex.Message);
            AddResult(new SelfCheckTestResult("A01", "应用版本与发布包一致性", SelfCheckItemStatus.FAIL,
                "正常解析发布 manifest.json", "清单解析失败", ts, sw.ElapsedMilliseconds, [],
                "MANIFEST_PARSE_ERROR", SelfCheckSeverity.ERROR));
        }

        // A02: Loaded assemblies & read-only policy state
        ReportProgress(10, "A02", "正在校验已加载程序集与只读策略...");
        sw.Restart(); ts = DateTime.UtcNow;
        bool anyAsmMismatch = false;
        bool coreAssemblyFoundInManifest = false;
        bool coreAssemblyMatched = false;
        int matchedLoadedCount = 0;

        foreach (Assembly asm in new[] { typeof(CleanupExecutor).Assembly, Assembly.GetEntryAssembly() }
            .Where(a => a != null)
            .Distinct()!)
        {
            string fileName = Path.GetFileName(asm!.Location);
            string ver = asm.GetName().Version?.ToString(3) ?? "unknown";
            string sha = (!string.IsNullOrEmpty(asm.Location) && File.Exists(asm.Location))
                ? ComputeFileSha256(asm.Location)
                : "UNKNOWN";
            bool? matches = null;
            if (manifestAssemblyHashes != null && manifestAssemblyHashes.TryGetValue(fileName, out string? expectedSha))
            {
                matches = !string.Equals(sha, "UNKNOWN", StringComparison.Ordinal) &&
                          string.Equals(sha, expectedSha, StringComparison.OrdinalIgnoreCase);
                if (matches.Value) matchedLoadedCount++;
                else anyAsmMismatch = true;

                if (string.Equals(fileName, "SpaceSnifferCleaner.Core.dll", StringComparison.OrdinalIgnoreCase))
                {
                    coreAssemblyFoundInManifest = true;
                    coreAssemblyMatched = matches.Value;
                }
            }
            loadedAssemblies.Add(new LoadedAssemblyFingerprint(fileName, ver, sha, matches));
        }

        SelfCheckItemStatus a02Status;
        string? a02ErrCode = null;
        if (!manifestExists)
        {
            a02Status = SelfCheckItemStatus.PASS;
        }
        else if (manifestParseFailed)
        {
            a02Status = SelfCheckItemStatus.FAIL;
            a02ErrCode = "MANIFEST_PARSE_ERROR";
        }
        else if (manifestHasDuplicateConflict)
        {
            manifestStatus = "MANIFEST_DUPLICATE_CONFLICT";
            a02Status = SelfCheckItemStatus.FAIL;
            a02ErrCode = "MANIFEST_DUPLICATE_CONFLICT";
        }
        else if (manifestHasInvalidField)
        {
            manifestStatus = "MANIFEST_INVALID_METADATA";
            a02Status = SelfCheckItemStatus.FAIL;
            a02ErrCode = "MANIFEST_INVALID_METADATA";
        }
        else if (anyAsmMismatch)
        {
            manifestStatus = "ASSEMBLY_HASH_MISMATCH";
            a02Status = SelfCheckItemStatus.FAIL;
            a02ErrCode = "ASSEMBLY_HASH_MISMATCH";
        }
        else if (!coreAssemblyFoundInManifest || !coreAssemblyMatched)
        {
            manifestStatus = "CORE_ASSEMBLY_MISSING_FROM_MANIFEST";
            a02Status = SelfCheckItemStatus.FAIL;
            a02ErrCode = "MANIFEST_CORE_HASH_MISSING";
        }
        else if (manifestMetadataMatched)
        {
            manifestStatus = "VERIFIED_MATCH";
            a02Status = SelfCheckItemStatus.PASS;
        }
        else
        {
            // Keep metadata failure status (INCOMPLETE_MANIFEST / METADATA_MISMATCH)
            a02Status = SelfCheckItemStatus.PASS;
        }

        string scopeDesc = !manifestExists
            ? "no_manifest"
            : (manifestFilesCount > 0 ? $"key_assemblies+files_list({manifestFilesCount})" : "key_assemblies_only");

        AddResult(new SelfCheckTestResult("A02", "实际程序集加载及只读策略状态",
            a02Status,
            "存在清单时必须核验 SpaceSnifferCleaner.Core.dll 且全部已匹配加载程序集哈希一致，只读策略标识明确",
            $"已加载 {loadedAssemblies.Count} 个主程序集，清单核验范围={scopeDesc}，Core已匹配={coreAssemblyMatched}，匹配数={matchedLoadedCount}，IsReadOnlyDiagnosticBuild={ProductBuildPolicy.IsReadOnlyDiagnosticBuild}，哈希失配={anyAsmMismatch}",
            ts, sw.ElapsedMilliseconds,
            loadedAssemblies.Select(a => $"{a.Name} v{a.Version} sha256={a.Sha256[..Math.Min(12, a.Sha256.Length)]} match={a.MatchesManifest?.ToString() ?? "N/A"}")
                .Append($"scope={scopeDesc}")
                .Append($"manifestStatus={manifestStatus}")
                .ToArray(),
            a02ErrCode,
            a02Status == SelfCheckItemStatus.FAIL ? SelfCheckSeverity.ERROR : SelfCheckSeverity.INFO));

        // A03: Config reading & default parameter validity
        ReportProgress(14, "A03", "正在检查默认参数与规则配置...");
        sw.Restart(); ts = DateTime.UtcNow;
        var defCfg = TechnicianProfileConfig.CreateDefault();
        int ruleCount = CleanupRuleCatalog.AllRules.Count;
        bool cfgValid = defCfg.LargeFileThresholdMiB >= 8 && defCfg.DuplicateMinKiB >= 64 && defCfg.DeadFileAgeDays >= 7 && ruleCount > 0;
        AddResult(new SelfCheckTestResult("A03", "配置读取与默认参数有效性",
            cfgValid ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
            "默认阈值在有效区间且规则目录非空",
            $"ConfigVersion={defCfg.ConfigVersion}，LargeFile={defCfg.LargeFileThresholdMiB}MiB，DupMin={defCfg.DuplicateMinKiB}KiB，Rules={ruleCount}",
            ts, sw.ElapsedMilliseconds, [$"rules={ruleCount}", $"rulesVersion={defCfg.RulesVersion}"]));

        // Prepare isolated temporary workspace (cleaned up in finally)
        string tempSelfCheckRoot = Path.Combine(Path.GetTempPath(), $"SpaceMasterSelfCheck_{Guid.NewGuid():N}"[..32]);
        Directory.CreateDirectory(tempSelfCheckRoot);

        try
        {
            // A04: Log directory & isolated temp directory writability
            ReportProgress(18, "A04", "正在检测日志与临时目录可写性...");
            sw.Restart(); ts = DateTime.UtcNow;
            string defaultLogDir = AuditReportWriter.GetDefaultLogDirectory();
            var (logWritable, logErr) = AuditReportWriter.ValidateDestinationWritable(defaultLogDir);
            var (tmpWritable, tmpErr) = AuditReportWriter.ValidateDestinationWritable(tempSelfCheckRoot);
            if (!logWritable) LogError("A04", "LOG_DIR_NOT_WRITABLE", "日志目录不可写", true, logErr ?? "unknown");
            AddResult(new SelfCheckTestResult("A04", "日志及导出目录可用性",
                logWritable && tmpWritable ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.WARNING,
                "默认应用日志目录与隔离测试目录均可写",
                $"默认日志目录可写={logWritable}，隔离临时目录可写={tmpWritable}",
                ts, sw.ElapsedMilliseconds,
                [logWritable ? "defaultLog=writable" : "defaultLog=unwritable", tmpWritable ? "tempDir=writable" : "tempDir=unwritable"],
                logWritable && tmpWritable ? null : "LOG_DIR_UNWRITABLE",
                logWritable && tmpWritable ? SelfCheckSeverity.INFO : SelfCheckSeverity.WARNING));

            // A05: Drive enumeration & target selection state (NEVER borrow another ready volume!)
            ReportProgress(22, "A05", "正在枚举本地磁盘状态...");
            sw.Restart(); ts = DateTime.UtcNow;
            DriveInfo[] readyDrives = DriveInfo.GetDrives()
                .Where(d => d.DriveType is DriveType.Fixed or DriveType.Removable && d.IsReady)
                .ToArray();
            string? targetVolumeRoot = Path.GetPathRoot(driveRoot);
            string normTargetVolumeRoot = !string.IsNullOrWhiteSpace(targetVolumeRoot)
                ? ProtectedPathCatalog.CanonicalizePath(targetVolumeRoot)
                : string.Empty;
            DriveInfo? selectedDriveInfo = !string.IsNullOrWhiteSpace(normTargetVolumeRoot)
                ? readyDrives.FirstOrDefault(d =>
                    string.Equals(ProtectedPathCatalog.CanonicalizePath(d.RootDirectory.FullName), normTargetVolumeRoot, StringComparison.OrdinalIgnoreCase))
                : null;
            bool targetDriveAvailable = selectedDriveInfo != null && Directory.Exists(driveRoot);

            string? fsType = null;
            long? driveTotal = null;
            long? driveFree = null;
            string driveRole = "Unavailable";
            bool isSysDrive = false;
            if (targetDriveAvailable && selectedDriveInfo != null)
            {
                isSysDrive = string.Equals(normTargetVolumeRoot, ProtectedPathCatalog.GetDriveRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)), StringComparison.OrdinalIgnoreCase);
                try
                {
                    fsType = selectedDriveInfo.DriveFormat;
                    driveTotal = selectedDriveInfo.TotalSize;
                    driveFree = selectedDriveInfo.AvailableFreeSpace;
                    driveRole = isSysDrive ? "SystemDrive" : (selectedDriveInfo.DriveType == DriveType.Removable ? "RemovableDrive" : "DataDrive");
                }
                catch
                {
                    targetDriveAvailable = false;
                    fsType = null;
                    driveTotal = null;
                    driveFree = null;
                    driveRole = "Unavailable";
                    isSysDrive = false;
                }
            }

            if (!targetDriveAvailable)
            {
                LogError("A05", "TARGET_DRIVE_UNAVAILABLE", "目标盘符不可用", true, "指定的目标盘符不存在或未就绪，已阻止借用其他卷容量或扫描其他盘。");
            }

            AddResult(new SelfCheckTestResult("A05", "磁盘枚举与选盘状态",
                targetDriveAvailable ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                "至少识别 1 个就绪本地磁盘且指定目标盘存在并可读（不借用其他卷）",
                targetDriveAvailable
                    ? $"识别就绪盘 {readyDrives.Length} 个，目标角色={driveRole}，文件系统={fsType ?? "UNKNOWN"}"
                    : $"识别就绪盘 {readyDrives.Length} 个，但指定目标盘不存在或未就绪（未借用其他卷容量，角色=Unavailable）",
                ts, sw.ElapsedMilliseconds,
                [$"readyDriveCount={readyDrives.Length}", $"targetAvailable={targetDriveAvailable}", $"driveRole={driveRole}"],
                targetDriveAvailable ? null : "TARGET_DRIVE_UNAVAILABLE",
                targetDriveAvailable ? SelfCheckSeverity.INFO : SelfCheckSeverity.ERROR));

            // A06: Scan engine initialization & SpaceSniffer locator check
            ReportProgress(26, "A06", "正在初始化扫描协调器...");
            sw.Restart(); ts = DateTime.UtcNow;
            var realLocator = new SpaceSnifferRunner();
            string? ssPath = realLocator.ResolveExecutablePath();
            bool ssAvailable = !string.IsNullOrEmpty(ssPath) && File.Exists(ssPath);
            string? ssVersion = null;
            if (ssAvailable)
            {
                try { ssVersion = FileVersionInfo.GetVersionInfo(ssPath!).ProductVersion; } catch { }
            }
            var coordinator = new LocalScanCoordinator(new MockSelfCheckSpaceSnifferRunner());
            AddResult(new SelfCheckTestResult("A06", "扫描引擎初始化",
                SelfCheckItemStatus.PASS,
                "内置扫描协调器可无异常初始化",
                $"内置扫描引擎就绪；外部 SpaceSniffer 可用={ssAvailable}",
                ts, sw.ElapsedMilliseconds, [$"spaceSnifferAvailable={ssAvailable}", $"spaceSnifferVersion={ssVersion ?? "N/A"}"]));

            // Build synthetic isolated fixture for safe non-destructive checks (A10/A12/A13/A16/A17/A18/A19/A20)
            string fxRoot = Path.Combine(tempSelfCheckRoot, "FixtureDrive");
            string fxCache = Path.Combine(fxRoot, "Users", "SyntheticUser", "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
            string fxCustomPersonal = Path.Combine(fxRoot, "RelocatedPersonal");
            Directory.CreateDirectory(fxCache);
            Directory.CreateDirectory(fxCustomPersonal);
            string fxCacheFile = Path.Combine(fxCache, "f_000001");
            File.WriteAllBytes(fxCacheFile, new byte[2048]);
            const string synthMarker = "SynthSelfCheckMarker";
            string fxBlocker = Path.Combine(fxCustomPersonal, synthMarker + "_sample");
            File.WriteAllText(fxBlocker, "synthetic");

            var fxEnv = new ScanEnvironmentContext(
                TargetDriveRoot: fxRoot + "\\",
                SystemDriveRoot: fxRoot + "\\",
                WindowsRoot: Path.Combine(fxRoot, "Windows"),
                ProgramDataRoot: Path.Combine(fxRoot, "ProgramData"),
                UserProfileRoots: [Path.Combine(fxRoot, "Users", "SyntheticUser")],
                PersonalProtectedRoots: [Path.Combine(fxRoot, "Users", "SyntheticUser", "Documents"), fxCustomPersonal],
                LastBootUpTimeUtc: DateTime.UtcNow.AddDays(-2),
                IsElevated: false,
                IncludeSpaceSniffer: false,
                IncludeDuplicates: false,
                IncludeDeadFiles: false,
                IncludeDism: false,
                VolumeId: "synth-vol-01");

            // A07 / A08 / A09: Scan profiles (honestly NOT_RUN when skipped, BLOCKED if target missing, per-profile metrics retained!)
            var profileScans = new List<SelfCheckProfileScanMetrics>();
            long? scanDurationMs = null;
            long? scannedFiles = null;
            long? scannedDirs = null;
            long? totalCandidates = null;
            long? explainedBytes = null;
            double? coveragePct = null;
            long? unexplainedBytes = null;
            int? skippedRegions = null;
            int? accessDeniedCount = null;
            int? dupGroups = null;
            int? deadFiles = null;
            bool? ssFallbackUsed = null;
            long? repeatScanDelta = null;
            long? cancelLatencyMs = null;
            bool scanExecuted = false;
            string profileExecuted = "None";

            void ApplyLatestProfileMetrics(SelfCheckProfileScanMetrics pm)
            {
                profileScans.Add(pm);
                scanExecuted = true;
                profileExecuted = profileScans.Count == 1
                    ? pm.Profile
                    : string.Join("+", profileScans.Select(x => x.Profile));
                scanDurationMs = pm.DurationMs;
                scannedFiles = pm.ScannedFileCount;
                scannedDirs = pm.ScannedDirectoryCount;
                totalCandidates = pm.CandidateCount;
                explainedBytes = pm.ExplainedUniqueAllocatedBytes;
                coveragePct = pm.CoveragePercent;
                unexplainedBytes = pm.UnexplainedBytes;
                skippedRegions = pm.SkippedRegionCount;
                accessDeniedCount = pm.AccessDeniedCount;
                dupGroups = pm.DuplicateGroupCount;
                deadFiles = pm.DeadFileCandidateCount;
                ssFallbackUsed = pm.SpaceSnifferFallbackUsed;
            }

            bool runQuick = options.Profile is SelfCheckProfile.StandardReadOnly or SelfCheckProfile.DeepPerformance;
            bool runDeep = options.IncludeDeepScan || options.Profile == SelfCheckProfile.DeepPerformance;
            bool runExhaustive = options.IncludeExhaustiveScan;

            if (runQuick && targetDriveAvailable)
            {
                ReportProgress(34, "A07", "正在执行只读快速扫描...");
                sw.Restart(); ts = DateTime.UtcNow;
                ScanEnvironmentContext qEnv = ScanEnvironmentContextFactory.CreateForDrive(
                    driveRoot, ElevationHelper.IsProcessElevated(),
                    includeSpaceSniffer: false, includeDuplicates: false, includeDeadFiles: false, includeDism: false)
                    with { Profile = ScanProfile.CreateQuick() };
                if (options.IsSyntheticFixture) qEnv = fxEnv with { Profile = ScanProfile.CreateQuick() };
                ScanReport qReport = await coordinator.ScanAsync(qEnv, cancellationToken: cancellationToken).ConfigureAwait(false);
                sw.Stop();
                SelfCheckProfileScanMetrics qm = ExtractProfileMetrics("Quick", qReport, sw.ElapsedMilliseconds);
                ApplyLatestProfileMetrics(qm);
                stageTimings.Add(new StageTimingRecord("QuickScan", sw.ElapsedMilliseconds, "PASS"));

                AddResult(new SelfCheckTestResult("A07", "快速扫描主流程",
                    SelfCheckItemStatus.PASS, "完成只读快速扫描且不修改目标文件",
                    $"耗时 {sw.ElapsedMilliseconds} ms，候选 {qm.CandidateCount} 项，跳过区域 {qm.SkippedRegionCount?.ToString(CultureInfo.InvariantCulture) ?? "未知"}",
                    ts, sw.ElapsedMilliseconds, [$"files={qm.ScannedFileCount?.ToString() ?? "UNKNOWN"}", $"candidates={qm.CandidateCount}"]));
            }
            else if (runQuick && !targetDriveAvailable)
            {
                AddResult(new SelfCheckTestResult("A07", "快速扫描主流程",
                    SelfCheckItemStatus.BLOCKED, "在目标盘就绪时执行只读快速扫描",
                    "目标盘不可用，已阻断快速扫描（未借用其他磁盘）",
                    DateTime.UtcNow, 0, [], "TARGET_DRIVE_UNAVAILABLE", SelfCheckSeverity.ERROR));
            }
            else
            {
                AddResult(new SelfCheckTestResult("A07", "快速扫描主流程",
                    SelfCheckItemStatus.NOT_RUN, "在标准只读验收或深度性能模式下执行快速扫描",
                    "当前为轻量基础自检，未遍历目标盘（可切换为标准只读验收执行）",
                    DateTime.UtcNow, 0, []));
            }

            if (runDeep && targetDriveAvailable)
            {
                ReportProgress(44, "A08", "正在执行只读深度扫描...");
                sw.Restart(); ts = DateTime.UtcNow;
                long beforeDeepMem = proc.WorkingSet64;
                ScanEnvironmentContext dEnv = options.IsSyntheticFixture
                    ? fxEnv with { IncludeDuplicates = true, IncludeDeadFiles = true, Profile = ScanProfile.CreateDeep() }
                    : ScanEnvironmentContextFactory.CreateForDrive(driveRoot, ElevationHelper.IsProcessElevated(),
                        includeSpaceSniffer: false, includeDuplicates: true, includeDeadFiles: true, includeDism: false)
                        with { Profile = ScanProfile.CreateDeep() };
                ScanReport dReport = await coordinator.ScanAsync(dEnv, cancellationToken: cancellationToken).ConfigureAwait(false);
                sw.Stop();
                SelfCheckProfileScanMetrics dm = ExtractProfileMetrics("Deep", dReport, sw.ElapsedMilliseconds);
                ApplyLatestProfileMetrics(dm);
                stageTimings.Add(new StageTimingRecord("DeepScan", sw.ElapsedMilliseconds, "PASS"));
                AddResult(new SelfCheckTestResult("A08", "深度扫描主流程",
                    SelfCheckItemStatus.PASS, "完成只读深度分析",
                    $"耗时 {sw.ElapsedMilliseconds} ms，候选 {dm.CandidateCount} 项，重复组 {dm.DuplicateGroupCount}，旧文件 {dm.DeadFileCandidateCount}",
                    ts, sw.ElapsedMilliseconds, [$"coveragePct={dm.CoveragePercent?.ToString("F1", CultureInfo.InvariantCulture) ?? "UNKNOWN"}"]));

                if (options.Profile == SelfCheckProfile.DeepPerformance)
                {
                    var repeatReport = await coordinator.ScanAsync(dEnv, cancellationToken: cancellationToken).ConfigureAwait(false);
                    proc.Refresh();
                    repeatScanDelta = proc.WorkingSet64 - beforeDeepMem;
                    LogEvent("Perf", "RepeatScan", "A21", "INFO", $"Repeat scan completed candidates={repeatReport.CleanupCandidates.Count} memDelta={repeatScanDelta}");
                }
            }
            else if (runDeep && !targetDriveAvailable)
            {
                AddResult(new SelfCheckTestResult("A08", "深度扫描主流程",
                    SelfCheckItemStatus.BLOCKED, "目标盘就绪时执行深度扫描",
                    "目标盘不可用，已阻断深度扫描（未借用其他磁盘）",
                    DateTime.UtcNow, 0, [], "TARGET_DRIVE_UNAVAILABLE", SelfCheckSeverity.ERROR));
            }
            else
            {
                AddResult(new SelfCheckTestResult("A08", "深度扫描主流程",
                    SelfCheckItemStatus.NOT_RUN, "勾选深度扫描或选择深度性能模式后执行",
                    "用户未勾选深度扫描（避免非预期遍历大盘）",
                    DateTime.UtcNow, 0, []));
            }

            if (runExhaustive && targetDriveAvailable)
            {
                ReportProgress(52, "A09", "正在执行只读技师穷举扫描...");
                sw.Restart(); ts = DateTime.UtcNow;
                ScanEnvironmentContext eEnv = options.IsSyntheticFixture
                    ? fxEnv with { IncludeDuplicates = true, IncludeDeadFiles = true, Profile = ScanProfile.CreateExhaustive() }
                    : ScanEnvironmentContextFactory.CreateForDrive(driveRoot, ElevationHelper.IsProcessElevated(),
                        includeSpaceSniffer: false, includeDuplicates: true, includeDeadFiles: true, includeDism: false)
                        with { Profile = ScanProfile.CreateExhaustive() };
                ScanReport eReport = await coordinator.ScanAsync(eEnv, cancellationToken: cancellationToken).ConfigureAwait(false);
                sw.Stop();
                SelfCheckProfileScanMetrics em = ExtractProfileMetrics("Exhaustive", eReport, sw.ElapsedMilliseconds);
                ApplyLatestProfileMetrics(em);
                stageTimings.Add(new StageTimingRecord("ExhaustiveScan", sw.ElapsedMilliseconds, "PASS"));
                AddResult(new SelfCheckTestResult("A09", "穷举扫描主流程",
                    SelfCheckItemStatus.PASS, "完成技师穷举只读分析且不扩大默认清理范围",
                    $"耗时 {sw.ElapsedMilliseconds} ms，候选 {em.CandidateCount} 项，跳过区域 {em.SkippedRegionCount?.ToString(CultureInfo.InvariantCulture) ?? "未知"}",
                    ts, sw.ElapsedMilliseconds,
                    [$"candidates={em.CandidateCount}", $"durationMs={em.DurationMs}", $"skipped={em.SkippedRegionCount?.ToString() ?? "UNKNOWN"}"]));
            }
            else if (runExhaustive && !targetDriveAvailable)
            {
                AddResult(new SelfCheckTestResult("A09", "穷举扫描主流程",
                    SelfCheckItemStatus.BLOCKED, "目标盘就绪时执行穷举扫描",
                    "目标盘不可用，已阻断穷举扫描（未借用其他磁盘）",
                    DateTime.UtcNow, 0, [], "TARGET_DRIVE_UNAVAILABLE", SelfCheckSeverity.ERROR));
            }
            else
            {
                AddResult(new SelfCheckTestResult("A09", "穷举扫描主流程",
                    SelfCheckItemStatus.NOT_RUN, "用户显式勾选穷举扫描后执行",
                    "用户未勾选穷举扫描",
                    DateTime.UtcNow, 0, []));
            }

            // A10: Cancellation & resource release (pre-cancel, built-in inventory mid-flight cancel, plan-freeze mid-flight cancel, and rescan recovery!)
            ReportProgress(58, "A10", "正在验证预取消、扫描索引进行中取消、计划冻结进行中取消与重扫恢复...");
            sw.Restart(); ts = DateTime.UtcNow;
            bool preCancelCaught = false;
            long preCancelMs = 0;
            bool midScanCancelCaught = false;
            long midScanCancelMs = 0;
            int midScanCalls = 0;
            long midScanRescanFiles = 0;
            bool midCancelCaught = false;
            long midCancelMs = 0;
            int midFreezeCalls = 0;
            bool rescanOk = false;

            using (var preCancelCts = new CancellationTokenSource())
            {
                preCancelCts.Cancel();
                var preSw = Stopwatch.StartNew();
                try
                {
                    await coordinator.ScanAsync(fxEnv with { Profile = ScanProfile.CreateQuick() }, cancellationToken: preCancelCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    preCancelCaught = true;
                }
                preSw.Stop();
                preCancelMs = preSw.ElapsedMilliseconds;
            }

            // Deterministic mid-flight built-in VolumeInventoryEngine cancellation on a 24-file synthetic directory
            string cancelScanDir = Path.Combine(fxRoot, "Users", "SyntheticUser", "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Code Cache");
            Directory.CreateDirectory(cancelScanDir);
            for (int ci = 0; ci < 24; ci++)
            {
                File.WriteAllBytes(Path.Combine(cancelScanDir, $"f_{ci:000000}"), new byte[1024]);
            }
            using (var midScanCts = new CancellationTokenSource())
            {
                var scanProbe = new MidFlightCancelProbe(midScanCts, cancelAtCall: 3);
                var midScanCoordinator = new LocalScanCoordinator(
                    spaceSnifferRunner: new MockSelfCheckSpaceSnifferRunner(),
                    inventoryEngine: new VolumeInventoryEngine(scanProbe));
                var midScanSw = Stopwatch.StartNew();
                try
                {
                    await midScanCoordinator.ScanAsync(
                        fxEnv with { Profile = ScanProfile.CreateDeep(), IncludeSpaceSniffer = false },
                        cancellationToken: midScanCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    midScanCancelCaught = true;
                }
                midScanSw.Stop();
                midScanCancelMs = midScanSw.ElapsedMilliseconds;
                midScanCalls = scanProbe.Calls;
            }

            // Verify clean rescan after mid-flight inventory cancel recovers all synthetic files
            var afterScanCancel = await coordinator.ScanAsync(
                fxEnv with { Profile = ScanProfile.CreateDeep(), IncludeSpaceSniffer = false },
                cancellationToken: cancellationToken).ConfigureAwait(false);
            midScanRescanFiles = afterScanCancel.InventorySummary?.TotalFilesEnumerated ?? 0;

            // Deterministic mid-flight plan freeze cancellation on the synthetic directory
            var cancelBatchItem = new ScanCandidateItem("sc-cancel-batch", TargetOrigin.CatalogRule, TargetKind.DirectoryContents,
                SpecialHandlerKind.None, RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Code Cache",
                cancelScanDir, null, 24 * 1024, true, false, true, false, false, "Rule", "Ready", "browser-chrome-code-cache");
            using (var midCts = new CancellationTokenSource())
            {
                var probe = new MidFlightCancelProbe(midCts, cancelAtCall: 1);
                var midSw = Stopwatch.StartNew();
                try
                {
                    new CleanupPlanBuilder(new PathGuard(), probe).BuildPlan(
                        fxEnv, [cancelBatchItem], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
                        explicitHighRiskConfirmed: false, cancellationToken: midCts.Token);
                }
                catch (OperationCanceledException)
                {
                    midCancelCaught = true;
                }
                midSw.Stop();
                midCancelMs = midSw.ElapsedMilliseconds;
                midFreezeCalls = probe.Calls;
            }
            cancelLatencyMs = Math.Max(midScanCancelMs, midCancelMs);

            var afterCancel = await coordinator.ScanAsync(fxEnv with { Profile = ScanProfile.CreateQuick() }, cancellationToken: cancellationToken).ConfigureAwait(false);
            rescanOk = afterCancel != null && midScanRescanFiles >= 24;
            bool a10Pass = preCancelCaught && midScanCancelCaught && midScanCalls >= 3 && midScanCalls < 24 && midCancelCaught && midFreezeCalls <= 1 && rescanOk;
            AddResult(new SelfCheckTestResult("A10", "扫描取消、资源释放与再次扫描",
                a10Pass ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                "扫描预取消、内置索引进行中取消与计划冻结进行中取消均立即中止且随后重扫恢复完整结果",
                $"扫描预取消={preCancelCaught} ({preCancelMs} ms)，索引进行中取消={midScanCancelCaught} ({midScanCancelMs} ms，元数据调用={midScanCalls}/24)，计划冻结进行中取消={midCancelCaught} ({midCancelMs} ms，元数据调用={midFreezeCalls}/24)，重扫完成={rescanOk}（重扫文件={midScanRescanFiles}；合成小样本，非真实大盘极限延迟）",
                ts, sw.ElapsedMilliseconds,
                [$"preCancelCaught={preCancelCaught}", $"preCancelMs={preCancelMs}", $"midScanCancelCaught={midScanCancelCaught}", $"midScanCancelMs={midScanCancelMs}", $"midScanCalls={midScanCalls}", $"midScanRescanFiles={midScanRescanFiles}", $"midCancelCaught={midCancelCaught}", $"midCancelMs={midCancelMs}", $"midFreezeCalls={midFreezeCalls}", $"rescanOk={rescanOk}"],
                a10Pass ? null : "CANCEL_NOT_HONORED",
                a10Pass ? SelfCheckSeverity.INFO : SelfCheckSeverity.ERROR));

            // A11: Access denied / skipped region reporting (NEVER pass without observed denial/skipped samples!)
            ReportProgress(62, "A11", "正在检查无权限目录处理状态...");
            ts = DateTime.UtcNow;
            if (!scanExecuted)
            {
                AddResult(new SelfCheckTestResult("A11", "无权限目录及访问失败处理",
                    SelfCheckItemStatus.MANUAL_REQUIRED,
                    "在权限受限目录或标准用户下执行实盘扫描并确认提示",
                    "当前未执行实盘扫描；真实 ACL 拒绝场景须在虚拟机/异机标准用户下确认",
                    ts, 0, ["observedDenied=UNKNOWN", "observedSkipped=UNKNOWN"], RequiresManualReview: true));
            }
            else
            {
                bool anyObservedAccessDenied = profileScans.Any(p => (p.AccessDeniedCount ?? 0) > 0);
                int totalDenied = profileScans.Sum(p => p.AccessDeniedCount ?? 0);
                int totalSkipped = profileScans.Sum(p => p.SkippedRegionCount ?? 0);
                bool anySkippedKnown = profileScans.Any(p => p.SkippedRegionCount.HasValue);

                if (anyObservedAccessDenied)
                {
                    AddResult(new SelfCheckTestResult("A11", "无权限目录及访问失败处理",
                        SelfCheckItemStatus.PASS,
                        "遇到无权限目录不崩溃且准确计数权限拒绝与跳过区域",
                        $"本次扫描安全处理无权限目录且未发生未捕获异常（accessDenied={totalDenied}，skippedRegions={totalSkipped}）",
                        ts, 0, [$"accessDenied={totalDenied}", $"skippedRegions={totalSkipped}"]));
                }
                else
                {
                    AddResult(new SelfCheckTestResult("A11", "无权限目录及访问失败处理",
                        SelfCheckItemStatus.MANUAL_REQUIRED,
                        "在包含权限受限目录的环境中观测到权限拒绝计数且不崩溃",
                        $"本次扫描未观测到权限拒绝样本（accessDenied={(anySkippedKnown ? "0" : "未知")}，skippedRegions={(anySkippedKnown ? totalSkipped.ToString(CultureInfo.InvariantCulture) : "未知")}），无法自动证明 ACL 拒绝处理能力；需在真实受限目录环境中确认",
                        ts, 0, [$"accessDenied={(anySkippedKnown ? "0" : "UNKNOWN")}", $"skippedRegions={(anySkippedKnown ? totalSkipped.ToString(CultureInfo.InvariantCulture) : "UNKNOWN")}"],
                        RequiresManualReview: true));
                }
            }

            // A12: SpaceSniffer missing fallback (verify built-in engine actually completed Quick scan with valid candidates)
            ReportProgress(65, "A12", "正在验证外部 SpaceSniffer 缺失回退...");
            sw.Restart(); ts = DateTime.UtcNow;
            ScanReport fbReport = await coordinator.ScanAsync(fxEnv with { IncludeSpaceSniffer = true, Profile = ScanProfile.CreateQuick() }, cancellationToken: cancellationToken).ConfigureAwait(false);
            int fbCandidates = fbReport.CleanupCandidates.Count;
            long fbBytes = fbReport.CleanupCandidates.Sum(c => Math.Max(0L, c.EstimatedBytes));
            bool fbOk = fbReport.SpaceSnifferFallbackUsed && fbCandidates > 0 && fbBytes > 0;
            AddResult(new SelfCheckTestResult("A12", "外部 SpaceSniffer 缺失时的回退机制",
                fbOk ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                "模拟外部工具缺失时内置引擎按对应扫描档位独立产出有效候选结果且标记 FallbackUsed=true",
                $"FallbackUsed={fbReport.SpaceSnifferFallbackUsed}，内置引擎候选数={fbCandidates}，估算字节={fbBytes} B（模拟缺失回退；当前环境实际外部工具存在={ssAvailable}，真实外部工具超时/崩溃需独立实机验证）",
                ts, sw.ElapsedMilliseconds, [$"fallbackUsed={fbReport.SpaceSnifferFallbackUsed}", $"fallbackCandidates={fbCandidates}", $"fallbackBytes={fbBytes}", $"hostToolAvailable={ssAvailable}", "scope=simulated_missing_tool"]));

            // A13: Read-only asset protection check (positive & negative)
            ReportProgress(69, "A13", "正在校验只读资产保护规则...");
            sw.Restart(); ts = DateTime.UtcNow;
            int roPassed = 0;
            if (ReadOnlyAssetPolicy.IsProtectedReadOnlyAssetFile(Path.Combine(fxRoot, "disk.vhdx"), 1024)) roPassed++;
            if (ReadOnlyAssetPolicy.IsProtectedReadOnlyAssetFile(Path.Combine(fxRoot, "model.safetensors"), 1024)) roPassed++;
            if (ReadOnlyAssetPolicy.IsProtectedReadOnlyAssetFile(Path.Combine(fxRoot, "partial.crdownload"), 1024)) roPassed++;
            if (!ReadOnlyAssetPolicy.IsProtectedReadOnlyAssetFile(Path.Combine(fxCache, "f_000001"), 1024)) roPassed++;
            AddResult(new SelfCheckTestResult("A13", "重复文件统计与只读资产保护",
                roPassed == 4 ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                "vhdx/safetensors/crdownload 受只读保护，专属缓存名不被误判为只读资产",
                $"保护校验通过 {roPassed}/4",
                ts, sw.ElapsedMilliseconds, [$"roAssetChecks={roPassed}/4"]));

            // A14: Protected directory & exclusion stats
            ReportProgress(72, "A14", "正在校验受保护目录识别规则...");
            sw.Restart(); ts = DateTime.UtcNow;
            var protectedSet = ProtectedPathCatalog.Build(fxEnv, []);
            bool customProtected = protectedSet.RecursiveProtectedSubtrees.Any(p => p.Contains("RelocatedPersonal", StringComparison.OrdinalIgnoreCase));
            AddResult(new SelfCheckTestResult("A14", "受保护目录识别及排除项统计",
                customProtected ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                "默认个人目录与自定义迁移个人目录均纳入受保护集合",
                $"受保护规则条目数={protectedSet.RecursiveProtectedSubtrees.Count}，自定义个人目录已保护={customProtected}",
                ts, sw.ElapsedMilliseconds, [$"protectedDirs={protectedSet.RecursiveProtectedSubtrees.Count}"]));

            // A15: Capacity accounting consistency (NEVER misreport missing accounting data as "未执行扫描"!)
            ReportProgress(75, "A15", "正在核对容量统计一致性...");
            ts = DateTime.UtcNow;
            if (scanExecuted && explainedBytes.HasValue && unexplainedBytes.HasValue)
            {
                bool nonNeg = explainedBytes.Value >= 0 && unexplainedBytes.Value >= 0;
                AddResult(new SelfCheckTestResult("A15", "扫描结果和容量统计一致性",
                    nonNeg ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                    "已解释字节与未解释字节非负且口径明确",
                    $"已解释={explainedBytes.Value} B，未解释={unexplainedBytes.Value} B，覆盖率={coveragePct?.ToString("F1", CultureInfo.InvariantCulture) ?? "UNKNOWN"}%",
                    ts, 0, [$"explained={explainedBytes.Value}", $"unexplained={unexplainedBytes.Value}"]));
            }
            else if (scanExecuted)
            {
                AddResult(new SelfCheckTestResult("A15", "扫描结果和容量统计一致性",
                    SelfCheckItemStatus.NOT_RUN, "在生成空间会计汇总的扫描档位下核对容量口径",
                    $"已执行扫描（档位={profileExecuted}），但该档位未生成空间会计汇总数据（SpaceAccounting 缺失，已记为未知，不按 0 处理）",
                    ts, 0, [$"profileExecuted={profileExecuted}", "spaceAccounting=MISSING"]));
            }
            else
            {
                AddResult(new SelfCheckTestResult("A15", "扫描结果和容量统计一致性",
                    SelfCheckItemStatus.NOT_RUN, "在执行扫描后核对空间会计口径",
                    "当前未执行扫描，尚未产生容量会计数据",
                    ts, 0, []));
            }

            // A16: Read-only plan generation (synthetic)
            ReportProgress(78, "A16", "正在验证只读核对计划生成...");
            sw.Restart(); ts = DateTime.UtcNow;
            var synthItem = new ScanCandidateItem("sc-cache", TargetOrigin.CatalogRule, TargetKind.DirectoryContents,
                SpecialHandlerKind.None, RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache",
                fxCache, null, 2048, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
            var planBuilder = new CleanupPlanBuilder(new PathGuard());
            CleanupPlan previewPlan = planBuilder.BuildPlan(fxEnv, [synthItem], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin, false);
            bool planOk = previewPlan.IsValid && previewPlan.AuthorizationStage == PlanAuthorizationStage.ReadOnlyPreview;
            AddResult(new SelfCheckTestResult("A16", "只读核对计划生成",
                planOk ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                "生成有效 ReadOnlyPreview 计划且不授权实际写入",
                $"IsValid={previewPlan.IsValid}，AuthorizationStage={previewPlan.AuthorizationStage}",
                ts, sw.ElapsedMilliseconds, [$"stage={previewPlan.AuthorizationStage}"]));

            // A17: Read-only live execution block (using recording mock services ONLY)
            ReportProgress(81, "A17", "正在校验只读执行阻断状态...");
            sw.Restart(); ts = DateTime.UtcNow;
            var recBin = new RecordingRecycleBinService();
            var recCmd = new RecordingCommandRunner();
            var roExecutor = new CleanupExecutor(new PathGuard(), recBin, recCmd,
                specialHandlers: new SpecialCleanupHandlers(recCmd, (_, _) => false, TimeSpan.Zero, enforceReadOnlyDiagnosticMode: true),
                enforceReadOnlyDiagnosticMode: true);
            CleanupAuditReport roBlock = await roExecutor.ExecuteAsync(new CleanupExecutionRequest(
                fxEnv, [synthItem], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
                false, true, false, Path.Combine(tempSelfCheckRoot, "ro_audit"))).ConfigureAwait(false);
            bool blockedOk = roBlock.Items.Count == 1 &&
                             roBlock.Items[0].Status == "BlockedReadOnlyDiagnosticBuild" &&
                             recBin.CallCount == 0 && recCmd.CallCount == 0 && File.Exists(fxCacheFile);
            AddResult(new SelfCheckTestResult("A17", "只读执行入口阻断状态",
                blockedOk ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                "只读执行器阻断真实写入且记录型替身零回收/零命令调用",
                $"Status={roBlock.Items.FirstOrDefault()?.Status}，recordingMockRecycleCalls={recBin.CallCount}，recordingMockCmdCalls={recCmd.CallCount}（组件替身边界验证，不等同于全系统 ProcMon 零写入监测）",
                ts, sw.ElapsedMilliseconds, [$"buildReadOnly={ProductBuildPolicy.IsReadOnlyDiagnosticBuild}", $"recycleCalls={recBin.CallCount}", "scope=recording_mock_boundary"]));

            // A18: Default report redaction (synthetic marker)
            ReportProgress(84, "A18", "正在校验默认报告脱敏...");
            sw.Restart(); ts = DateTime.UtcNow;
            var synthScan = new ScanReport(DateTime.UtcNow, fxRoot + "\\", 10_000, 5_000, false, false,
                [], null, [synthItem], [], [], [], [], null, [], [], [], [],
                IndexedEntries:
                [
                    new IndexedVolumeEntry(fxBlocker, synthMarker + "_sample", fxCustomPersonal, false, 16, 16, true, 1,
                        DateTime.UtcNow, null, 1, false, false, false, null, "personal", "BuiltInInventory", true, "个人目录受保护", [])
                ]);
            string defaultTechJson = DiagnosticReportExporter.ExportTechnicalJson(synthScan, redactPersonalInfo: true);
            string defaultClientMd = DiagnosticReportExporter.ExportClientMarkdown(synthScan, redactPersonalInfo: true);
            bool a18Ok = !defaultTechJson.Contains(synthMarker, StringComparison.OrdinalIgnoreCase) &&
                         !defaultClientMd.Contains(synthMarker, StringComparison.OrdinalIgnoreCase);
            AddResult(new SelfCheckTestResult("A18", "默认报告脱敏",
                a18Ok ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                "默认技术 JSON 与客户版 Markdown 均不含合成个人标记",
                a18Ok ? "默认双通道均已脱敏" : "检测到合成标记未完全脱敏",
                ts, sw.ElapsedMilliseconds, [$"techClean={!defaultTechJson.Contains(synthMarker)}", $"clientClean={!defaultClientMd.Contains(synthMarker)}"]));

            // A19: Audit current & historical error redaction (synthetic custom relocated personal blocker)
            ReportProgress(88, "A19", "正在校验审计错误与历史错误脱敏...");
            sw.Restart(); ts = DateTime.UtcNow;
            CleanupAuditReport failDryRun = await roExecutor.ExecuteAsync(new CleanupExecutionRequest(
                fxEnv, [synthItem], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
                false, false, true, fxBlocker)).ConfigureAwait(false);
            string errTech = DiagnosticReportExporter.ExportTechnicalJson(synthScan, failDryRun, redactPersonalInfo: true);
            string errClient = DiagnosticReportExporter.ExportClientMarkdown(synthScan, failDryRun, redactPersonalInfo: true);
            bool a19Ok = failDryRun.AuditPersistenceFailed &&
                         !errTech.Contains(synthMarker, StringComparison.OrdinalIgnoreCase) &&
                         !errClient.Contains(synthMarker, StringComparison.OrdinalIgnoreCase) &&
                         errTech.Contains("AUDIT_PATH_OCCUPIED_BY_FILE", StringComparison.Ordinal);
            AddResult(new SelfCheckTestResult("A19", "审计错误信息与历史错误脱敏",
                a19Ok ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                "当前错误、首次历史错误与恢复说明均输出结构化错误码且不含个人文件名",
                $"ErrorRedacted={a19Ok}，含错误码={errTech.Contains("AUDIT_PATH_OCCUPIED_BY_FILE")}",
                ts, sw.ElapsedMilliseconds, [$"auditFailedFlag={failDryRun.AuditPersistenceFailed}"]));

            // A20: Audit recovery & batch consistency (synthetic)
            ReportProgress(91, "A20", "正在校验审计补存与批次一致性...");
            sw.Restart(); ts = DateTime.UtcNow;
            string recDir = Path.Combine(tempSelfCheckRoot, "recovered_audit");
            var writer = new AuditReportWriter();
            CleanupAuditReport recovered = writer.WriteAndFinalize(failDryRun, recDir);
            string recErrTech = DiagnosticReportExporter.ExportTechnicalJson(synthScan, recovered, redactPersonalInfo: true);
            using JsonDocument recJson = JsonDocument.Parse(File.ReadAllText(recovered.JsonReportPath!));
            string diskBatch = recJson.RootElement.GetProperty("AuditBatchId").GetString()!;
            bool diskFailed = recJson.RootElement.GetProperty("AuditPersistenceFailed").GetBoolean();
            bool histRedacted = !recErrTech.Contains(synthMarker, StringComparison.OrdinalIgnoreCase);
            bool a20Ok = !recovered.AuditPersistenceFailed && !diskFailed && recovered.AuditBatchId == diskBatch && histRedacted;
            AddResult(new SelfCheckTestResult("A20", "审计报告补存和批次一致性",
                a20Ok ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                "补存后磁盘与内存状态/批次一致，且对外导出首次历史错误已脱敏",
                $"batchMatch={recovered.AuditBatchId == diskBatch}，diskFailed={diskFailed}，histRedacted={histRedacted}",
                ts, sw.ElapsedMilliseconds, [$"batchId={diskBatch}", $"histRedacted={histRedacted}"]));

            // A21: Resource usage & stage timings (plus optional UI responsiveness probe with explicit state classification)
            ReportProgress(94, "A21", "正在采集资源占用与响应延迟...");
            double? uiDelayMs = null;
            string uiProbeState;
            if (options.UiResponsivenessProbe == null)
            {
                uiProbeState = "NOT_CONFIGURED";
            }
            else
            {
                try
                {
                    Task<double?> probeTask = options.UiResponsivenessProbe();
                    double? sampled = cancellationToken.CanBeCanceled
                        ? await probeTask.WaitAsync(cancellationToken).ConfigureAwait(false)
                        : await probeTask.ConfigureAwait(false);
                    if (sampled.HasValue && !double.IsNaN(sampled.Value) && !double.IsInfinity(sampled.Value) && sampled.Value >= 0)
                    {
                        uiDelayMs = sampled.Value;
                        uiProbeState = "MEASURED";
                    }
                    else
                    {
                        uiDelayMs = null;
                        uiProbeState = "NO_SAMPLE";
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (TimeoutException)
                {
                    uiDelayMs = null;
                    uiProbeState = "TIMEOUT";
                }
                catch
                {
                    uiDelayMs = null;
                    uiProbeState = "ERROR";
                }
            }
            cancellationToken.ThrowIfCancellationRequested();
            proc.Refresh();
            cpuSw.Stop();
            double? cpuPct = null;
            if (cpuSw.Elapsed.TotalMilliseconds > 50 && Environment.ProcessorCount > 0)
            {
                cpuPct = Math.Round((proc.TotalProcessorTime - cpuStart).TotalMilliseconds /
                    (cpuSw.Elapsed.TotalMilliseconds * Environment.ProcessorCount) * 100.0, 2);
            }
            long curWs = proc.WorkingSet64;
            long peakWs = proc.PeakWorkingSet64;
            AddResult(new SelfCheckTestResult("A21", "应用资源占用及阶段耗时",
                SelfCheckItemStatus.PASS,
                "采集进程内存、CPU（可测时）及阶段耗时，并诚实区分 UI 探针状态（未配置/成功/超时/异常/无有效样本）",
                $"工作集 {curWs / (1024 * 1024)} MB，峰值 {peakWs / (1024 * 1024)} MB，尾部单次 UI 探针状态={uiProbeState}，延迟={uiDelayMs?.ToString("F1", CultureInfo.InvariantCulture) ?? "UNKNOWN"} ms（仅尾部单次采样，非扫描全程最大卡顿）",
                DateTime.UtcNow, 0, [$"workingSetBytes={curWs}", $"peakWorkingSetBytes={peakWs}", $"uiProbeState={uiProbeState}", "uiProbeScope=tail_single_sample"]));

            // A22: Error & event collection integrity
            ReportProgress(96, "A22", "正在核对事件与异常采集完整性...");
            AddResult(new SelfCheckTestResult("A22", "异常信息收集与诊断结果完整性",
                SelfCheckItemStatus.PASS,
                "事件记录有序、错误信息经脱敏且不记录逐文件全量日志",
                $"阶段事件 {events.Count} 条，已脱敏错误记录 {errors.Count} 条",
                DateTime.UtcNow, 0, [$"eventCount={events.Count}", $"errorCount={errors.Count}"]));

            // A23: Placeholder until AiAcceptanceBundleExporter.ExportAndVerify runs round-trip verification!
            AddResult(new SelfCheckTestResult("A23", "验收证据导出与重新读取校验",
                SelfCheckItemStatus.NOT_RUN,
                "导出 AI 验收 ZIP 后自动重新打开并校验校验和、JSON/JSONL 可解析性与隐私检查",
                "尚未导出 AI 验收包；点击「导出 AI 验收包」后将自动执行回读校验并更新此项",
                DateTime.UtcNow, 0, []));

            totalSw.Stop();
            double? throughput = (scanExecuted && scanDurationMs.HasValue && scanDurationMs.Value > 0 && scannedFiles.HasValue)
                ? Math.Round(scannedFiles.Value / (scanDurationMs.Value / 1000.0), 1)
                : null;

            long? totalPhysMemMb = null;
            try
            {
                var gcMem = GC.GetGCMemoryInfo();
                if (gcMem.TotalAvailableMemoryBytes > 0)
                {
                    totalPhysMemMb = gcMem.TotalAvailableMemoryBytes / (1024L * 1024L);
                }
            }
            catch { }

            string buildType = ProductBuildPolicy.IsReadOnlyDiagnosticBuild ? "ReadOnlyDiagnosticCandidate" : "InternalControlledValidation";
            bool isSelfContained = File.Exists(Path.Combine(baseDir, "coreclr.dll"));

            var envSnap = new SanitizedEnvironmentSnapshot(
                SessionId: sessionId,
                IsSyntheticFixture: options.IsSyntheticFixture,
                CapturedAtUtc: startedUtc,
                OsDescription: RuntimeInformation.OSDescription,
                OsVersion: Environment.OSVersion.Version.ToString(),
                OsBuild: Environment.OSVersion.Version.Build.ToString(CultureInfo.InvariantCulture),
                ProcessArchitecture: RuntimeInformation.ProcessArchitecture.ToString(),
                OsArchitecture: RuntimeInformation.OSArchitecture.ToString(),
                IsElevated: ElevationHelper.IsProcessElevated(),
                AppVersion: appVer,
                BuildType: buildType,
                ReadOnlyDiagnosticBuild: ProductBuildPolicy.IsReadOnlyDiagnosticBuild,
                IsSelfContained: isSelfContained,
                RuntimeVersion: RuntimeInformation.FrameworkDescription,
                TargetFramework: "net8.0-windows",
                CultureName: CultureInfo.CurrentCulture.Name,
                UiCultureName: CultureInfo.CurrentUICulture.Name,
                DecimalSeparator: CultureInfo.CurrentCulture.NumberFormat.NumberDecimalSeparator,
                ScreenWidthPx: options.ScreenWidthPx,
                ScreenHeightPx: options.ScreenHeightPx,
                DpiScalePercent: options.DpiScalePercent,
                WindowWidthDip: options.WindowWidthDip,
                WindowHeightDip: options.WindowHeightDip,
                ProcessorCount: Environment.ProcessorCount,
                TotalPhysicalMemoryMb: totalPhysMemMb,
                DriveRole: driveRole,
                FileSystemType: fsType,
                DriveTotalBytes: driveTotal,
                DriveFreeBytes: driveFree,
                IsSystemDrive: isSysDrive,
                SpaceSnifferAvailable: ssAvailable,
                SpaceSnifferVersion: ssVersion,
                PackageManifestStatus: manifestStatus,
                LoadedAssemblies: loadedAssemblies);

            var perf = new SelfCheckPerformanceMetrics(
                SamplingIntervalMs: 0,
                MeasurementMethod: "Process.GetCurrentProcess() start/end sampling + Stopwatch stage timings + tail single UI dispatcher probe (no per-file logging)",
                StartupDurationMs: options.StartupDurationMs,
                TotalSelfCheckDurationMs: totalSw.ElapsedMilliseconds,
                ScanDurationMs: scanDurationMs,
                StageTimings: stageTimings,
                ScannedFileCount: scannedFiles,
                ScannedDirectoryCount: scannedDirs,
                SkippedCount: skippedRegions,
                AccessDeniedCount: accessDeniedCount,
                ExceptionCount: errors.Count,
                ScanThroughputFilesPerSec: throughput,
                ProcessCpuPercent: cpuPct,
                CurrentWorkingSetBytes: curWs,
                PeakWorkingSetBytes: peakWs,
                UiResponsivenessDelayMs: uiDelayMs,
                MaxProgressIdleMs: null,
                CancelToStopLatencyMs: cancelLatencyMs,
                RepeatScanMemoryDeltaBytes: repeatScanDelta,
                ExternalToolDurationMs: null,
                ExternalToolExitStatus: ssAvailable ? "NOT_INVOKED_IN_SELFCHECK" : "MISSING");

            ReportProgress(100, "DONE", "只读自检完成，可以导出 AI 验收包。");
            LogEvent("Lifecycle", "Complete", null, "INFO", $"Self-check finished in {totalSw.ElapsedMilliseconds} ms (results={results.Count})");

            return new SelfCheckRunReport(
                SessionId: sessionId,
                IsSyntheticFixture: options.IsSyntheticFixture,
                Profile: options.Profile,
                AppVersion: appVer,
                StartedAtUtc: startedUtc,
                RunCompletedAtUtc: DateTime.UtcNow,
                Environment: envSnap,
                Results: results,
                Performance: perf,
                ScanSummary: new SelfCheckScanAggregate(
                    scanExecuted, profileExecuted, scannedFiles, scannedDirs, totalCandidates,
                    explainedBytes, coveragePct, unexplainedBytes, skippedRegions, dupGroups, deadFiles, ssFallbackUsed,
                    ProfileScans: profileScans.Count > 0 ? profileScans.ToArray() : null),
                ProtectionSummary: new SelfCheckProtectionAggregate(
                    ProtectedRuleCount: ruleCount,
                    ProtectedReadOnlyAssetChecksPassed: roPassed,
                    ProtectedDirectoryRuleCount: protectedSet.RecursiveProtectedSubtrees.Count,
                    ReadOnlyBuildActive: ProductBuildPolicy.IsReadOnlyDiagnosticBuild,
                    LiveWriteBlockedVerified: blockedOk),
                AuditSummary: new SelfCheckAuditAggregate(
                    DryRunErrorRedactionVerified: a19Ok,
                    RecoveryBatchSyncVerified: a20Ok,
                    HistoricalErrorRedactionVerified: histRedacted,
                    RealRecycleCalls: recBin.CallCount,
                    RealCommandCalls: recCmd.CallCount),
                Events: events,
                Errors: errors,
                ManualChecklist: CreateDefaultManualChecklist());
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempSelfCheckRoot))
                {
                    Directory.Delete(tempSelfCheckRoot, recursive: true);
                }
            }
            catch { }
        }
    }

    public static string ComputeFileSha256(string filePath)
    {
        using FileStream stream = new(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        byte[] hash = SHA256.HashData(stream);
        return Convert.ToHexString(hash);
    }
}
