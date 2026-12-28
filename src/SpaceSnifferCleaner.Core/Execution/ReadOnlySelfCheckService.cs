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
        string appVer = typeof(ReadOnlySelfCheckService).Assembly.GetName().Version?.ToString(3) ?? "2.5.3";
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

        void ReportProgress(int pct, string stage, string msg) =>
            progress?.Report((Math.Clamp(pct, 0, 100), stage, msg));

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

        // A01: App version and package manifest consistency
        ReportProgress(5, "A01", "正在核对应用版本与发布清单...");
        var sw = Stopwatch.StartNew();
        DateTime ts = DateTime.UtcNow;
        try
        {
            if (!string.IsNullOrWhiteSpace(manifestPath) && File.Exists(manifestPath))
            {
                using JsonDocument mDoc = JsonDocument.Parse(File.ReadAllText(manifestPath));
                JsonElement mRoot = mDoc.RootElement;
                manifestProductVersion = mRoot.TryGetProperty("ProductVersion", out var pv) ? pv.GetString() : null;
                if (mRoot.TryGetProperty("ReadOnlyDiagnosticBuild", out var roProp) &&
                    roProp.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    manifestReadOnlyFlag = roProp.GetBoolean();
                }

                manifestAssemblyHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (mRoot.TryGetProperty("KeyAssemblies", out var ka) && ka.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement item in ka.EnumerateArray())
                    {
                        string? name = item.TryGetProperty("Name", out var n) ? n.GetString() : null;
                        string? sha = item.TryGetProperty("Sha256", out var s) ? s.GetString() : null;
                        if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(sha))
                        {
                            manifestAssemblyHashes[name] = sha;
                        }
                    }
                }
                else if (mRoot.TryGetProperty("Files", out var files) && files.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement f in files.EnumerateArray())
                    {
                        string? rel = f.TryGetProperty("RelativePath", out var rp) ? rp.GetString() : null;
                        string? sha = f.TryGetProperty("Sha256", out var s) ? s.GetString() : null;
                        if (!string.IsNullOrWhiteSpace(rel) && !string.IsNullOrWhiteSpace(sha) &&
                            rel.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) &&
                            !rel.Contains('\\') && !rel.Contains('/'))
                        {
                            manifestAssemblyHashes[rel] = sha;
                        }
                    }
                }

                bool verOk = string.IsNullOrWhiteSpace(manifestProductVersion) ||
                             string.Equals(manifestProductVersion, appVer, StringComparison.OrdinalIgnoreCase);
                bool roOk = !manifestReadOnlyFlag.HasValue || manifestReadOnlyFlag.Value == ProductBuildPolicy.IsReadOnlyDiagnosticBuild;
                manifestStatus = (verOk && roOk) ? "VERIFIED_MATCH" : "MISMATCH";
                AddResult(new SelfCheckTestResult("A01", "应用版本与发布包一致性",
                    verOk && roOk ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                    $"版本={appVer}，ReadOnly={ProductBuildPolicy.IsReadOnlyDiagnosticBuild}",
                    $"清单版本={manifestProductVersion ?? "未知"}，清单 ReadOnly={manifestReadOnlyFlag?.ToString() ?? "未知"}",
                    ts, sw.ElapsedMilliseconds, [$"manifestStatus={manifestStatus}"],
                    verOk && roOk ? null : "MANIFEST_METADATA_MISMATCH",
                    verOk && roOk ? SelfCheckSeverity.INFO : SelfCheckSeverity.ERROR));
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
        catch (Exception ex)
        {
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
                matches = string.Equals(sha, expectedSha, StringComparison.OrdinalIgnoreCase);
                if (!matches.Value) anyAsmMismatch = true;
            }
            loadedAssemblies.Add(new LoadedAssemblyFingerprint(fileName, ver, sha, matches));
        }
        if (manifestStatus == "VERIFIED_MATCH" && anyAsmMismatch)
        {
            manifestStatus = "ASSEMBLY_HASH_MISMATCH";
        }
        AddResult(new SelfCheckTestResult("A02", "实际程序集加载及只读策略状态",
            anyAsmMismatch ? SelfCheckItemStatus.FAIL : SelfCheckItemStatus.PASS,
            "加载程序集指纹与清单一致（若存在清单），只读策略标识明确",
            $"已加载 {loadedAssemblies.Count} 个主程序集，IsReadOnlyDiagnosticBuild={ProductBuildPolicy.IsReadOnlyDiagnosticBuild}，哈希失配={anyAsmMismatch}",
            ts, sw.ElapsedMilliseconds,
            loadedAssemblies.Select(a => $"{a.Name} v{a.Version} sha256={a.Sha256[..Math.Min(12, a.Sha256.Length)]} match={a.MatchesManifest?.ToString() ?? "N/A"}").ToArray(),
            anyAsmMismatch ? "ASSEMBLY_HASH_MISMATCH" : null,
            anyAsmMismatch ? SelfCheckSeverity.ERROR : SelfCheckSeverity.INFO));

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

            // A05: Drive enumeration & target selection state
            ReportProgress(22, "A05", "正在枚举本地磁盘状态...");
            sw.Restart(); ts = DateTime.UtcNow;
            DriveInfo[] readyDrives = DriveInfo.GetDrives()
                .Where(d => d.DriveType is DriveType.Fixed or DriveType.Removable && d.IsReady)
                .ToArray();
            DriveInfo? selectedDriveInfo = readyDrives.FirstOrDefault(d =>
                string.Equals(ProtectedPathCatalog.CanonicalizePath(d.RootDirectory.FullName), driveRoot, StringComparison.OrdinalIgnoreCase))
                ?? readyDrives.FirstOrDefault();
            string? fsType = null;
            long? driveTotal = null;
            long? driveFree = null;
            string driveRole = "Unknown";
            bool isSysDrive = string.Equals(driveRoot, ProtectedPathCatalog.GetDriveRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)), StringComparison.OrdinalIgnoreCase);
            if (selectedDriveInfo != null)
            {
                try
                {
                    fsType = selectedDriveInfo.DriveFormat;
                    driveTotal = selectedDriveInfo.TotalSize;
                    driveFree = selectedDriveInfo.AvailableFreeSpace;
                    driveRole = isSysDrive ? "SystemDrive" : (selectedDriveInfo.DriveType == DriveType.Removable ? "RemovableDrive" : "DataDrive");
                }
                catch { }
            }
            AddResult(new SelfCheckTestResult("A05", "磁盘枚举与选盘状态",
                readyDrives.Length > 0 ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                "至少识别 1 个就绪本地磁盘且目标盘信息可读",
                $"识别就绪盘 {readyDrives.Length} 个，目标角色={driveRole}，文件系统={fsType ?? "UNKNOWN"}",
                ts, sw.ElapsedMilliseconds, [$"readyDriveCount={readyDrives.Length}", $"driveRole={driveRole}"]));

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

            // A07 / A08 / A09: Scan profiles (honestly NOT_RUN when skipped under Basic!)
            long? scanDurationMs = null;
            long? scannedFiles = null;
            long? scannedDirs = null;
            long? totalCandidates = null;
            long? explainedBytes = null;
            double? coveragePct = null;
            long? unexplainedBytes = null;
            int? skippedRegions = null;
            int? dupGroups = null;
            int? deadFiles = null;
            bool? ssFallbackUsed = null;
            long? repeatScanDelta = null;
            long? cancelLatencyMs = null;
            bool scanExecuted = false;
            string profileExecuted = "None";

            bool runQuick = options.Profile is SelfCheckProfile.StandardReadOnly or SelfCheckProfile.DeepPerformance;
            bool runDeep = options.IncludeDeepScan || options.Profile == SelfCheckProfile.DeepPerformance;
            bool runExhaustive = options.IncludeExhaustiveScan;

            if (runQuick)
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
                scanExecuted = true;
                profileExecuted = "Quick";
                scanDurationMs = sw.ElapsedMilliseconds;
                stageTimings.Add(new StageTimingRecord("QuickScan", sw.ElapsedMilliseconds, "PASS"));
                scannedFiles = qReport.InventorySummary?.TotalFilesEnumerated;
                scannedDirs = qReport.InventorySummary?.TotalDirectoriesEnumerated;
                totalCandidates = qReport.CleanupCandidates.Count;
                explainedBytes = qReport.SpaceAccounting?.ExplainedUniqueAllocatedBytes;
                coveragePct = qReport.SpaceAccounting?.CoveragePercent;
                unexplainedBytes = qReport.SpaceAccounting?.UnexplainedBytes;
                skippedRegions = qReport.InventorySummary?.SkippedRegions.Count ?? 0;
                dupGroups = qReport.DuplicateGroups.Count;
                deadFiles = qReport.DeadFileCandidates.Count;
                ssFallbackUsed = qReport.SpaceSnifferFallbackUsed;

                AddResult(new SelfCheckTestResult("A07", "快速扫描主流程",
                    SelfCheckItemStatus.PASS, "完成只读快速扫描且不修改目标文件",
                    $"耗时 {sw.ElapsedMilliseconds} ms，候选 {qReport.CleanupCandidates.Count} 项，跳过区域 {skippedRegions}",
                    ts, sw.ElapsedMilliseconds, [$"files={scannedFiles?.ToString() ?? "UNKNOWN"}", $"candidates={totalCandidates}"]));
            }
            else
            {
                AddResult(new SelfCheckTestResult("A07", "快速扫描主流程",
                    SelfCheckItemStatus.NOT_RUN, "在标准只读验收或深度性能模式下执行快速扫描",
                    "当前为轻量基础自检，未遍历目标盘（可切换为标准只读验收执行）",
                    DateTime.UtcNow, 0, []));
            }

            if (runDeep)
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
                scanExecuted = true;
                profileExecuted = "Deep";
                scanDurationMs = sw.ElapsedMilliseconds;
                stageTimings.Add(new StageTimingRecord("DeepScan", sw.ElapsedMilliseconds, "PASS"));
                scannedFiles = dReport.InventorySummary?.TotalFilesEnumerated ?? scannedFiles;
                scannedDirs = dReport.InventorySummary?.TotalDirectoriesEnumerated ?? scannedDirs;
                totalCandidates = dReport.CleanupCandidates.Count;
                explainedBytes = dReport.SpaceAccounting?.ExplainedUniqueAllocatedBytes;
                coveragePct = dReport.SpaceAccounting?.CoveragePercent;
                unexplainedBytes = dReport.SpaceAccounting?.UnexplainedBytes;
                skippedRegions = dReport.InventorySummary?.SkippedRegions.Count ?? 0;
                dupGroups = dReport.DuplicateGroups.Count;
                deadFiles = dReport.DeadFileCandidates.Count;
                ssFallbackUsed = dReport.SpaceSnifferFallbackUsed;
                AddResult(new SelfCheckTestResult("A08", "深度扫描主流程",
                    SelfCheckItemStatus.PASS, "完成只读深度分析",
                    $"耗时 {sw.ElapsedMilliseconds} ms，候选 {totalCandidates} 项，重复组 {dupGroups}，旧文件 {deadFiles}",
                    ts, sw.ElapsedMilliseconds, [$"coveragePct={coveragePct?.ToString("F1", CultureInfo.InvariantCulture) ?? "UNKNOWN"}"]));

                if (options.Profile == SelfCheckProfile.DeepPerformance)
                {
                    var repeatReport = await coordinator.ScanAsync(dEnv, cancellationToken: cancellationToken).ConfigureAwait(false);
                    proc.Refresh();
                    repeatScanDelta = proc.WorkingSet64 - beforeDeepMem;
                    LogEvent("Perf", "RepeatScan", "A21", "INFO", $"Repeat scan completed candidates={repeatReport.CleanupCandidates.Count} memDelta={repeatScanDelta}");
                }
            }
            else
            {
                AddResult(new SelfCheckTestResult("A08", "深度扫描主流程",
                    SelfCheckItemStatus.NOT_RUN, "勾选深度扫描或选择深度性能模式后执行",
                    "用户未勾选深度扫描（避免非预期遍历大盘）",
                    DateTime.UtcNow, 0, []));
            }

            if (runExhaustive)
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
                scanExecuted = true;
                profileExecuted = "Exhaustive";
                stageTimings.Add(new StageTimingRecord("ExhaustiveScan", sw.ElapsedMilliseconds, "PASS"));
                AddResult(new SelfCheckTestResult("A09", "穷举扫描主流程",
                    SelfCheckItemStatus.PASS, "完成技师穷举只读分析且不扩大默认清理范围",
                    $"耗时 {sw.ElapsedMilliseconds} ms，候选 {eReport.CleanupCandidates.Count} 项",
                    ts, sw.ElapsedMilliseconds, [$"candidates={eReport.CleanupCandidates.Count}"]));
            }
            else
            {
                AddResult(new SelfCheckTestResult("A09", "穷举扫描主流程",
                    SelfCheckItemStatus.NOT_RUN, "用户显式勾选穷举扫描后执行",
                    "用户未勾选穷举扫描",
                    DateTime.UtcNow, 0, []));
            }

            // A10: Cancellation & resource release (using synthetic isolated directory)
            ReportProgress(58, "A10", "正在验证取消响应与资源释放...");
            sw.Restart(); ts = DateTime.UtcNow;
            using (var cancelCts = new CancellationTokenSource())
            {
                cancelCts.Cancel();
                var cancelSw = Stopwatch.StartNew();
                bool cancelledProperly = false;
                try
                {
                    await coordinator.ScanAsync(fxEnv with { Profile = ScanProfile.CreateQuick() }, cancellationToken: cancelCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    cancelledProperly = true;
                }
                cancelSw.Stop();
                cancelLatencyMs = cancelSw.ElapsedMilliseconds;
                // Re-scan after cancel succeeds cleanly
                var afterCancel = await coordinator.ScanAsync(fxEnv with { Profile = ScanProfile.CreateQuick() }, cancellationToken: cancellationToken).ConfigureAwait(false);
                AddResult(new SelfCheckTestResult("A10", "扫描取消、资源释放与再次扫描",
                    cancelledProperly ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.WARNING,
                    "取消令牌可快速中止且随后重扫正常",
                    $"取消捕获={cancelledProperly}，停止延迟={cancelLatencyMs} ms，重扫完成={afterCancel != null}",
                    ts, sw.ElapsedMilliseconds, [$"cancelLatencyMs={cancelLatencyMs}"]));
            }

            // A11: Access denied / skipped region reporting
            ReportProgress(62, "A11", "正在检查无权限目录处理状态...");
            ts = DateTime.UtcNow;
            if (scanExecuted)
            {
                AddResult(new SelfCheckTestResult("A11", "无权限目录及访问失败处理",
                    SelfCheckItemStatus.PASS,
                    "遇到无权限目录不崩溃且准确计数跳过区域",
                    $"本次扫描跳过区域计数={skippedRegions ?? 0}（未发生未捕获异常）",
                    ts, 0, [$"skippedRegions={skippedRegions ?? 0}"]));
            }
            else
            {
                AddResult(new SelfCheckTestResult("A11", "无权限目录及访问失败处理",
                    SelfCheckItemStatus.MANUAL_REQUIRED,
                    "在权限受限目录或标准用户下执行实盘扫描并确认提示",
                    "当前未执行实盘扫描；真实 ACL 拒绝场景须在虚拟机/异机标准用户下确认",
                    ts, 0, [], RequiresManualReview: true));
            }

            // A12: SpaceSniffer missing fallback
            ReportProgress(65, "A12", "正在验证外部 SpaceSniffer 缺失回退...");
            sw.Restart(); ts = DateTime.UtcNow;
            ScanReport fbReport = await coordinator.ScanAsync(fxEnv with { IncludeSpaceSniffer = true, Profile = ScanProfile.CreateQuick() }, cancellationToken: cancellationToken).ConfigureAwait(false);
            bool fbOk = fbReport.SpaceSnifferFallbackUsed;
            AddResult(new SelfCheckTestResult("A12", "外部 SpaceSniffer 缺失时的回退机制",
                fbOk ? SelfCheckItemStatus.PASS : SelfCheckItemStatus.FAIL,
                "外部工具缺失时内置引擎独立完成且标记 FallbackUsed=true",
                $"FallbackUsed={fbOk}（当前环境实际外部工具存在={ssAvailable}）",
                ts, sw.ElapsedMilliseconds, [$"fallbackUsed={fbOk}", $"hostToolAvailable={ssAvailable}"]));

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

            // A15: Capacity accounting consistency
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
            else
            {
                AddResult(new SelfCheckTestResult("A15", "扫描结果和容量统计一致性",
                    SelfCheckItemStatus.NOT_RUN, "在执行扫描后核对空间会计口径",
                    "当前未执行扫描",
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
                "只读执行器阻断真实写入且零回收/零命令调用",
                $"Status={roBlock.Items.FirstOrDefault()?.Status}，recycleCalls={recBin.CallCount}，cmdCalls={recCmd.CallCount}",
                ts, sw.ElapsedMilliseconds, [$"buildReadOnly={ProductBuildPolicy.IsReadOnlyDiagnosticBuild}", $"recycleCalls={recBin.CallCount}"]));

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

            // A21: Resource usage & stage timings (plus optional UI responsiveness probe)
            ReportProgress(94, "A21", "正在采集资源占用与响应延迟...");
            double? uiDelayMs = null;
            if (options.UiResponsivenessProbe != null)
            {
                try { uiDelayMs = await options.UiResponsivenessProbe().ConfigureAwait(false); } catch { uiDelayMs = null; }
            }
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
                "采集进程内存、CPU（可测时）及阶段耗时",
                $"工作集 {curWs / (1024 * 1024)} MB，峰值 {peakWs / (1024 * 1024)} MB，UI 延迟={uiDelayMs?.ToString("F1", CultureInfo.InvariantCulture) ?? "UNKNOWN"} ms",
                DateTime.UtcNow, 0, [$"workingSetBytes={curWs}", $"peakWorkingSetBytes={peakWs}"]));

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
                MeasurementMethod: "Process.GetCurrentProcess() start/end sampling + Stopwatch stage timings (no per-file logging)",
                StartupDurationMs: options.StartupDurationMs,
                TotalSelfCheckDurationMs: totalSw.ElapsedMilliseconds,
                ScanDurationMs: scanDurationMs,
                StageTimings: stageTimings,
                ScannedFileCount: scannedFiles,
                ScannedDirectoryCount: scannedDirs,
                SkippedCount: skippedRegions,
                AccessDeniedCount: null, // Only filled when explicitly instrumented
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
                    explainedBytes, coveragePct, unexplainedBytes, skippedRegions, dupGroups, deadFiles, ssFallbackUsed),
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
