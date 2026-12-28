using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Core.SpaceSniffer;

namespace SpaceSnifferCleaner.App.ViewModels;

public sealed class MainViewModel : ObservableObject
{
    private const int PageSize = 100;

    private readonly ISpaceSnifferRunner _spaceSnifferRunner;
    private readonly LocalScanCoordinator _scanCoordinator;
    private readonly CleanupExecutor _cleanupExecutor;
    private readonly IVolumeIdentityProvider _volumeProvider;
    private readonly IPathGuard _pathGuard;
    private readonly CleanupPlanBuilder _planBuilder;
    private readonly UnifiedSelectionStore _selectionStore = new();
    private readonly string? _initialDriveArg;
    private readonly string? _auditOutputDirectory;

    private CancellationTokenSource? _operationCts;
    private long _activeScanRequestSeq;
    private ScanEnvironmentContext? _lastScanEnvironment;
    private ScanReport? _lastScanReport;
    private CleanupAuditReport? _lastAuditReport;
    private CleanupPlan? _lastReadOnlyPlan;
    private long _selectionRevision;
    private bool _isBuildingPlan;
    private bool _suppressSelectionRecalc;

    private DriveOption? _selectedDrive;
    private string _spaceSnifferFilter = string.Empty;
    private string _searchQuery = string.Empty;
    private bool _isExhaustiveMode;
    private bool _showAdvancedSettings;
    private bool _showDiagnosticsDrawer;
    private bool _includeSpaceSniffer = true;
    private bool _includeDuplicates = true;
    private bool _includeDeadFiles = true;
    private bool _includeDism;
    private bool _allowPersonalContentHashing;
    private int _largeFileThresholdMiB = 128;
    private int _duplicateMinKiB = 2048;
    private int _deadFileAgeDays = 180;

    private int _currentPage = 1;
    private int _totalPages = 1;
    private string _pagingSummaryText = string.Empty;

    private bool _isBusy;
    private bool _isProgressIndeterminate;
    private int _progressPercent;
    private string _statusMessage = "选择目标盘符后点击「快速扫描」或「深度分析」（扫描不会删除任何文件）。";
    private string _spaceSnifferAvailabilityText = string.Empty;
    private string _spaceSnifferSummaryText = "尚未运行空间分布导出。";
    private string _spaceCoverageSummaryText = string.Empty;
    private string _dismSummaryText = "尚未检测系统组件存储。";
    private string _dismRawOutput = string.Empty;
    private string _warningsText = string.Empty;
    private string _selectedSummaryText = "已选 0 项 · 待核实 0 · 拟回收 0 B · 预计立即释放 0 B";
    private string _hiddenSelectedHint = string.Empty;
    private string _auditSummaryText = string.Empty;
    private string _auditFilterStatus = "全部";
    private string _auditRecoveryGuidance = string.Empty;
    private bool _hasAuditRecoveryWarnings;
    private int _selectedTabIndex;
    private int _selectedDiagnosticsSubTabIndex;
    private readonly ReadOnlySelfCheckService _selfCheckService = new();
    private CancellationTokenSource? _selfCheckCts;
    private SelfCheckProfile _selectedSelfCheckProfile = SelfCheckProfile.Basic;
    private bool _selfCheckIncludeDeepScan;
    private bool _selfCheckIncludeExhaustiveScan;
    private bool _isSelfCheckRunning;
    private int _selfCheckProgressPercent;
    private string _selfCheckStatusText = "点击「开始只读自检」可验证当前电脑运行环境、隐私脱敏与只读隔离（不修改任何用户文件）。";
    private SelfCheckRunReport? _lastSelfCheckReport;
    private string? _lastAcceptanceZipPath;
    private CandidateRowViewModel? _selectedDetailCandidate;
    private string _detailExplanationText = string.Empty;
    private string _sessionBannerText = string.Empty;
    private bool _hasUnfinishedSpaceAnalysis;
    private bool _hasActiveScanMismatch;

    // Backing full lists for filtering/pagination
    private readonly List<CandidateRowViewModel> _allRecommendedRows = [];
    private readonly List<CandidateRowViewModel> _allReviewRows = [];
    private readonly List<CandidateRowViewModel> _allLargeAndIndexedCandidates = [];
    private readonly List<IndexedEntryRow> _allIndexedEntryRows = [];
    private readonly List<DuplicateRowViewModel> _allDuplicateRows = [];
    private readonly List<DeadFileRowViewModel> _allDeadFileRows = [];
    private readonly List<SpaceSnifferEntryRow> _allSpaceSnifferRows = [];
    private readonly SnapshotDiffService _snapshotDiffService = new();
    private readonly TechnicianConfigStore _configStore = new();
    private readonly Dictionary<string, string> _retainedCopyOverrides = new(StringComparer.OrdinalIgnoreCase);
    private string _emptyRecommendedMessage = "当前扫描没有可自动推荐清理的项目。";

    public MainViewModel(
        string? initialDriveArg = null,
        ISpaceSnifferRunner? spaceSnifferRunner = null,
        LocalScanCoordinator? scanCoordinator = null,
        CleanupExecutor? cleanupExecutor = null,
        IVolumeIdentityProvider? volumeProvider = null,
        bool autoRefreshDrives = true,
        string? auditOutputDirectory = null,
        bool? readOnlyDiagnosticMode = null)
    {
        _initialDriveArg = initialDriveArg;
        _auditOutputDirectory = auditOutputDirectory;
        IsReadOnlyDiagnosticBuild = readOnlyDiagnosticMode ?? ProductBuildPolicy.IsReadOnlyDiagnosticBuild;
        _spaceSnifferRunner = spaceSnifferRunner ?? new SpaceSnifferRunner();
        _volumeProvider = volumeProvider ?? new WindowsVolumeIdentityProvider();
        _scanCoordinator = scanCoordinator ?? new LocalScanCoordinator(_spaceSnifferRunner, volumeIdentityProvider: _volumeProvider);
        _cleanupExecutor = cleanupExecutor ?? new CleanupExecutor(enforceReadOnlyDiagnosticMode: IsReadOnlyDiagnosticBuild);
        _pathGuard = new PathGuard();
        _planBuilder = new CleanupPlanBuilder(_pathGuard);

        IsElevated = ElevationHelper.IsProcessElevated();
        string rawVer = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "2.5.3";
        AppVersion = $"v{rawVer}";
        WindowTitle = IsReadOnlyDiagnosticBuild
            ? $"SpaceSniffer Cleaner {AppVersion}（只读诊断版） — 技师级磁盘深度诊断与报告"
            : $"SpaceSniffer Cleaner {AppVersion} — 技师级磁盘深度诊断与安全清理";

        RefreshDrivesCommand = new RelayCommand(RefreshDrives, () => !IsBusy);
        QuickScanCommand = new RelayCommand(() => _ = StartScanAsync(ScanProfileKind.Quick), () => !IsBusy && SelectedDrive != null);
        DeepScanCommand = new RelayCommand(() => _ = StartScanAsync(IsExhaustiveMode ? ScanProfileKind.Exhaustive : ScanProfileKind.Deep), () => !IsBusy && SelectedDrive != null);
        StartScanCommand = new RelayCommand(() => _ = StartScanAsync(IsExhaustiveMode ? ScanProfileKind.Exhaustive : ScanProfileKind.Deep), () => !IsBusy && SelectedDrive != null);
        RetrySpaceAnalysisCommand = new RelayCommand(() => _ = RetrySpaceAnalysisOnlyAsync(), () => !IsBusy && _lastScanReport != null && _lastScanEnvironment != null);
        CancelOperationCommand = new RelayCommand(CancelCurrentOperation, () => IsBusy);
        CancelAndUnlockDriveCommand = new RelayCommand(CancelCurrentOperation, () => IsBusy);

        SelectRecommendedOnlyCommand = new RelayCommand(SelectRecommendedOnly, () => !IsBusy && HasValidReport && _allRecommendedRows.Count > 0);
        AppendRecommendedCommand = new RelayCommand(AppendRecommended, () => !IsBusy && HasValidReport && _allRecommendedRows.Count > 0);
        SelectAllL1Command = new RelayCommand(SelectRecommendedOnly, () => !IsBusy && HasValidReport && _allRecommendedRows.Count > 0);
        DeselectAllCommand = new RelayCommand(DeselectAll, () => !IsBusy && HasAnySelected);

        ReviewPlanCommand = new RelayCommand(() => _ = OpenReadOnlyPlanReviewAsync(), () => CanSubmitPlan);
        DryRunPreviewCommand = new RelayCommand(() => _ = OpenReadOnlyPlanReviewAsync(), () => CanSubmitPlan);
        ExecuteCleanupCommand = new RelayCommand(() => _ = ExecuteAfterConfirmationAsync(), () => !IsReadOnlyDiagnosticBuild && CanSubmitPlan);

        ExcludeItemCommand = new RelayCommand(p => ExcludePath((p as CandidateRowViewModel)?.Item.TargetPath ?? (p as string)), p => !string.IsNullOrWhiteSpace((p as CandidateRowViewModel)?.Item.TargetPath ?? (p as string)));
        ExcludeParentDirCommand = new RelayCommand(p => ExcludeParentDirectory((p as CandidateRowViewModel)?.Item.TargetPath ?? (p as string)), p => !string.IsNullOrWhiteSpace((p as CandidateRowViewModel)?.Item.TargetPath ?? (p as string)));
        RemoveExclusionCommand = new RelayCommand(p => RemoveExclusion(p as string));
        CopyPathCommand = new RelayCommand(p => CopyPathToClipboard(p as string), p => !string.IsNullOrWhiteSpace(p as string));

        PrevPageCommand = new RelayCommand(() => ChangePage(-1), () => _currentPage > 1);
        NextPageCommand = new RelayCommand(() => ChangePage(1), () => _currentPage < _totalPages);
        ToggleAdvancedSettingsCommand = new RelayCommand(() => ShowAdvancedSettings = !ShowAdvancedSettings);
        ToggleDiagnosticsDrawerCommand = new RelayCommand(() => ShowDiagnosticsDrawer = !ShowDiagnosticsDrawer);

        LaunchSpaceSnifferCommand = new RelayCommand(LaunchInteractiveSpaceSniffer, () => SelectedDrive != null && IsSpaceSnifferAvailable);
        OpenFolderCommand = new RelayCommand(p => OpenContainingFolder(p as string), p => !string.IsNullOrWhiteSpace(p as string));
        LaunchExternalToolCommand = new RelayCommand(p => LaunchExternalTool(p as ExternalToolRowViewModel));
        RelaunchAsAdminCommand = new RelayCommand(RelaunchAsAdmin, () => !IsElevated && !IsBusy);
        OpenRecycleBinCommand = new RelayCommand(OpenRecycleBin);
        OpenAuditLogCommand = new RelayCommand(OpenLatestAuditLog, () => HasAuditLogFile);
        SaveAuditReportAsCommand = new RelayCommand(SaveAuditReportInteractive, () => _lastAuditReport != null);
        OpenLogFolderCommand = new RelayCommand(OpenLogFolder);
        ShowSelectedTabCommand = new RelayCommand(() => SelectedTabIndex = 5);
        SelectDriveCommand = new RelayCommand(p => { if (p is DriveOption opt && !IsBusy) SelectedDrive = opt; });
        ExportClientReportCommand = new RelayCommand(ExportClientReport, () => _lastScanReport != null);
        ViewReviewTabCommand = new RelayCommand(() => SelectedTabIndex = 1);
        SetRetainedDuplicateCopyCommand = new RelayCommand(p => SetRetainedDuplicateCopy(p as DuplicateRowViewModel));
        SaveBaselineSnapshotCommand = new RelayCommand(SaveBaselineSnapshot, () => _lastScanReport != null);
        CompareWithBaselineCommand = new RelayCommand(CompareWithBaseline, () => _lastScanReport != null);
        SaveTechnicianProfileCommand = new RelayCommand(SaveTechnicianProfile);
        ResetTechnicianProfileCommand = new RelayCommand(ResetTechnicianProfile);

        OpenSelfCheckTabCommand = new RelayCommand(() =>
        {
            SelectedTabIndex = 7;
            SelectedDiagnosticsSubTabIndex = 3;
        });
        StartSelfCheckCommand = new RelayCommand(() => _ = RunSelfCheckAsync(), () => !IsSelfCheckRunning && !IsBusy);
        CancelSelfCheckCommand = new RelayCommand(() => _selfCheckCts?.Cancel(), () => IsSelfCheckRunning);
        ExportAiAcceptanceBundleCommand = new RelayCommand(ExportAiAcceptanceBundleInteractive, () => _lastSelfCheckReport != null && !IsSelfCheckRunning);
        OpenAcceptanceBundleFolderCommand = new RelayCommand(OpenAcceptanceBundleFolder, () => !string.IsNullOrWhiteSpace(_lastAcceptanceZipPath));

        foreach (ManualCheckItem m in ReadOnlySelfCheckService.CreateDefaultManualChecklist())
        {
            ManualChecklist.Add(new ManualCheckItemViewModel(m));
        }

        RefreshSpaceSnifferAvailability();
        if (autoRefreshDrives)
        {
            RefreshDrives();
        }
    }

    public Func<ConfirmationDialogModel, ConfirmationDialogModel?>? ConfirmCleanupCallback { get; set; }
    public Action<string, string>? NotifyInfoCallback { get; set; }
    public Action<string, string>? NotifyErrorCallback { get; set; }
    public Action<string>? CopyTextCallback { get; set; }
    public Action<string>? OpenFileCallback { get; set; }
    public Action? RequestShutdownCallback { get; set; }
    public Func<(double? WindowWidthDip, double? WindowHeightDip, double? DpiScalePercent, double? ScreenWidthPx, double? ScreenHeightPx)>? UiMetricsProvider { get; set; }
    public Func<Task<double?>>? UiResponsivenessProbe { get; set; }
    public string? SelfCheckExportFolderOverride { get; set; }

    public UnifiedSelectionStore SelectionStore => _selectionStore;
    public ScanReport? CurrentReport => _lastScanReport;
    public CleanupPlan? LastReadOnlyPlan => _lastReadOnlyPlan;
    public CleanupAuditReport? LastAuditReport => _lastAuditReport;

    public ObservableCollection<DriveOption> Drives { get; } = [];
    public ObservableCollection<CandidateRowViewModel> CleanupCandidates { get; } = [];
    public ObservableCollection<CandidateRowViewModel> RecommendedRows { get; } = [];
    public ObservableCollection<CandidateRowViewModel> ReviewRows { get; } = [];
    public ObservableCollection<CandidateRowViewModel> SelectedRows { get; } = [];
    public ObservableCollection<CandidateRowViewModel> LargeSuspiciousItems { get; } = [];
    public ObservableCollection<CandidateRowViewModel> UnknownPlugins { get; } = [];
    public ObservableCollection<IndexedEntryRow> PagedIndexedEntries { get; } = [];
    public ObservableCollection<SpaceSnifferEntryRow> SpaceSnifferEntries { get; } = [];
    public ObservableCollection<SmallFileCluster> SmallFileClusters { get; } = [];
    public ObservableCollection<DuplicateDirectoryGroup> DuplicateDirectories { get; } = [];
    public ObservableCollection<AppSpaceBreakdown> AppBreakdowns { get; } = [];
    public ObservableCollection<DuplicateRowViewModel> DuplicateEntries { get; } = [];
    public ObservableCollection<DeadFileRowViewModel> DeadFileEntries { get; } = [];
    public ObservableCollection<StageStatusInfo> StageStatuses { get; } = [];
    public ObservableCollection<RankingItemViewModel> ImmediateRanking { get; } = [];
    public ObservableCollection<RankingItemViewModel> ReviewLargestRanking { get; } = [];
    public ObservableCollection<RankingItemViewModel> GrowthOrSmallFileRanking { get; } = [];
    public ObservableCollection<InstalledSoftwareEntry> InstalledSoftware { get; } = [];
    public ObservableCollection<string> ProtectedPathsSummary { get; } = [];
    public ObservableCollection<string> ExcludedPathsList { get; } = [];
    public ObservableCollection<ExternalToolRowViewModel> ExternalTools { get; } = [];
    public ObservableCollection<CleanupExecutionItemResult> AuditItemResults { get; } = [];
    public ObservableCollection<AuditItemRowViewModel> AuditItemDisplayRows { get; } = [];
    public IReadOnlyList<string> AuditFilterOptions { get; } = ["全部", "已处理", "跳过/失败", "安全拦截", "未开始", "需人工恢复"];
    public ObservableCollection<AuditHistoryEntry> AuditHistory { get; } = [];
    public ObservableCollection<SelfCheckTestResult> SelfCheckResults { get; } = [];
    public ObservableCollection<ManualCheckItemViewModel> ManualChecklist { get; } = [];
    public IReadOnlyList<SelfCheckProfile> SelfCheckProfileOptions { get; } = [SelfCheckProfile.Basic, SelfCheckProfile.StandardReadOnly, SelfCheckProfile.DeepPerformance];
    public SelfCheckRunReport? LastSelfCheckReport => _lastSelfCheckReport;
    public string? LastAcceptanceZipPath => _lastAcceptanceZipPath;
    public int SelectedDiagnosticsSubTabIndex
    {
        get => _selectedDiagnosticsSubTabIndex;
        set => SetProperty(ref _selectedDiagnosticsSubTabIndex, value);
    }
    public SelfCheckProfile SelectedSelfCheckProfile
    {
        get => _selectedSelfCheckProfile;
        set => SetProperty(ref _selectedSelfCheckProfile, value);
    }
    public bool SelfCheckIncludeDeepScan
    {
        get => _selfCheckIncludeDeepScan;
        set => SetProperty(ref _selfCheckIncludeDeepScan, value);
    }
    public bool SelfCheckIncludeExhaustiveScan
    {
        get => _selfCheckIncludeExhaustiveScan;
        set => SetProperty(ref _selfCheckIncludeExhaustiveScan, value);
    }
    public bool IsSelfCheckRunning
    {
        get => _isSelfCheckRunning;
        private set
        {
            if (SetProperty(ref _isSelfCheckRunning, value))
            {
                RaiseCommandStates();
            }
        }
    }
    public int SelfCheckProgressPercent
    {
        get => _selfCheckProgressPercent;
        private set => SetProperty(ref _selfCheckProgressPercent, value);
    }
    public string SelfCheckStatusText
    {
        get => _selfCheckStatusText;
        private set => SetProperty(ref _selfCheckStatusText, value);
    }

    public string AppVersion { get; }
    public string WindowTitle { get; }
    public bool IsReadOnlyDiagnosticBuild { get; }
    public bool IsElevated { get; }
    public string ElevationBadgeText => IsElevated ? "管理员权限" : "标准用户";
    public string ElevationBadgeBackground => IsElevated ? "#DCFCE7" : "#FEF3C7";
    public string ElevationBadgeForeground => IsElevated ? "#166534" : "#92400E";

    public bool IsSpaceSnifferAvailable { get; private set; }
    public string SpaceSnifferAvailabilityText
    {
        get => _spaceSnifferAvailabilityText;
        private set => SetProperty(ref _spaceSnifferAvailabilityText, value);
    }

    public DriveOption? SelectedDrive
    {
        get => _selectedDrive;
        set
        {
            if (IsBusy)
            {
                // Lock target drive while scanning
                return;
            }

            string? prevRoot = _selectedDrive?.DriveRoot;
            string? prevVol = _selectedDrive?.VolumeId;

            if (SetProperty(ref _selectedDrive, value))
            {
                foreach (DriveOption d in Drives)
                {
                    d.IsSelected = ReferenceEquals(d, value);
                }
                OnPropertyChanged(nameof(IsSelectedDriveSystemDrive));
                bool changedTarget = !string.Equals(prevRoot, value?.DriveRoot, StringComparison.OrdinalIgnoreCase) ||
                                     (!string.IsNullOrEmpty(prevVol) && !string.Equals(prevVol, value?.VolumeId, StringComparison.OrdinalIgnoreCase));
                if (changedTarget && _lastScanReport != null)
                {
                    InvalidateCurrentReportAndSelection("已切换目标盘符，旧扫描结果和勾选已失效，请重新扫描。");
                }
                else if (value != null && !HasReport && !IsBusy)
                {
                    StatusMessage = $"当前目标：{value.DriveRoot}（{value.RoleBadge}）— 扫描为只读操作，不会删除任何文件。";
                }

                if (value != null && !value.IsSystemDrive)
                {
                    IncludeDism = false;
                }

                RaiseCommandStates();
            }
        }
    }

    public bool IsExhaustiveMode
    {
        get => _isExhaustiveMode;
        set
        {
            if (SetProperty(ref _isExhaustiveMode, value))
            {
                if (value)
                {
                    LargeFileThresholdMiB = 32;
                    DuplicateMinKiB = 256;
                }
                else
                {
                    LargeFileThresholdMiB = 128;
                    DuplicateMinKiB = 2048;
                }
            }
        }
    }

    public bool ShowAdvancedSettings
    {
        get => _showAdvancedSettings;
        set => SetProperty(ref _showAdvancedSettings, value);
    }

    public bool ShowDiagnosticsDrawer
    {
        get => _showDiagnosticsDrawer;
        set => SetProperty(ref _showDiagnosticsDrawer, value);
    }

    public string SpaceSnifferFilter
    {
        get => _spaceSnifferFilter;
        set => SetProperty(ref _spaceSnifferFilter, value);
    }

    public string SearchQuery
    {
        get => _searchQuery;
        set
        {
            if (SetProperty(ref _searchQuery, value))
            {
                _currentPage = 1;
                ApplyFiltersAndPagination();
            }
        }
    }

    public int LargeFileThresholdMiB
    {
        get => _largeFileThresholdMiB;
        set => SetProperty(ref _largeFileThresholdMiB, Math.Max(8, value));
    }

    public int DuplicateMinKiB
    {
        get => _duplicateMinKiB;
        set => SetProperty(ref _duplicateMinKiB, Math.Max(64, value));
    }

    public int DeadFileAgeDays
    {
        get => _deadFileAgeDays;
        set => SetProperty(ref _deadFileAgeDays, Math.Max(7, value));
    }

    public bool IncludeSpaceSniffer
    {
        get => _includeSpaceSniffer;
        set => SetProperty(ref _includeSpaceSniffer, value);
    }

    public bool IncludeDuplicates
    {
        get => _includeDuplicates;
        set => SetProperty(ref _includeDuplicates, value);
    }

    public bool IncludeDeadFiles
    {
        get => _includeDeadFiles;
        set => SetProperty(ref _includeDeadFiles, value);
    }

    public bool IncludeDism
    {
        get => _includeDism;
        set => SetProperty(ref _includeDism, value);
    }

    public bool AllowPersonalContentHashing
    {
        get => _allowPersonalContentHashing;
        set => SetProperty(ref _allowPersonalContentHashing, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                OnPropertyChanged(nameof(CanChangeDrive));
                RaiseCommandStates();
            }
        }
    }

    public bool CanChangeDrive => !IsBusy;
    public bool IsSelectedDriveSystemDrive => SelectedDrive?.IsSystemDrive ?? false;
    public bool HasNoRecommendedRows => HasReport && _allRecommendedRows.Count == 0;
    public string EmptyRecommendedMessage
    {
        get => _emptyRecommendedMessage;
        private set => SetProperty(ref _emptyRecommendedMessage, value);
    }

    public bool IsProgressIndeterminate
    {
        get => _isProgressIndeterminate;
        private set => SetProperty(ref _isProgressIndeterminate, value);
    }

    public int ProgressPercent
    {
        get => _progressPercent;
        private set => SetProperty(ref _progressPercent, value);
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => SetProperty(ref _statusMessage, value);
    }

    public bool HasReport => _lastScanReport != null && !_hasActiveScanMismatch;
    public bool HasValidReport => HasReport && !IsBusy;
    public bool ShowEmptyHome => !HasReport && !IsBusy;
    public bool HasAuditReport => _lastAuditReport != null;
    public bool HasAuditLogFile => !string.IsNullOrEmpty(_lastAuditReport?.MarkdownReportPath) || !string.IsNullOrEmpty(_lastAuditReport?.JsonReportPath);
    public bool HasAuditPersistenceFailure => _lastAuditReport?.AuditPersistenceFailed == true;
    public bool HasUnfinishedSpaceAnalysis
    {
        get => _hasUnfinishedSpaceAnalysis;
        private set => SetProperty(ref _hasUnfinishedSpaceAnalysis, value);
    }

    public bool HasAnySelected => GetUniqueSelectedCandidates().Count > 0;
    public bool CanSubmitPlan => !IsBusy && HasValidReport && HasAnySelected;

    public int SelectedTabIndex
    {
        get => _selectedTabIndex;
        set => SetProperty(ref _selectedTabIndex, value);
    }

    public CandidateRowViewModel? SelectedDetailCandidate
    {
        get => _selectedDetailCandidate;
        set
        {
            if (SetProperty(ref _selectedDetailCandidate, value))
            {
                DetailExplanationText = BuildFourSentenceExplanation(value?.Item);
                OpenFolderCommand.RaiseCanExecuteChanged();
                CopyPathCommand.RaiseCanExecuteChanged();
                ExcludeItemCommand.RaiseCanExecuteChanged();
                ExcludeParentDirCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string DetailExplanationText
    {
        get => _detailExplanationText;
        private set => SetProperty(ref _detailExplanationText, value);
    }

    public string SessionBannerText
    {
        get => _sessionBannerText;
        private set => SetProperty(ref _sessionBannerText, value);
    }

    public string SpaceSnifferSummaryText
    {
        get => _spaceSnifferSummaryText;
        private set => SetProperty(ref _spaceSnifferSummaryText, value);
    }

    public string SpaceCoverageSummaryText
    {
        get => _spaceCoverageSummaryText;
        private set => SetProperty(ref _spaceCoverageSummaryText, value);
    }

    public string DismSummaryText
    {
        get => _dismSummaryText;
        private set => SetProperty(ref _dismSummaryText, value);
    }

    public string DismRawOutput
    {
        get => _dismRawOutput;
        private set => SetProperty(ref _dismRawOutput, value);
    }

    public string WarningsText
    {
        get => _warningsText;
        private set => SetProperty(ref _warningsText, value);
    }

    public string SelectedSummaryText
    {
        get => _selectedSummaryText;
        private set => SetProperty(ref _selectedSummaryText, value);
    }

    public string HiddenSelectedHint
    {
        get => _hiddenSelectedHint;
        private set => SetProperty(ref _hiddenSelectedHint, value);
    }

    public string PagingSummaryText
    {
        get => _pagingSummaryText;
        private set => SetProperty(ref _pagingSummaryText, value);
    }

    public string AuditSummaryText
    {
        get => _auditSummaryText;
        private set => SetProperty(ref _auditSummaryText, value);
    }

    public string AuditRecoveryGuidance
    {
        get => _auditRecoveryGuidance;
        private set => SetProperty(ref _auditRecoveryGuidance, value);
    }

    public bool HasAuditRecoveryWarnings
    {
        get => _hasAuditRecoveryWarnings;
        private set => SetProperty(ref _hasAuditRecoveryWarnings, value);
    }

    public string AuditFilterStatus
    {
        get => _auditFilterStatus;
        set
        {
            if (SetProperty(ref _auditFilterStatus, value))
            {
                ApplyAuditFilter();
            }
        }
    }

    public string SelectedTabHeader => $"已选 ({GetUniqueSelectedCandidates().Count})";

    public RelayCommand RefreshDrivesCommand { get; }
    public RelayCommand QuickScanCommand { get; }
    public RelayCommand DeepScanCommand { get; }
    public RelayCommand StartScanCommand { get; }
    public RelayCommand RetrySpaceAnalysisCommand { get; }
    public RelayCommand CancelOperationCommand { get; }
    public RelayCommand CancelAndUnlockDriveCommand { get; }
    public RelayCommand SelectRecommendedOnlyCommand { get; }
    public RelayCommand AppendRecommendedCommand { get; }
    public RelayCommand SelectAllL1Command { get; }
    public RelayCommand DeselectAllCommand { get; }
    public RelayCommand ReviewPlanCommand { get; }
    public RelayCommand DryRunPreviewCommand { get; }
    public RelayCommand ExecuteCleanupCommand { get; }
    public RelayCommand ExcludeItemCommand { get; }
    public RelayCommand ExcludeParentDirCommand { get; }
    public RelayCommand RemoveExclusionCommand { get; }
    public RelayCommand CopyPathCommand { get; }
    public RelayCommand PrevPageCommand { get; }
    public RelayCommand NextPageCommand { get; }
    public RelayCommand ToggleAdvancedSettingsCommand { get; }
    public RelayCommand ToggleDiagnosticsDrawerCommand { get; }
    public RelayCommand LaunchSpaceSnifferCommand { get; }
    public RelayCommand OpenFolderCommand { get; }
    public RelayCommand LaunchExternalToolCommand { get; }
    public RelayCommand RelaunchAsAdminCommand { get; }
    public RelayCommand OpenRecycleBinCommand { get; }
    public RelayCommand OpenAuditLogCommand { get; }
    public RelayCommand SaveAuditReportAsCommand { get; }
    public RelayCommand OpenLogFolderCommand { get; }
    public RelayCommand ShowSelectedTabCommand { get; }
    public RelayCommand SelectDriveCommand { get; }
    public RelayCommand ExportClientReportCommand { get; }
    public RelayCommand ViewReviewTabCommand { get; }
    public RelayCommand SetRetainedDuplicateCopyCommand { get; }
    public RelayCommand SaveBaselineSnapshotCommand { get; }
    public RelayCommand CompareWithBaselineCommand { get; }
    public RelayCommand SaveTechnicianProfileCommand { get; }
    public RelayCommand ResetTechnicianProfileCommand { get; }
    public RelayCommand OpenSelfCheckTabCommand { get; }
    public RelayCommand StartSelfCheckCommand { get; }
    public RelayCommand CancelSelfCheckCommand { get; }
    public RelayCommand ExportAiAcceptanceBundleCommand { get; }
    public RelayCommand OpenAcceptanceBundleFolderCommand { get; }

    public void RefreshSpaceSnifferAvailability()
    {
        string? exe = _spaceSnifferRunner.ResolveExecutablePath();
        IsSpaceSnifferAvailable = !string.IsNullOrEmpty(exe) && File.Exists(exe);
        SpaceSnifferAvailabilityText = IsSpaceSnifferAvailable
            ? $"SpaceSniffer 就绪: {exe}"
            : "未检测到外部 SpaceSniffer.exe（深度分析将由内置引擎独立完成）";
        LaunchSpaceSnifferCommand.RaiseCanExecuteChanged();
    }

    public void RefreshDrives()
    {
        string? prevRoot = SelectedDrive?.DriveRoot;
        string? prevVolId = SelectedDrive?.VolumeId;
        string sysDriveRoot = ProtectedPathCatalog.GetDriveRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows));

        Drives.Clear();
        foreach (DriveInfo di in DriveInfo.GetDrives())
        {
            if (di.DriveType is not (DriveType.Fixed or DriveType.Removable) || !di.IsReady)
            {
                continue;
            }

            try
            {
                string root = ProtectedPathCatalog.CanonicalizePath(di.RootDirectory.FullName);
                string letter = root.Length >= 1 ? root[..1].ToUpperInvariant() : "C";
                VolumeIdentity vol = _volumeProvider.GetVolumeIdentity(root);
                Drives.Add(new DriveOption
                {
                    DriveRoot = root,
                    DriveLetter = letter,
                    VolumeLabel = di.VolumeLabel,
                    DriveTypeName = di.DriveType == DriveType.Removable ? "可移动磁盘" : "本地磁盘",
                    TotalBytes = di.TotalSize,
                    FreeBytes = di.AvailableFreeSpace,
                    VolumeId = vol.CompositeId,
                    IsSystemDrive = string.Equals(root, sysDriveRoot, StringComparison.OrdinalIgnoreCase)
                });
            }
            catch { }
        }

        string? desired = !string.IsNullOrWhiteSpace(prevRoot) ? prevRoot : _initialDriveArg;
        DriveOption? matched = null;
        if (!string.IsNullOrWhiteSpace(desired))
        {
            string normDesired = desired.Trim().TrimEnd('\\', ':').ToUpperInvariant();
            matched = Drives.FirstOrDefault(d => string.Equals(d.DriveLetter, normDesired, StringComparison.OrdinalIgnoreCase));
        }

        DriveOption? next = matched
            ?? Drives.FirstOrDefault(d => d.IsSystemDrive)
            ?? Drives.FirstOrDefault();

        // Detect same-drive-letter volume swap (P0-01)
        if (!string.IsNullOrEmpty(prevVolId) && next != null &&
            string.Equals(prevRoot, next.DriveRoot, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(prevVolId, next.VolumeId, StringComparison.OrdinalIgnoreCase))
        {
            InvalidateCurrentReportAndSelection("检测到同盘符更换了移动磁盘，旧扫描结果和勾选已失效。");
        }

        _selectedDrive = next;
        foreach (DriveOption d in Drives)
        {
            d.IsSelected = ReferenceEquals(d, next);
        }
        OnPropertyChanged(nameof(SelectedDrive));
        OnPropertyChanged(nameof(IsSelectedDriveSystemDrive));
        if (next != null && !next.IsSystemDrive)
        {
            IncludeDism = false;
        }
        if (next != null && !HasReport && !IsBusy)
        {
            StatusMessage = $"当前目标：{next.DriveRoot}（{next.RoleBadge}）— 扫描为只读操作，不会删除任何文件。";
        }
        RaiseCommandStates();
    }

    public void LoadReportForTest(ScanReport report, ScanEnvironmentContext env)
    {
        _lastScanEnvironment = env;
        _lastScanReport = report;
        _hasActiveScanMismatch = false;
        PopulateFromScanReport(report);
        NotifyReportStateChanged();
    }

    public void InvalidateCurrentReportAndSelection(string reason)
    {
        _selectionStore.Invalidate(reason);
        _lastScanReport = null;
        _lastScanEnvironment = null;
        BumpSelectionRevision(invalidatePlan: true);
        _hasActiveScanMismatch = true;
        ClearAllResultCollections();
        SessionBannerText = reason;
        StatusMessage = reason;
        NotifyReportStateChanged();
    }

    private void BumpSelectionRevision(bool invalidatePlan)
    {
        Interlocked.Increment(ref _selectionRevision);
        if (invalidatePlan)
        {
            _lastReadOnlyPlan = null;
        }
    }

    public async Task StartScanAsync(ScanProfileKind profileKind = ScanProfileKind.Deep)
    {
        if (IsBusy || SelectedDrive == null)
        {
            return;
        }

        ArchiveCurrentAuditReportToHistory();
        // Risk 3: Invalidate stale report & selection immediately when starting a new scan
        InvalidateCurrentReportAndSelection($"正在准备重新扫描 {SelectedDrive.DriveRoot}，旧结果已失效。");
        long requestSeq = Interlocked.Increment(ref _activeScanRequestSeq);

        _operationCts?.Dispose();
        _operationCts = new CancellationTokenSource();
        CancellationToken ct = _operationCts.Token;

        IsBusy = true;
        IsProgressIndeterminate = true;
        ProgressPercent = 0;
        HasUnfinishedSpaceAnalysis = false;
        _hasActiveScanMismatch = false;

        ScanProfile profile = BuildEffectiveProfile(profileKind);
        string targetDriveRoot = SelectedDrive.DriveRoot;
        string? filter = string.IsNullOrWhiteSpace(SpaceSnifferFilter) ? null : SpaceSnifferFilter.Trim();
        StatusMessage = $"正在准备 {targetDriveRoot} ({profile.DisplayName})...";

        try
        {
            ScanEnvironmentContext env = await Task.Run(() =>
                ScanEnvironmentContextFactory.CreateForDrive(
                    targetDriveRoot: targetDriveRoot,
                    isElevated: IsElevated,
                    includeSpaceSniffer: profileKind == ScanProfileKind.Quick ? false : IncludeSpaceSniffer,
                    includeDuplicates: profileKind == ScanProfileKind.Quick ? false : IncludeDuplicates,
                    includeDeadFiles: profileKind == ScanProfileKind.Quick ? false : IncludeDeadFiles,
                    includeDism: profileKind == ScanProfileKind.Quick ? false : IncludeDism,
                    duplicateMinBytes: profile.DuplicateMinBytes,
                    deadFileMinAgeDays: DeadFileAgeDays,
                    spaceSnifferFilter: filter) with
                {
                    Profile = profile,
                    VolumeId = SelectedDrive.VolumeId,
                    AllowPersonalContentHashing = AllowPersonalContentHashing,
                    ExcludedPaths = _selectionStore.ExcludedPaths.ToArray()
                }, ct);

            var progress = new Progress<ScanProgressUpdate>(u =>
            {
                if (requestSeq != Volatile.Read(ref _activeScanRequestSeq)) return;
                IsProgressIndeterminate = false;
                ProgressPercent = u.Percent;
                StatusMessage = MapFriendlyStageStatus(u.Stage, u.Message);
            });

            ScanReport report = await Task.Run(() => _scanCoordinator.ScanAsync(env, progress, ct), ct);

            // Prevent late task from overwriting newer scan or switched drive (P0-01)
            if (requestSeq != Volatile.Read(ref _activeScanRequestSeq) ||
                SelectedDrive == null ||
                !string.Equals(SelectedDrive.DriveRoot, report.TargetDriveRoot, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            _lastScanEnvironment = env;
            _lastScanReport = report;
            _lastReadOnlyPlan = null;
            PopulateFromScanReport(report);

            IsProgressIndeterminate = false;
            ProgressPercent = 100;
            int recCount = _allRecommendedRows.Count;
            int maintCount = _allReviewRows.Count(r => r.Item.SpecialHandler != SpecialHandlerKind.None);
            int otherReviewCount = _allReviewRows.Count - maintCount;
            StatusMessage = profileKind == ScanProfileKind.Quick && recCount == 0 && maintCount > 0
                ? $"快速扫描完成 ({report.TargetDriveRoot})：推荐清理 0 项 · 独立维护 {maintCount} 项（未做全盘分析，点击「深度分析」可查找大文件与小文件堆积）。"
                : $"扫描完成 ({report.TargetDriveRoot} · {profile.DisplayName})：推荐清理 {recCount} 项 · 维护 {maintCount} 项 · 需核实 {otherReviewCount} 项 · 小文件堆积 {report.SmallFileClusters?.Count ?? 0} 组。";
            EmptyRecommendedMessage = recCount == 0
                ? (maintCount > 0
                    ? $"推荐清理 0 项；发现 {maintCount} 项独立系统维护（如回收站/还原点，不算垃圾）" +
                      (profileKind == ScanProfileKind.Quick ? "。当前为快速扫描，未遍历全盘。" : "。")
                    : "未发现可自动推荐清理的已知缓存项。")
                : string.Empty;
            OnPropertyChanged(nameof(HasNoRecommendedRows));
            NotifyReportStateChanged();
        }
        catch (OperationCanceledException)
        {
            InvalidateCurrentReportAndSelection("扫描已取消，目标盘已解锁，可重新选择盘符。");
            IsProgressIndeterminate = false;
            ProgressPercent = 0;
        }
        catch (Exception ex)
        {
            InvalidateCurrentReportAndSelection($"扫描失败，旧结果已清除：{ex.Message}");
            IsProgressIndeterminate = false;
            ProgressPercent = 0;
            NotifyErrorCallback?.Invoke("扫描错误", ex.Message);
        }
        finally
        {
            IsBusy = false;
            IsProgressIndeterminate = false;
            RaiseCommandStates();
        }
    }

    public async Task RetrySpaceAnalysisOnlyAsync()
    {
        if (IsBusy || _lastScanReport == null || _lastScanEnvironment == null) return;

        _operationCts?.Dispose();
        _operationCts = new CancellationTokenSource();
        IsBusy = true;
        IsProgressIndeterminate = true;
        StatusMessage = "正在单独重试空间分布分析...";

        try
        {
            ScanReport updated = await Task.Run(() =>
                _scanCoordinator.RetrySpaceSnifferOnlyAsync(_lastScanReport, _lastScanEnvironment, null, _operationCts.Token));
            _lastScanReport = updated;
            PopulateFromScanReport(updated);
            StatusMessage = "空间分布分析重试结束。";
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "已取消空间分析重试（现有内置扫描结果已保留）。";
        }
        catch (Exception ex)
        {
            NotifyErrorCallback?.Invoke("重试失败", ex.Message);
        }
        finally
        {
            IsBusy = false;
            IsProgressIndeterminate = false;
            RaiseCommandStates();
        }
    }

    private ScanProfile BuildEffectiveProfile(ScanProfileKind kind)
    {
        ScanProfile baseProfile = ScanProfile.FromKind(kind);
        if (kind == ScanProfileKind.Quick) return baseProfile;
        return baseProfile with
        {
            LargeFileMinBytes = Math.Max(ScanProfile.MinAdjustableLargeFileBytes, LargeFileThresholdMiB * 1024L * 1024L),
            DuplicateMinBytes = Math.Max(64L * 1024L, DuplicateMinKiB * 1024L)
        };
    }

    private void PopulateFromScanReport(ScanReport report)
    {
        _suppressSelectionRecalc = true;
        try
        {
            ClearAllResultCollections();

            ScanSessionInfo session = report.Session ?? new ScanSessionInfo(
                Guid.NewGuid().ToString("N"), 1,
                _volumeProvider.GetVolumeIdentity(report.TargetDriveRoot),
                report.TargetDriveRoot, "Deep", 1, "2.0", report.TimestampUtc, report.IsElevated);

            var allCandidates = report.CleanupCandidates
                .Concat(report.LargeSuspiciousItems)
                .Concat(report.UnknownPlugins)
                .ToArray();

            _selectionStore.BindSession(session, allCandidates, report.DuplicateGroups);
            BumpSelectionRevision(invalidatePlan: true);

            foreach (ScanCandidateItem item in report.CleanupCandidates)
            {
                bool selected = _selectionStore.IsSelected(item);
                bool excluded = _selectionStore.IsExcluded(item.TargetPath);
                bool retained = _selectionStore.IsRetainedCandidate(item);
                var row = new CandidateRowViewModel(item, OnCandidateSelectionRequested, selected, excluded, retained);
                CleanupCandidates.Add(row);

                if (item.Tier == RiskTier.L1_SafeCleanup && !item.RequiresExplicitSelection)
                    _allRecommendedRows.Add(row);
                else
                    _allReviewRows.Add(row);
            }

            foreach (ScanCandidateItem item in report.LargeSuspiciousItems)
            {
                var row = new CandidateRowViewModel(item, OnCandidateSelectionRequested,
                    _selectionStore.IsSelected(item), _selectionStore.IsExcluded(item.TargetPath),
                    _selectionStore.IsRetainedCandidate(item));
                LargeSuspiciousItems.Add(row);
                _allLargeAndIndexedCandidates.Add(row);
            }

            foreach (ScanCandidateItem item in report.UnknownPlugins)
            {
                var row = new CandidateRowViewModel(item, OnCandidateSelectionRequested,
                    _selectionStore.IsSelected(item), _selectionStore.IsExcluded(item.TargetPath),
                    _selectionStore.IsRetainedCandidate(item));
                UnknownPlugins.Add(row);
                _allReviewRows.Add(row);
            }

            foreach (IndexedVolumeEntry idx in (report.IndexedEntries ?? []).OrderByDescending(e => e.LogicalBytes))
            {
                _allIndexedEntryRows.Add(new IndexedEntryRow(idx));
            }

            foreach (SpaceSnifferEntry entry in report.SpaceSnifferEntries.OrderByDescending(e => e.DiskSizeBytes))
            {
                var row = new SpaceSnifferEntryRow(entry);
                _allSpaceSnifferRows.Add(row);
                SpaceSnifferEntries.Add(row);
            }

            foreach (SmallFileCluster cluster in report.SmallFileClusters ?? [])
            {
                SmallFileClusters.Add(cluster);
            }

            foreach (DuplicateDirectoryGroup dupDir in report.DuplicateDirectories ?? [])
            {
                DuplicateDirectories.Add(dupDir);
            }

            foreach (AppSpaceBreakdown bd in report.AppBreakdowns ?? [])
            {
                AppBreakdowns.Add(bd);
            }

            foreach (DuplicateGroup grp in report.DuplicateGroups)
            {
                string shortHash = grp.Sha256[..Math.Min(12, grp.Sha256.Length)];
                for (int i = 0; i < grp.Files.Count; i++)
                {
                    DuplicateFileEntry file = grp.Files[i];
                    bool isPrimary = _selectionStore.IsRetainedPath(file.FullPath)
                        ? string.Equals(ProtectedPathCatalog.CanonicalizePath(_selectionStore.GetRetainedPathForGroup(grp.Sha256) ?? string.Empty),
                            ProtectedPathCatalog.CanonicalizePath(file.FullPath), StringComparison.OrdinalIgnoreCase)
                        : i == 0;
                    string? nonDeletableReason = EvaluateDuplicateNonDeletableReason(file, grp.FileSizeBytes, report.InstalledSoftware);
                    var dupRow = new DuplicateRowViewModel(
                        shortHash, grp.Sha256, grp.FileSizeBytes, grp.WastedBytes, file, isPrimary,
                        OnEntitySelectionRequestedByPath,
                        nonDeletableReason);
                    dupRow.IsHardLinkAliasOfRetained = _selectionStore.IsHardLinkAliasOfRetained(file.FullPath);
                    _allDuplicateRows.Add(dupRow);
                    DuplicateEntries.Add(dupRow);
                }
            }

            foreach (DeadFileCandidate dead in report.DeadFileCandidates)
            {
                var deadRow = new DeadFileRowViewModel(dead, OnEntitySelectionRequestedByPath);
                _allDeadFileRows.Add(deadRow);
                DeadFileEntries.Add(deadRow);
            }

            foreach (StageStatusInfo stage in report.StageStatuses ?? [])
            {
                StageStatuses.Add(stage);
            }

            // P1-07: Include EmptyResult alongside TimedOut/Failed/PartialCompleted so user sees unfinished/empty external view honestly
            HasUnfinishedSpaceAnalysis = (report.StageStatuses ?? []).Any(s =>
                s.StageId == "SpaceSniffer" && s.State is ScanStageState.TimedOut or ScanStageState.Failed or ScanStageState.PartialCompleted or ScanStageState.EmptyResult);

            foreach (InstalledSoftwareEntry app in report.InstalledSoftware.OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase))
            {
                InstalledSoftware.Add(app);
            }

            foreach (string path in report.ProtectedPathsSummary)
            {
                ProtectedPathsSummary.Add(path);
            }

            foreach (ExternalToolInfo tool in report.ExternalTools)
            {
                ExternalTools.Add(new ExternalToolRowViewModel(tool));
            }

            RefreshExclusionsObservable();
            BuildTopRankings(report);

            SessionBannerText = $"{report.TargetDriveRoot} · {session.ProfileName} · 扫描时间 {report.TimestampUtc.ToLocalTime():HH:mm:ss}" +
                                (report.SpaceAccounting != null
                                    ? $" · 已覆盖 {report.SpaceAccounting.CoveragePercent:F1}%（未解释 {AuditReportWriter.FormatBytes(report.SpaceAccounting.UnexplainedBytes)}）"
                                    : string.Empty);

            if (report.SpaceAccounting != null)
            {
                var sa = report.SpaceAccounting;
                SpaceCoverageSummaryText = sa.HasAccountingConflict
                    ? sa.ConflictNote ?? "存在统计冲突"
                    : $"已解释唯一分配 {AuditReportWriter.FormatBytes(sa.ExplainedUniqueAllocatedBytes)} · 稀疏节省 {AuditReportWriter.FormatBytes(sa.SparseSavingsBytes)} · 硬链接去重 {AuditReportWriter.FormatBytes(sa.HardLinkDeduplicatedBytes)} · 跳过区域 {sa.SkippedRegionCount} 处";
            }
            else
            {
                SpaceCoverageSummaryText = string.Empty;
            }

            SpaceSnifferSummaryText = report.SpaceSnifferSummary != null
                ? $"外部空间分布: 合计 {AuditReportWriter.FormatBytes(report.SpaceSnifferSummary.TotalSizeBytes)} | 目录 {report.SpaceSnifferSummary.FolderCount:N0} | 文件 {report.SpaceSnifferSummary.FileCount:N0}"
                : report.SpaceSnifferFallbackUsed
                    ? "空间分布未完成（内置索引结果仍可正常查看，点击「仅重试空间分析」）。"
                    : "当前未启用外部空间分布导出（使用内置引擎独立分析）。";

            BuildDismSummary(report);

            WarningsText = report.Warnings.Count > 0
                ? string.Join(Environment.NewLine, report.Warnings.Select(w => $"• {w}"))
                : "无警告。";

            _currentPage = 1;
            ApplyFiltersAndPagination();
        }
        finally
        {
            _suppressSelectionRecalc = false;
            SyncAllViewsAndRecalculate();
        }
    }

    private void BuildTopRankings(ScanReport report)
    {
        ImmediateRanking.Clear();
        ReviewLargestRanking.Clear();
        GrowthOrSmallFileRanking.Clear();

        foreach (ScanCandidateItem item in report.CleanupCandidates
                     .Where(c => c.IsDeletable && c.Tier == RiskTier.L1_SafeCleanup && !c.RequiresExplicitSelection)
                     .OrderByDescending(c => c.EstimatedBytes)
                     .Take(5))
        {
            ImmediateRanking.Add(new RankingItemViewModel
            {
                Title = item.DisplayName,
                Subtitle = item.OwnerApp ?? item.Category,
                ValueText = AuditReportWriter.FormatBytes(item.EstimatedBytes),
                Badge = "推荐核对"
            });
        }

        foreach (ScanCandidateItem item in report.LargeSuspiciousItems
                     .OrderByDescending(c => c.EstimatedBytes)
                     .Take(5))
        {
            ReviewLargestRanking.Add(new RankingItemViewModel
            {
                Title = item.DisplayName,
                Subtitle = item.OwnerApp ?? "来源未确认",
                ValueText = AuditReportWriter.FormatBytes(item.EstimatedBytes),
                Badge = item.IsDeletable ? "需核实" : "仅查看"
            });
        }

        if (report.SnapshotDiff is { IsComparable: true, Entries.Count: > 0 })
        {
            foreach (SnapshotDiffEntry d in report.SnapshotDiff.Entries
                         .Where(e => e.DeltaBytes > 0)
                         .OrderByDescending(e => e.DeltaBytes)
                         .Take(5))
            {
                GrowthOrSmallFileRanking.Add(new RankingItemViewModel
                {
                    Title = Path.GetFileName(d.Path),
                    Subtitle = d.OwnerApp,
                    ValueText = $"+{AuditReportWriter.FormatBytes(d.DeltaBytes)}",
                    Badge = "近期增长"
                });
            }
        }
        else
        {
            foreach (SmallFileCluster cluster in (report.SmallFileClusters ?? []).Take(5))
            {
                GrowthOrSmallFileRanking.Add(new RankingItemViewModel
                {
                    Title = cluster.DisplayName,
                    Subtitle = cluster.OwnerApp,
                    ValueText = AuditReportWriter.FormatBytes(cluster.LogicalBytes),
                    Badge = "小文件堆积"
                });
            }
        }
    }

    private void BuildDismSummary(ScanReport report)
    {
        if (report.DismStatus == null)
        {
            DismSummaryText = "本次扫描未启用系统组件存储检查。";
            DismRawOutput = string.Empty;
        }
        else if (!report.DismStatus.SupportedOnTargetDrive)
        {
            DismSummaryText = $"目标盘 {report.TargetDriveRoot} 不是系统盘，已跳过组件分析。";
            DismRawOutput = report.DismStatus.RawOutput;
        }
        else if (report.DismStatus.ElevationRequired)
        {
            DismSummaryText = "需要管理员权限才能运行组件存储分析。";
            DismRawOutput = report.DismStatus.RawOutput;
        }
        else if (report.DismStatus.Succeeded)
        {
            string rec = report.DismStatus.CleanupRecommended ? "建议安全维护" : "暂无需处理";
            DismSummaryText = $"实际大小: {FormatNullableBytes(report.DismStatus.ActualSizeBytes)} | 备份与禁用功能: {FormatNullableBytes(report.DismStatus.BackupsAndDisabledFeaturesBytes)} | 状态: {rec}";
            DismRawOutput = report.DismStatus.RawOutput;
        }
        else
        {
            DismSummaryText = "组件分析未返回有效结果。";
            DismRawOutput = report.DismStatus.RawOutput;
        }
    }

    private bool OnCandidateSelectionRequested(CandidateRowViewModel row, bool selected)
    {
        if (_suppressSelectionRecalc) return true;
        if (_isBuildingPlan)
        {
            StatusMessage = "正在核对计划，请先取消核对或等待完成后再修改勾选。";
            return false;
        }
        bool ok = _selectionStore.TrySetSelected(row.Item, selected, out string? reason);
        if (ok)
        {
            BumpSelectionRevision(invalidatePlan: true);
        }
        else if (reason != null)
        {
            StatusMessage = reason switch
            {
                "RetainedDuplicateCopy" or "MustRetainAtLeastOneCopy" => "重复组至少必须保留一份可用副本，无法全部勾选。",
                "ExcludedByUser" => "该项在排除列表中，请先撤销排除。",
                "HardLinkAlias" => "该项是硬链接别名，不计为独立副本。",
                _ => "该项为只读或受保护项，无法勾选。"
            };
        }

        SyncAllViewsAndRecalculate();
        return ok;
    }

    private bool OnEntitySelectionRequestedByPath(string path, bool selected)
    {
        if (_suppressSelectionRecalc) return true;
        if (_isBuildingPlan)
        {
            StatusMessage = "正在核对计划，请先取消核对或等待完成后再修改勾选。";
            return false;
        }
        bool ok = _selectionStore.TrySetEntitySelectedByPath(path, selected, out string? reason);
        if (ok)
        {
            BumpSelectionRevision(invalidatePlan: true);
        }
        else if (reason != null)
        {
            StatusMessage = reason switch
            {
                "RetainedDuplicateCopy" or "MustRetainAtLeastOneCopy" => "重复组至少必须保留一份可用副本。",
                "HardLinkAlias" => "该项与保留副本指向同一物理文件（硬链接别名），不可清理。",
                "ExcludedByUser" => "该项已被排除。",
                _ => "无法选中此项。"
            };
        }

        SyncAllViewsAndRecalculate();
        return ok;
    }

    private string? EvaluateDuplicateNonDeletableReason(
        DuplicateFileEntry file,
        long fileSizeBytes,
        IReadOnlyList<InstalledSoftwareEntry> installedApps)
    {
        if (file.IsInProtectedPersonalPath)
        {
            return "个人目录受保护";
        }

        if (ReadOnlyAssetPolicy.IsProtectedReadOnlyAssetFile(file.FullPath, fileSizeBytes))
        {
            return "只读资产（仅查看）";
        }

        ScanEnvironmentContext? env = GetEffectiveScanEnvironment();
        if (env != null)
        {
            if (ProtectedPathCatalog.IsPersonalPath(file.FullPath, env))
            {
                return "个人目录受保护";
            }

            PathGuardResult guard = _pathGuard.EvaluateTarget(
                new PathGuardRequest(file.FullPath, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
                installedApps,
                env);
            if (guard.Decision != PathGuardDecision.Allowed)
            {
                return "安全护栏受保护（仅查看）";
            }
        }

        return null;
    }

    private void SyncAllViewsAndRecalculate()
    {
        if (_suppressSelectionRecalc) return;
        _suppressSelectionRecalc = true;
        try
        {
            foreach (CandidateRowViewModel row in CleanupCandidates.Concat(LargeSuspiciousItems).Concat(UnknownPlugins))
            {
                row.IsExcluded = _selectionStore.IsExcluded(row.Item.TargetPath);
                row.IsRetainedDuplicateCopy = _selectionStore.IsRetainedCandidate(row.Item);
                row.SetSelectedDirect(_selectionStore.IsSelected(row.Item));
            }

            foreach (DuplicateRowViewModel dup in _allDuplicateRows)
            {
                string? groupRetained = _selectionStore.GetRetainedPathForGroup(dup.FullSha256);
                string normPath = ProtectedPathCatalog.CanonicalizePath(dup.Entry.FullPath);
                bool isRetained = !string.IsNullOrEmpty(groupRetained) &&
                                  string.Equals(ProtectedPathCatalog.CanonicalizePath(groupRetained), normPath, StringComparison.OrdinalIgnoreCase);
                dup.SetRetained(isRetained);
                dup.IsHardLinkAliasOfRetained = _selectionStore.IsHardLinkAliasOfRetained(dup.Entry.FullPath);
                dup.IsExcluded = _selectionStore.IsExcluded(dup.Entry.FullPath);
                dup.SetSelectedWithoutSync(_selectionStore.IsSelectedByPath(dup.Entry.FullPath));
            }

            foreach (DeadFileRowViewModel dead in _allDeadFileRows)
            {
                dead.IsExcluded = _selectionStore.IsExcluded(dead.Candidate.FullPath);
                dead.IsRetainedDuplicateCopy = _selectionStore.IsRetainedPath(dead.Candidate.FullPath);
                dead.SetSelectedWithoutSync(_selectionStore.IsSelectedByPath(dead.Candidate.FullPath));
            }

            SelectedRows.Clear();
            var allItems = GetAllKnownCandidateRows();
            var seenEntities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (CandidateRowViewModel row in allItems)
            {
                if (!row.IsSelected) continue;
                string key = _selectionStore.GetEntityKey(row.Item);
                if (seenEntities.Add(key))
                {
                    SelectedRows.Add(row);
                }
            }
        }
        finally
        {
            _suppressSelectionRecalc = false;
        }

        RecalculateSelectedSummary();
        RaiseCommandStates();
    }

    private void RecalculateSelectedSummary()
    {
        IReadOnlyList<ScanCandidateItem> uniqueSelected = GetUniqueSelectedCandidates();
        long uniqueBytes = _selectionStore.ComputeSummary(GetAllKnownCandidateItems()).UniqueLogicalBytes;
        int confirmCount = uniqueSelected.Count(c => c.RequiresExplicitSelection || c.SpecialHandler != SpecialHandlerKind.None);

        if (_lastReadOnlyPlan != null &&
            _lastReadOnlyPlan.IsValid &&
            _lastReadOnlyPlan.SelectionRevision == Volatile.Read(ref _selectionRevision))
        {
            SelectedSummaryText =
                $"{SelectedDrive?.DriveLetter ?? "-"}: 已选 {uniqueSelected.Count} 项（已核对唯一量 {AuditReportWriter.FormatBytes(_lastReadOnlyPlan.RawSelectedUniqueBytes)}）· 待确认 {_lastReadOnlyPlan.PendingConfirmationCount} · 拟移入回收站 {AuditReportWriter.FormatBytes(_lastReadOnlyPlan.PlannedRecycleBytes)} · 预计立即释放 {AuditReportWriter.FormatBytes(_lastReadOnlyPlan.PlannedImmediateReleaseBytes)}";
        }
        else
        {
            SelectedSummaryText =
                $"{SelectedDrive?.DriveLetter ?? "-"}: 已选 {uniqueSelected.Count} 项（待去重估算 {AuditReportWriter.FormatBytes(uniqueBytes)}）· 待确认 {confirmCount} · 核对后确定拟回收与立即释放量";
        }

        int visibleSelected = RecommendedRows.Concat(ReviewRows).Count(r => r.IsSelected);
        int hidden = Math.Max(0, uniqueSelected.Count - visibleSelected);
        HiddenSelectedHint = !string.IsNullOrWhiteSpace(SearchQuery) && hidden > 0
            ? $"（筛选外隐藏 {hidden} 项已选）"
            : string.Empty;

        OnPropertyChanged(nameof(HasAnySelected));
        OnPropertyChanged(nameof(CanSubmitPlan));
        OnPropertyChanged(nameof(SelectedTabHeader));
    }

    public void SelectRecommendedOnly()
    {
        if (_isBuildingPlan)
        {
            StatusMessage = "正在核对计划，请先取消核对或等待完成后再修改勾选。";
            return;
        }
        _selectionStore.SelectRecommendedOnly(GetAllKnownCandidateItems());
        BumpSelectionRevision(invalidatePlan: true);
        SyncAllViewsAndRecalculate();
        StatusMessage = "已切换为「仅选推荐」（已移除旧的手动/需确认勾选）。";
    }

    public void AppendRecommended()
    {
        if (_isBuildingPlan)
        {
            StatusMessage = "正在核对计划，请先取消核对或等待完成后再修改勾选。";
            return;
        }
        _selectionStore.AppendRecommended(GetAllKnownCandidateItems());
        BumpSelectionRevision(invalidatePlan: true);
        SyncAllViewsAndRecalculate();
        StatusMessage = "已追加推荐项。";
    }

    public void SelectAllL1Safe() => SelectRecommendedOnly();

    public void DeselectAll()
    {
        if (_isBuildingPlan)
        {
            StatusMessage = "正在核对计划，请先取消核对或等待完成后再修改勾选。";
            return;
        }
        _selectionStore.DeselectAll();
        BumpSelectionRevision(invalidatePlan: true);
        SyncAllViewsAndRecalculate();
        StatusMessage = "已全局取消所有勾选。";
    }

    public void ExcludePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        _selectionStore.AddExclusion(path);
        // B02: Exclusion change invalidates any cached read-only plan immediately
        BumpSelectionRevision(invalidatePlan: true);
        if (_lastScanEnvironment != null)
        {
            _lastScanEnvironment = _lastScanEnvironment with { ExcludedPaths = _selectionStore.ExcludedPaths.ToArray() };
        }
        RefreshExclusionsObservable();
        SyncAllViewsAndRecalculate();
        StatusMessage = $"已排除路径：{path}（旧核对计划已失效）";
    }

    public void ExcludeParentDirectory(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        string? parent = Path.GetDirectoryName(ProtectedPathCatalog.CanonicalizePath(path));
        if (!string.IsNullOrEmpty(parent))
        {
            ExcludePath(parent);
        }
    }

    public void RemoveExclusion(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        _selectionStore.RemoveExclusion(path);
        BumpSelectionRevision(invalidatePlan: true);
        if (_lastScanEnvironment != null)
        {
            _lastScanEnvironment = _lastScanEnvironment with { ExcludedPaths = _selectionStore.ExcludedPaths.ToArray() };
        }
        RefreshExclusionsObservable();
        SyncAllViewsAndRecalculate();
        StatusMessage = $"已撤销排除：{path}（请重新核对计划）";
    }

    private ScanEnvironmentContext? GetEffectiveScanEnvironment()
    {
        if (_lastScanEnvironment == null) return null;
        return _lastScanEnvironment with
        {
            ExcludedPaths = _selectionStore.ExcludedPaths.ToArray()
        };
    }

    private void RefreshExclusionsObservable()
    {
        ExcludedPathsList.Clear();
        foreach (string ex in _selectionStore.ExcludedPaths.OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
        {
            ExcludedPathsList.Add(ex);
        }
    }

    private void ApplyFiltersAndPagination()
    {
        string q = SearchQuery?.Trim() ?? string.Empty;
        bool Matches(string text) => string.IsNullOrEmpty(q) || text.Contains(q, StringComparison.OrdinalIgnoreCase);

        RecommendedRows.Clear();
        foreach (CandidateRowViewModel r in _allRecommendedRows)
        {
            if (Matches(r.Item.DisplayName) || Matches(r.Item.TargetPath) || Matches(r.OwnerLabel))
                RecommendedRows.Add(r);
        }

        ReviewRows.Clear();
        foreach (CandidateRowViewModel r in _allReviewRows)
        {
            if (Matches(r.Item.DisplayName) || Matches(r.Item.TargetPath) || Matches(r.OwnerLabel))
                ReviewRows.Add(r);
        }

        var filteredIdx = _allIndexedEntryRows
            .Where(r => Matches(r.Entry.Name) || Matches(r.Entry.CanonicalPath) || Matches(r.Entry.OwnerApp ?? string.Empty))
            .ToList();

        _totalPages = Math.Max(1, (int)Math.Ceiling(filteredIdx.Count / (double)PageSize));
        _currentPage = Math.Clamp(_currentPage, 1, _totalPages);
        int start = (_currentPage - 1) * PageSize;

        PagedIndexedEntries.Clear();
        foreach (IndexedEntryRow row in filteredIdx.Skip(start).Take(PageSize))
        {
            PagedIndexedEntries.Add(row);
        }

        DuplicateEntries.Clear();
        foreach (DuplicateRowViewModel row in _allDuplicateRows)
        {
            if (Matches(row.Entry.FullPath) || Matches(row.GroupHashShort))
                DuplicateEntries.Add(row);
        }

        DeadFileEntries.Clear();
        foreach (DeadFileRowViewModel row in _allDeadFileRows)
        {
            if (Matches(row.Candidate.FullPath) || Matches(row.Candidate.Reason))
                DeadFileEntries.Add(row);
        }

        SpaceSnifferEntries.Clear();
        foreach (SpaceSnifferEntryRow row in _allSpaceSnifferRows)
        {
            if (Matches(row.Entry.Path))
                SpaceSnifferEntries.Add(row);
        }

        PagingSummaryText = filteredIdx.Count == 0
            ? "共 0 项"
            : $"第 {start + 1}-{Math.Min(start + PageSize, filteredIdx.Count)} / 共 {filteredIdx.Count:N0} 项（第 {_currentPage}/{_totalPages} 页）";

        PrevPageCommand.RaiseCanExecuteChanged();
        NextPageCommand.RaiseCanExecuteChanged();
        RecalculateSelectedSummary();
    }

    private void ChangePage(int delta)
    {
        _currentPage = Math.Clamp(_currentPage + delta, 1, _totalPages);
        ApplyFiltersAndPagination();
    }

    public async Task OpenReadOnlyPlanReviewAsync()
    {
        ScanEnvironmentContext? effectiveEnv = GetEffectiveScanEnvironment();
        if (!CanSubmitPlan || _isBuildingPlan || effectiveEnv == null || _lastScanReport == null || SelectedDrive == null)
        {
            return;
        }

        long capturedRev = Volatile.Read(ref _selectionRevision);
        ScanCandidateItem[] snapshotSelected = GetUniqueSelectedCandidates().ToArray();
        IReadOnlyDictionary<string, string> snapshotRetained = _selectionStore.GetRetainedCopyMap();
        string capturedDriveRoot = SelectedDrive.DriveRoot;
        string capturedVolumeId = SelectedDrive.VolumeId;
        ScanReport capturedReport = _lastScanReport;

        _operationCts?.Dispose();
        _operationCts = new CancellationTokenSource();
        CancellationToken ct = _operationCts.Token;

        _isBuildingPlan = true;
        IsBusy = true;
        IsProgressIndeterminate = true;
        StatusMessage = "正在核对并冻结执行计划...";

        CleanupPlan plan;
        try
        {
            plan = await Task.Run(() => _planBuilder.BuildPlan(
                env: effectiveEnv,
                selectedItems: snapshotSelected,
                installedApps: capturedReport.InstalledSoftware,
                l1DeletionMode: DeletionMode.MoveToRecycleBin,
                l2DeletionMode: DeletionMode.MoveToRecycleBin,
                explicitHighRiskConfirmed: false,
                session: capturedReport.Session,
                activeTargetDriveRoot: capturedDriveRoot,
                activeVolumeId: capturedVolumeId,
                duplicateGroups: capturedReport.DuplicateGroups,
                cancellationToken: ct,
                retainedCopyOverrides: snapshotRetained,
                selectionRevision: capturedRev), ct);
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "已取消计划核对。";
            return;
        }
        catch (Exception ex)
        {
            StatusMessage = $"核对计划失败：{ex.Message}";
            NotifyErrorCallback?.Invoke("核对计划失败", ex.Message);
            return;
        }
        finally
        {
            _isBuildingPlan = false;
            IsBusy = false;
            IsProgressIndeterminate = false;
            RaiseCommandStates();
        }

        // Discard stale plan if selection/exclusion/drive/report changed during async build
        if (Volatile.Read(ref _selectionRevision) != capturedRev ||
            !ReferenceEquals(_lastScanReport, capturedReport) ||
            SelectedDrive == null ||
            !string.Equals(SelectedDrive.DriveRoot, capturedDriveRoot, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(SelectedDrive.VolumeId, capturedVolumeId, StringComparison.OrdinalIgnoreCase))
        {
            _lastReadOnlyPlan = null;
            StatusMessage = "选择已改变，请重新核对。";
            return;
        }

        _lastReadOnlyPlan = plan;
        RecalculateSelectedSummary();

        if (!plan.IsValid)
        {
            NotifyErrorCallback?.Invoke("计划已被安全拦截", plan.RejectionMessage ?? "无法生成有效清理计划。");
            StatusMessage = plan.RejectionMessage ?? "计划无效。";
            return;
        }

        // P1-05: Strict read-only preview model built strictly from the frozen snapshot matching plan.Items!
        var reviewModel = new ConfirmationDialogModel
        {
            TargetDriveRoot = plan.TargetDriveRoot,
            VolumeLabel = SelectedDrive.VolumeLabel,
            ScanTimestampUtc = capturedReport.TimestampUtc,
            SelectedCount = snapshotSelected.Length,
            EstimatedReclaimBytes = plan.ExecutableUniqueBytes,
            HighRiskItems = snapshotSelected.Where(c => c.RequiresExplicitSelection || c.SpecialHandler != SpecialHandlerKind.None).ToArray(),
            ElevationRequiredItems = snapshotSelected.Where(c => c.RequiresElevation).ToArray(),
            IsProcessElevated = IsElevated,
            IsReadOnlyReview = true,
            IsReadOnlyDiagnosticBuild = IsReadOnlyDiagnosticBuild,
            IsDryRun = true,
            Plan = plan,
            PreviewPolicyPlan = CreatePolicyPreviewCallback(plan, snapshotSelected),
            L1DeletionMode = DeletionMode.MoveToRecycleBin,
            L2DeletionMode = DeletionMode.MoveToRecycleBin
        };

        ConfirmationDialogModel? res = ConfirmCleanupCallback?.Invoke(reviewModel);
        if (res?.ProceedsToExecution == true && !IsReadOnlyDiagnosticBuild)
        {
            // B01: Pass the exact reviewed frozen plan + selection snapshot + revision forward!
            await ExecuteAfterConfirmationAsync(plan, snapshotSelected, snapshotRetained, capturedRev);
        }
        else if (res?.ProceedsToExecution == true && IsReadOnlyDiagnosticBuild)
        {
            StatusMessage = "当前为只读诊断候选版，已阻断实际执行（仅支持只读核对与导出报告）。";
        }
        else
        {
            StatusMessage = $"只读核对完成：可执行 {AuditReportWriter.FormatBytes(plan.ExecutableUniqueBytes)}，待确认 {plan.PendingConfirmationCount} 项，拦截 {plan.BlockedCount} 项。";
        }
    }

    public async Task ExecuteAfterConfirmationAsync(
        CleanupPlan? reviewedFrozenPlan = null,
        IReadOnlyList<ScanCandidateItem>? reviewedSelectedSnapshot = null,
        IReadOnlyDictionary<string, string>? reviewedRetainedSnapshot = null,
        long? reviewedSelectionRevision = null)
    {
        ScanEnvironmentContext? effectiveEnv = GetEffectiveScanEnvironment();
        if (IsReadOnlyDiagnosticBuild)
        {
            StatusMessage = "当前为只读诊断候选版，已硬性阻断实际清理与系统维护操作。";
            NotifyInfoCallback?.Invoke("只读诊断版", StatusMessage);
            return;
        }
        if (!CanSubmitPlan || _isBuildingPlan || effectiveEnv == null || _lastScanReport == null || SelectedDrive == null)
        {
            return;
        }

        long currentRev = Volatile.Read(ref _selectionRevision);
        if (reviewedFrozenPlan != null)
        {
            if ((reviewedSelectionRevision.HasValue && reviewedSelectionRevision.Value != currentRev) ||
                reviewedFrozenPlan.SelectionRevision != currentRev)
            {
                _lastReadOnlyPlan = null;
                StatusMessage = "选择已改变，请重新核对。";
                return;
            }
        }

        IReadOnlyList<ScanCandidateItem> boundSelected;
        IReadOnlyDictionary<string, string> boundRetained;
        CleanupPlan frozenBasePlan;
        long boundRev;
        ScanReport capturedReport = _lastScanReport;
        string capturedDriveRoot = SelectedDrive.DriveRoot;
        string capturedVolumeId = SelectedDrive.VolumeId;

        if (reviewedFrozenPlan != null)
        {
            boundSelected = reviewedSelectedSnapshot ?? GetUniqueSelectedCandidates().ToArray();
            boundRetained = reviewedRetainedSnapshot ?? _selectionStore.GetRetainedCopyMap();
            frozenBasePlan = reviewedFrozenPlan;
            boundRev = reviewedSelectionRevision ?? reviewedFrozenPlan.SelectionRevision;

            var planItemIds = frozenBasePlan.Items.Select(i => i.ItemId).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var selectedIds = boundSelected.Select(i => i.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (boundSelected.Count != frozenBasePlan.Items.Count || !planItemIds.SetEquals(selectedIds))
            {
                _lastReadOnlyPlan = null;
                StatusMessage = "选择已改变，请重新核对。";
                return;
            }
        }
        else
        {
            boundRev = currentRev;
            boundSelected = GetUniqueSelectedCandidates().ToArray();
            boundRetained = _selectionStore.GetRetainedCopyMap();

            _operationCts?.Dispose();
            _operationCts = new CancellationTokenSource();
            CancellationToken buildCt = _operationCts.Token;

            _isBuildingPlan = true;
            IsBusy = true;
            IsProgressIndeterminate = true;
            StatusMessage = "正在核对并冻结执行计划...";

            try
            {
                frozenBasePlan = await Task.Run(() => _planBuilder.BuildPlan(
                    env: effectiveEnv,
                    selectedItems: boundSelected,
                    installedApps: capturedReport.InstalledSoftware,
                    l1DeletionMode: DeletionMode.MoveToRecycleBin,
                    l2DeletionMode: DeletionMode.MoveToRecycleBin,
                    explicitHighRiskConfirmed: false,
                    session: capturedReport.Session,
                    activeTargetDriveRoot: capturedDriveRoot,
                    activeVolumeId: capturedVolumeId,
                    duplicateGroups: capturedReport.DuplicateGroups,
                    cancellationToken: buildCt,
                    retainedCopyOverrides: boundRetained,
                    selectionRevision: boundRev), buildCt);
            }
            catch (OperationCanceledException)
            {
                StatusMessage = "已取消计划核对。";
                return;
            }
            finally
            {
                _isBuildingPlan = false;
                IsBusy = false;
                IsProgressIndeterminate = false;
                RaiseCommandStates();
            }

            if (Volatile.Read(ref _selectionRevision) != boundRev ||
                !ReferenceEquals(_lastScanReport, capturedReport) ||
                SelectedDrive == null ||
                !string.Equals(SelectedDrive.DriveRoot, capturedDriveRoot, StringComparison.OrdinalIgnoreCase))
            {
                _lastReadOnlyPlan = null;
                StatusMessage = "选择已改变，请重新核对。";
                return;
            }
        }

        if (!frozenBasePlan.IsValid)
        {
            NotifyErrorCallback?.Invoke("执行被拒绝", frozenBasePlan.RejectionMessage ?? "计划无效。");
            return;
        }

        var dialogModel = new ConfirmationDialogModel
        {
            TargetDriveRoot = frozenBasePlan.TargetDriveRoot,
            VolumeLabel = SelectedDrive.VolumeLabel,
            ScanTimestampUtc = capturedReport.TimestampUtc,
            SelectedCount = boundSelected.Count,
            EstimatedReclaimBytes = frozenBasePlan.ExecutableUniqueBytes,
            HighRiskItems = boundSelected.Where(c => c.RequiresExplicitSelection || c.SpecialHandler != SpecialHandlerKind.None).ToArray(),
            ElevationRequiredItems = boundSelected.Where(c => c.RequiresElevation).ToArray(),
            IsProcessElevated = IsElevated,
            IsReadOnlyReview = false,
            IsReadOnlyDiagnosticBuild = IsReadOnlyDiagnosticBuild,
            IsDryRun = false,
            Plan = frozenBasePlan,
            PreviewPolicyPlan = CreatePolicyPreviewCallback(frozenBasePlan, boundSelected),
            L1DeletionMode = DeletionMode.MoveToRecycleBin,
            L2DeletionMode = DeletionMode.MoveToRecycleBin,
            AllowPermanentFallbackForLongPaths = false,
            ExplicitHighRiskConfirmed = false
        };

        if (ConfirmCleanupCallback == null) return;
        ConfirmationDialogModel? confirmed = ConfirmCleanupCallback(dialogModel);
        if (confirmed == null)
        {
            StatusMessage = "已取消执行确认。";
            return;
        }

        if (Volatile.Read(ref _selectionRevision) != boundRev ||
            !ReferenceEquals(_lastScanReport, capturedReport) ||
            SelectedDrive == null ||
            !string.Equals(SelectedDrive.DriveRoot, capturedDriveRoot, StringComparison.OrdinalIgnoreCase))
        {
            _lastReadOnlyPlan = null;
            StatusMessage = "确认期间选择已改变，已中止执行，请重新核对。";
            return;
        }

        // B01 + B02 + Risk 2: Apply confirmed policy & LATEST exclusions ONLY to frozen manifest (NEVER re-expands directories!)
        ScanEnvironmentContext latestEnv = GetEffectiveScanEnvironment()!;
        bool permVerifiedOnly = confirmed.ExplicitPermanentVerifiedCacheConfirmed;
        DeletionMode effectiveL1 = permVerifiedOnly ? DeletionMode.PermanentDelete : confirmed.L1DeletionMode;
        DeletionMode effectiveL2 = confirmed.L2DeletionMode;

        CleanupPlan finalApprovedPlan = _planBuilder.ApplyConfirmedPolicyToFrozenPlan(
            frozenPlan: frozenBasePlan,
            latestEnv: latestEnv,
            selectedItems: boundSelected,
            installedApps: capturedReport.InstalledSoftware,
            l1Mode: effectiveL1,
            l2Mode: effectiveL2,
            explicitHighRiskConfirmed: confirmed.ExplicitHighRiskConfirmed,
            permanentVerifiedRebuildableOnly: permVerifiedOnly,
            duplicateGroups: capturedReport.DuplicateGroups,
            allowPermanentFallbackForLongPaths: confirmed.AllowPermanentFallbackForLongPaths);

        if (!finalApprovedPlan.IsValid)
        {
            NotifyErrorCallback?.Invoke("执行被拒绝", finalApprovedPlan.RejectionMessage ?? "计划无效。");
            return;
        }

        _operationCts?.Dispose();
        _operationCts = new CancellationTokenSource();
        CancellationToken ct = _operationCts.Token;

        IsBusy = true;
        IsProgressIndeterminate = false;
        ProgressPercent = 5;
        StatusMessage = confirmed.IsDryRun ? "正在执行只读模拟..." : "正在安全执行清理...";

        CleanupAuditReport? previousAudit = _cleanupExecutor.LastAuditReport;
        try
        {
            var execRequest = new CleanupExecutionRequest(
                Environment: latestEnv,
                SelectedItems: boundSelected,
                InstalledSoftware: capturedReport.InstalledSoftware,
                L1DeletionMode: effectiveL1,
                L2DeletionMode: effectiveL2,
                AllowPermanentFallbackForLongPaths: confirmed.AllowPermanentFallbackForLongPaths,
                ExplicitHighRiskConfirmed: confirmed.ExplicitHighRiskConfirmed,
                IsDryRun: confirmed.IsDryRun,
                AuditOutputDirectory: _auditOutputDirectory,
                Session: capturedReport.Session,
                ActiveTargetDriveRoot: capturedDriveRoot,
                ActiveVolumeId: capturedVolumeId,
                ApprovedPlan: finalApprovedPlan,
                DuplicateGroups: capturedReport.DuplicateGroups,
                PermanentDeleteVerifiedRebuildableOnly: permVerifiedOnly,
                RetainedCopyOverrides: boundRetained);

            var progress = new Progress<CleanupProgressUpdate>(p =>
            {
                int total = Math.Max(1, p.TotalItems);
                ProgressPercent = Math.Clamp((int)(p.CompletedItems * 100.0 / total), 5, 99);
                StatusMessage = $"正在处理 ({p.CompletedItems}/{p.TotalItems}): {p.CurrentItemName}";
            });

            CleanupAuditReport audit = await Task.Run(() => _cleanupExecutor.ExecuteAsync(execRequest, progress, ct), ct);
            ApplyAuditReport(audit);
            RefreshDrives();
            ProgressPercent = 100;
            StatusMessage = audit.AuditPersistenceFailed
                ? $"审计报告保存失败：{audit.AuditPersistenceError}（本批结果已保留，请点击「补存审计报告」，勿重复清理）。"
                : BuildPostExecutionStatusMessage(audit);
            if (audit.AuditPersistenceFailed)
            {
                NotifyErrorCallback?.Invoke("审计保存失败", audit.AuditPersistenceError ?? "无法写入审计文件；已保留本批内存结果，请点击「补存审计报告」。");
            }
            SelectedTabIndex = 6; // Jump to dedicated report view
        }
        catch (OperationCanceledException)
        {
            if (_cleanupExecutor.LastAuditReport != null && !ReferenceEquals(_cleanupExecutor.LastAuditReport, previousAudit))
            {
                ApplyAuditReport(_cleanupExecutor.LastAuditReport);
                SelectedTabIndex = 6;
            }
            StatusMessage = "任务已取消，已生成部分审计报告（未处理项已记录）。";
            ProgressPercent = 0;
        }
        catch (Exception ex)
        {
            if (_cleanupExecutor.LastAuditReport != null && !ReferenceEquals(_cleanupExecutor.LastAuditReport, previousAudit))
            {
                ApplyAuditReport(_cleanupExecutor.LastAuditReport);
                SelectedTabIndex = 6;
            }
            StatusMessage = $"执行异常：{ex.Message}";
            ProgressPercent = 0;
            NotifyErrorCallback?.Invoke("执行错误", ex.Message);
        }
        finally
        {
            IsBusy = false;
            RaiseCommandStates();
        }
    }

    private void ApplyAuditReport(CleanupAuditReport audit)
    {
        _lastAuditReport = audit;
        ApplyAuditFilter();
        AuditSummaryText =
            $"{(audit.IsDryRun ? "[只读预览]" : "[执行报告]")}{(audit.WasCancelled ? " [已取消]" : string.Empty)}{(audit.AuditPersistenceFailed ? " [审计待补存]" : string.Empty)} {audit.TargetDriveRoot} | " +
            $"移入回收站 {AuditReportWriter.FormatBytes(audit.ActualRecycledBytes)} | 永久删除 {AuditReportWriter.FormatBytes(audit.ActualPermanentDeletedBytes)} | " +
            $"盘可用净变化 {(audit.ActualDriveDeltaBytes < 0 ? "-" : "+")}{AuditReportWriter.FormatBytes(Math.Abs(audit.ActualDriveDeltaBytes))} | " +
            $"已处理 {audit.TotalDeletedFiles} | 跳过 {audit.TotalSkippedItems} | 拦截 {audit.TotalBlockedItems} | 未开始 {audit.TotalNotStartedItems}";

        var warningLines = new List<string>();
        bool hasManualWarning = audit.WasCancelled || audit.AuditPersistenceFailed || audit.Items.Any(i =>
            i.IsReclaimedBytesUnknown ||
            i.Status.Contains("RestoreWarning", StringComparison.OrdinalIgnoreCase) ||
            i.Status.Contains("FailedServiceRestore", StringComparison.OrdinalIgnoreCase) ||
            i.Status.Contains("AfterQuery", StringComparison.OrdinalIgnoreCase) ||
            i.Status.Contains("PartialCancelled", StringComparison.OrdinalIgnoreCase) ||
            i.Status.Contains("PartialFailed", StringComparison.OrdinalIgnoreCase) ||
            i.Status.Equals("Failed", StringComparison.OrdinalIgnoreCase) ||
            i.Status.Equals("BlockedAuditDestinationUnavailable", StringComparison.OrdinalIgnoreCase));
        if (hasManualWarning)
        {
            warningLines.AddRange(audit.RecoveryGuidance.Where(g => !string.IsNullOrWhiteSpace(g)));
        }
        HasAuditRecoveryWarnings = hasManualWarning && warningLines.Count > 0;
        AuditRecoveryGuidance = HasAuditRecoveryWarnings ? string.Join("  |  ", warningLines) : string.Empty;

        OnPropertyChanged(nameof(HasAuditReport));
        OnPropertyChanged(nameof(HasAuditLogFile));
        OnPropertyChanged(nameof(HasAuditPersistenceFailure));
        RaiseCommandStates();
    }

    public (bool Succeeded, string? ErrorMessage) SaveAuditReportToDirectory(string targetDirectory)
    {
        if (_lastAuditReport == null)
        {
            return (false, "当前没有可保存的审计报告。");
        }

        try
        {
            var writer = new AuditReportWriter();
            CleanupAuditReport finalized = writer.WriteAndFinalize(_lastAuditReport, targetDirectory);
            ApplyAuditReport(finalized);
            StatusMessage = $"审计报告已补存（批次 {finalized.AuditBatchId}）：{finalized.MarkdownReportPath}（未重复执行清理）";
            return (true, null);
        }
        catch (Exception ex)
        {
            StatusMessage = $"补存审计报告失败：{ex.Message}。本批执行结果仍保留在内存中，请更换可写目录后重试「补存审计报告」（切勿重复执行清理）。";
            return (false, ex.Message);
        }
    }

    private void SaveAuditReportInteractive()
    {
        if (_lastAuditReport == null) return;
        string fallbackDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SpaceSnifferCleaner", "Logs", "Recovered");
        (bool ok, string? err) = SaveAuditReportToDirectory(fallbackDir);
        if (ok)
        {
            NotifyInfoCallback?.Invoke(
                "审计报告已补存",
                $"批次 ID：{_lastAuditReport?.AuditBatchId}\nMarkdown：{_lastAuditReport?.MarkdownReportPath}\nJSON：{_lastAuditReport?.JsonReportPath}\n（仅重新导出审计报告，未重复执行清理。）");
        }
        else
        {
            NotifyErrorCallback?.Invoke(
                "补存审计报告失败",
                $"原因：{err ?? "未知写入错误"}\n下一步：请检查目录权限或同名文件冲突，更换可写目录后重试「补存审计报告」。本批执行结果已保留在内存中，切勿重复执行清理。");
        }
    }

    private static string BuildPostExecutionStatusMessage(CleanupAuditReport audit)
    {
        if (audit.IsDryRun)
        {
            return "只读模拟完成（未对磁盘做任何修改）。";
        }

        bool hasRestoreWarning = audit.Items.Any(i =>
            i.Status.Contains("RestoreWarning", StringComparison.OrdinalIgnoreCase) ||
            i.Status.Contains("FailedServiceRestore", StringComparison.OrdinalIgnoreCase));
        bool hasFailed = audit.Items.Any(i =>
            i.Status.Contains("Failed", StringComparison.OrdinalIgnoreCase));
        bool hasPartial = audit.Items.Any(i =>
            i.Status.Contains("Partial", StringComparison.OrdinalIgnoreCase));
        bool hasUnknownReclaim = audit.Items.Any(i => i.IsReclaimedBytesUnknown);
        bool allBlocked = audit.Items.Count > 0 && audit.TotalBlockedItems == audit.Items.Count;

        if (hasRestoreWarning)
        {
            return "执行完成但存在服务恢复告警：请立即查看报告中的手动恢复指引。";
        }
        if (audit.WasCancelled)
        {
            return "任务已取消：已保留部分处理结果与未开始项记录，请查看执行报告。";
        }
        if (allBlocked)
        {
            return $"已被安全拦截：共 {audit.TotalBlockedItems} 项未执行，请查看执行报告。";
        }
        if (hasFailed)
        {
            return "存在失败项：部分操作未完成，请查看执行报告与诊断说明。";
        }
        if (hasPartial || hasUnknownReclaim || audit.TotalSkippedItems > 0 || audit.TotalBlockedItems > 0)
        {
            return $"部分完成：跳过 {audit.TotalSkippedItems} 项、拦截 {audit.TotalBlockedItems} 项{(hasUnknownReclaim ? "、含释放量未知项" : string.Empty)}，请查看执行报告。";
        }

        return "清理完成，已生成完整报告。";
    }

    private void ApplyAuditFilter()
    {
        AuditItemResults.Clear();
        AuditItemDisplayRows.Clear();
        if (_lastAuditReport == null) return;
        foreach (CleanupExecutionItemResult r in _lastAuditReport.Items)
        {
            bool include = AuditFilterStatus switch
            {
                "已处理" => r.Status is "Cleaned" or "Recycled" or "MixedCleaned" or "PartialMixedCleaned" or "PartialCleaned" or "PartialCancelled" or "GuidedExternalLaunch"
                    || r.Status.StartsWith("CleanedWithServiceRestoreWarning", StringComparison.OrdinalIgnoreCase)
                    || r.Status.StartsWith("CleanedAfterQuery", StringComparison.OrdinalIgnoreCase),
                "跳过/锁定" or "跳过/失败" => r.Status.StartsWith("Skipped", StringComparison.OrdinalIgnoreCase)
                    || r.Status.Contains("Failed", StringComparison.OrdinalIgnoreCase)
                    || r.Status.Contains("RestoreWarning", StringComparison.OrdinalIgnoreCase)
                    || r.Status.Contains("Unknown", StringComparison.OrdinalIgnoreCase)
                    || r.Status.Contains("Partial", StringComparison.OrdinalIgnoreCase)
                    || r.IsReclaimedBytesUnknown,
                "安全拦截" => r.Status.StartsWith("Blocked", StringComparison.OrdinalIgnoreCase),
                "未开始" => r.Status is "NotStarted" or "Cancelled" or "PartialCancelled" or "CancelledWithServiceRestoreWarning",
                "需人工恢复" => r.Status.Contains("RestoreWarning", StringComparison.OrdinalIgnoreCase)
                    || r.Status.Contains("FailedServiceRestore", StringComparison.OrdinalIgnoreCase)
                    || r.Status.Contains("AfterQuery", StringComparison.OrdinalIgnoreCase)
                    || r.Status.Contains("Unknown", StringComparison.OrdinalIgnoreCase)
                    || r.Status.Contains("PartialCancelled", StringComparison.OrdinalIgnoreCase)
                    || r.IsReclaimedBytesUnknown,
                _ => true
            };
            if (include)
            {
                AuditItemResults.Add(r);
                AuditItemDisplayRows.Add(new AuditItemRowViewModel(r));
            }
        }
    }

    private void ArchiveCurrentAuditReportToHistory()
    {
        if (_lastAuditReport == null) return;
        AuditHistory.Insert(0, new AuditHistoryEntry
        {
            TimestampUtc = _lastAuditReport.TimestampUtc,
            TargetDriveRoot = _lastAuditReport.TargetDriveRoot,
            IsDryRun = _lastAuditReport.IsDryRun,
            WasCancelled = _lastAuditReport.WasCancelled,
            SummaryText = AuditSummaryText,
            MarkdownReportPath = _lastAuditReport.MarkdownReportPath
        });
        _lastAuditReport = null;
        AuditItemResults.Clear();
        AuditItemDisplayRows.Clear();
        AuditSummaryText = string.Empty;
        AuditRecoveryGuidance = string.Empty;
        HasAuditRecoveryWarnings = false;
        OnPropertyChanged(nameof(HasAuditReport));
        OnPropertyChanged(nameof(HasAuditLogFile));
        OnPropertyChanged(nameof(HasAuditPersistenceFailure));
    }

    public Task PrepareAndRunCleanupAsync(bool defaultDryRun) =>
        defaultDryRun ? OpenReadOnlyPlanReviewAsync() : ExecuteAfterConfirmationAsync();

    public void CancelCurrentOperation()
    {
        if (!IsBusy) return;
        StatusMessage = "正在取消当前操作...";
        _operationCts?.Cancel();
    }

    private IReadOnlyList<ScanCandidateItem> GetAllKnownCandidateItems() =>
        CleanupCandidates.Concat(LargeSuspiciousItems).Concat(UnknownPlugins).Select(r => r.Item).ToArray();

    private IReadOnlyList<CandidateRowViewModel> GetAllKnownCandidateRows() =>
        CleanupCandidates.Concat(LargeSuspiciousItems).Concat(UnknownPlugins).ToArray();

    private IReadOnlyList<ScanCandidateItem> GetUniqueSelectedCandidates() =>
        _selectionStore.GetUniqueSelectedCandidates(GetAllKnownCandidateItems());

    private void ClearAllResultCollections()
    {
        CleanupCandidates.Clear();
        RecommendedRows.Clear();
        ReviewRows.Clear();
        SelectedRows.Clear();
        LargeSuspiciousItems.Clear();
        UnknownPlugins.Clear();
        PagedIndexedEntries.Clear();
        SpaceSnifferEntries.Clear();
        SmallFileClusters.Clear();
        DuplicateDirectories.Clear();
        AppBreakdowns.Clear();
        DuplicateEntries.Clear();
        DeadFileEntries.Clear();
        StageStatuses.Clear();
        ImmediateRanking.Clear();
        ReviewLargestRanking.Clear();
        GrowthOrSmallFileRanking.Clear();
        InstalledSoftware.Clear();
        ProtectedPathsSummary.Clear();
        ExternalTools.Clear();
        _allRecommendedRows.Clear();
        _allReviewRows.Clear();
        _allLargeAndIndexedCandidates.Clear();
        _allIndexedEntryRows.Clear();
        _allDuplicateRows.Clear();
        _allDeadFileRows.Clear();
        _allSpaceSnifferRows.Clear();
        _retainedCopyOverrides.Clear();
        SelectedDetailCandidate = null;
        PagingSummaryText = string.Empty;
        HasUnfinishedSpaceAnalysis = false;
        OnPropertyChanged(nameof(HasNoRecommendedRows));
    }

    private void NotifyReportStateChanged()
    {
        OnPropertyChanged(nameof(HasReport));
        OnPropertyChanged(nameof(HasValidReport));
        OnPropertyChanged(nameof(ShowEmptyHome));
        OnPropertyChanged(nameof(HasAnySelected));
        OnPropertyChanged(nameof(CanSubmitPlan));
        RaiseCommandStates();
    }

    private void RaiseCommandStates()
    {
        RefreshDrivesCommand.RaiseCanExecuteChanged();
        QuickScanCommand.RaiseCanExecuteChanged();
        DeepScanCommand.RaiseCanExecuteChanged();
        StartScanCommand.RaiseCanExecuteChanged();
        RetrySpaceAnalysisCommand.RaiseCanExecuteChanged();
        CancelOperationCommand.RaiseCanExecuteChanged();
        CancelAndUnlockDriveCommand.RaiseCanExecuteChanged();
        SelectRecommendedOnlyCommand.RaiseCanExecuteChanged();
        AppendRecommendedCommand.RaiseCanExecuteChanged();
        SelectAllL1Command.RaiseCanExecuteChanged();
        DeselectAllCommand.RaiseCanExecuteChanged();
        ReviewPlanCommand.RaiseCanExecuteChanged();
        DryRunPreviewCommand.RaiseCanExecuteChanged();
        ExecuteCleanupCommand.RaiseCanExecuteChanged();
        LaunchSpaceSnifferCommand.RaiseCanExecuteChanged();
        RelaunchAsAdminCommand.RaiseCanExecuteChanged();
        OpenAuditLogCommand.RaiseCanExecuteChanged();
        SaveAuditReportAsCommand.RaiseCanExecuteChanged();
        ExportClientReportCommand.RaiseCanExecuteChanged();
        SaveBaselineSnapshotCommand.RaiseCanExecuteChanged();
        CompareWithBaselineCommand.RaiseCanExecuteChanged();
        OpenFolderCommand.RaiseCanExecuteChanged();
        CopyPathCommand.RaiseCanExecuteChanged();
        ExcludeItemCommand.RaiseCanExecuteChanged();
        ExcludeParentDirCommand.RaiseCanExecuteChanged();
        SaveTechnicianProfileCommand.RaiseCanExecuteChanged();
        ResetTechnicianProfileCommand.RaiseCanExecuteChanged();
        StartSelfCheckCommand?.RaiseCanExecuteChanged();
        CancelSelfCheckCommand?.RaiseCanExecuteChanged();
        ExportAiAcceptanceBundleCommand?.RaiseCanExecuteChanged();
        OpenAcceptanceBundleFolderCommand?.RaiseCanExecuteChanged();
    }

    private static string MapFriendlyStageStatus(string stage, string fallback) => stage switch
    {
        "Inventory" => "正在读取已安装软件与受保护目录...",
        "ExternalTools" => "正在检测辅助诊断工具...",
        "VolumeIndex" => "正在统计目录占用与小文件堆积...",
        "SpaceSniffer" => "正在生成空间分布图...",
        "DISM" => "正在检查系统组件存储...",
        "Rules" => "正在核对已知应用缓存规则...",
        "Heuristics" => "正在查找重复内容与长期未修改文件...",
        "LargeItems" => "正在汇总大文件与大目录...",
        _ => fallback
    };

    private static string BuildFourSentenceExplanation(ScanCandidateItem? item)
    {
        if (item == null) return string.Empty;
        if (item.Explanation != null)
        {
            return $"归谁：{item.Explanation.WhoOwnsIt}\n为何发现：{item.Explanation.WhyFlagged}\n处理影响：{item.Explanation.Impact}\n建议动作：{item.Explanation.SuggestedAction}";
        }

        string who = !string.IsNullOrWhiteSpace(item.OwnerApp) ? item.OwnerApp! : "来源未确认";
        string why = string.IsNullOrWhiteSpace(item.Evidence) ? item.StatusNote : item.Evidence;
        string impact = !string.IsNullOrWhiteSpace(item.ImpactSummary)
            ? item.ImpactSummary!
            : item.IsRebuildable ? "属于可重建缓存，清理后首次打开应用可能略慢。" : "不确定是否可重建，请先核实用途。";
        string action = !string.IsNullOrWhiteSpace(item.SuggestedAction)
            ? item.SuggestedAction!
            : item.IsDeletable ? "默认移至回收站，可随时还原。" : "仅定位查看，不进入清理计划。";
        return $"归谁：{who}\n为何发现：{why}\n处理影响：{impact}\n建议动作：{action}";
    }

    private void CopyPathToClipboard(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            if (CopyTextCallback != null)
                CopyTextCallback(path);
            else
                Clipboard.SetText(path);
            StatusMessage = $"已复制路径：{path}";
        }
        catch { }
    }

    private void LaunchInteractiveSpaceSniffer()
    {
        if (SelectedDrive == null) return;
        string? filter = string.IsNullOrWhiteSpace(SpaceSnifferFilter) ? null : SpaceSnifferFilter.Trim();
        if (!_spaceSnifferRunner.LaunchInteractive(SelectedDrive.DriveRoot, filter))
        {
            NotifyErrorCallback?.Invoke("无法启动 SpaceSniffer", "未找到 SpaceSniffer.exe 或启动进程失败。");
        }
    }

    private void OpenContainingFolder(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            string norm = ProtectedPathCatalog.CanonicalizePath(path);
            string longPath = ProtectedPathCatalog.ToLongIoPath(norm);
            if (File.Exists(longPath))
            {
                Process.Start(new ProcessStartInfo { FileName = "explorer.exe", Arguments = $"/select,\"{norm}\"", UseShellExecute = true });
                return;
            }
            string? dir = Directory.Exists(longPath) ? norm : Path.GetDirectoryName(norm);
            while (!string.IsNullOrEmpty(dir) && !Directory.Exists(ProtectedPathCatalog.ToLongIoPath(dir)))
                dir = Path.GetDirectoryName(dir);
            if (!string.IsNullOrEmpty(dir))
                Process.Start(new ProcessStartInfo { FileName = "explorer.exe", Arguments = $"\"{dir}\"", UseShellExecute = true });
        }
        catch (Exception ex) { NotifyErrorCallback?.Invoke("打开目录失败", ex.Message); }
    }

    private void LaunchExternalTool(ExternalToolRowViewModel? row)
    {
        if (row == null || !row.CanLaunch || string.IsNullOrWhiteSpace(row.Tool.LaunchUriOrCommand)) return;
        string cmd = row.Tool.LaunchUriOrCommand.Trim();
        try
        {
            if (cmd.StartsWith("explorer.exe ", StringComparison.OrdinalIgnoreCase))
                Process.Start(new ProcessStartInfo { FileName = "explorer.exe", Arguments = cmd.Substring("explorer.exe ".Length).Trim(), UseShellExecute = true });
            else
                Process.Start(new ProcessStartInfo { FileName = cmd, UseShellExecute = true });
        }
        catch (Exception ex) { NotifyErrorCallback?.Invoke("启动外部工具失败", $"{row.Tool.Name}: {ex.Message}"); }
    }

    private void RelaunchAsAdmin()
    {
        if (IsElevated) return;
        if (ElevationHelper.RestartElevated(SelectedDrive?.DriveRoot))
            RequestShutdownCallback?.Invoke();
        else
            StatusMessage = "未获得管理员权限（UAC 已取消或启动失败）。";
    }

    private void OpenRecycleBin()
    {
        try { Process.Start(new ProcessStartInfo { FileName = "explorer.exe", Arguments = "shell:RecycleBinFolder", UseShellExecute = true }); }
        catch (Exception ex) { NotifyErrorCallback?.Invoke("打开回收站失败", ex.Message); }
    }

    private void OpenLatestAuditLog()
    {
        string? target = _lastAuditReport?.MarkdownReportPath ?? _lastAuditReport?.JsonReportPath;
        if (string.IsNullOrWhiteSpace(target) || !File.Exists(target))
        {
            NotifyInfoCallback?.Invoke("审计日志不存在", "请先执行预览或清理以生成报告。");
            return;
        }
        try
        {
            if (OpenFileCallback != null)
            {
                OpenFileCallback(target);
            }
            else
            {
                Process.Start(new ProcessStartInfo { FileName = target, UseShellExecute = true });
            }
        }
        catch (Exception ex) { NotifyErrorCallback?.Invoke("打开审计日志失败", ex.Message); }
    }

    private Func<bool, bool, CleanupPlan> CreatePolicyPreviewCallback(
        CleanupPlan frozenBasePlan,
        IReadOnlyList<ScanCandidateItem> selected)
    {
        return (explicitHighRisk, permVerifiedOnly) =>
        {
            ScanEnvironmentContext? latestEnv = GetEffectiveScanEnvironment();
            if (latestEnv == null || _lastScanReport == null) return frozenBasePlan;
            return _planBuilder.PreviewPolicyOnFrozenPlan(
                frozenPlan: frozenBasePlan,
                latestEnv: latestEnv,
                selectedItems: selected,
                installedApps: _lastScanReport.InstalledSoftware,
                l1Mode: permVerifiedOnly ? DeletionMode.PermanentDelete : DeletionMode.MoveToRecycleBin,
                l2Mode: DeletionMode.MoveToRecycleBin,
                explicitHighRiskConfirmed: explicitHighRisk,
                permanentVerifiedRebuildableOnly: permVerifiedOnly,
                duplicateGroups: _lastScanReport.DuplicateGroups);
        };
    }

    public void SetRetainedDuplicateCopy(DuplicateRowViewModel? row)
    {
        if (row == null) return;
        if (_selectionStore.TrySetRetainedCopy(row.FullSha256, row.Entry.FullPath))
        {
            string newRetainedPath = ProtectedPathCatalog.CanonicalizePath(row.Entry.FullPath);
            _retainedCopyOverrides[row.FullSha256] = newRetainedPath;
            BumpSelectionRevision(invalidatePlan: true);

            // Dynamically materialize a deletable candidate row for any now-non-retained member
            // (e.g., original i == 0 default retained copy that LocalScanCoordinator did not emit as DuplicateLargeFile)
            DuplicateGroup? grp = _lastScanReport?.DuplicateGroups.FirstOrDefault(g =>
                string.Equals(g.Sha256, row.FullSha256, StringComparison.OrdinalIgnoreCase));
            if (grp != null && _lastScanReport != null)
            {
                var existingEntityKeys = new HashSet<string>(
                    GetAllKnownCandidateItems().Select(c => _selectionStore.GetEntityKey(c)),
                    StringComparer.OrdinalIgnoreCase);

                string q = SearchQuery?.Trim() ?? string.Empty;
                foreach (DuplicateFileEntry entry in grp.Files)
                {
                    string normEntry = ProtectedPathCatalog.CanonicalizePath(entry.FullPath);
                    if (string.Equals(normEntry, newRetainedPath, StringComparison.OrdinalIgnoreCase)) continue;
                    if (_selectionStore.IsHardLinkAliasOfRetained(normEntry)) continue;
                    if (_selectionStore.IsRetainedPath(normEntry)) continue;

                    string? nonDeletableReason = EvaluateDuplicateNonDeletableReason(entry, grp.FileSizeBytes, _lastScanReport.InstalledSoftware);
                    if (!string.IsNullOrEmpty(nonDeletableReason)) continue;

                    string entityKey = _selectionStore.GetEntityKeyByPath(normEntry);
                    if (!existingEntityKeys.Add(entityKey)) continue;

                    var newCand = new ScanCandidateItem(
                        Id: $"dup:{grp.Sha256[..Math.Min(12, grp.Sha256.Length)]}:dyn:{normEntry.ToLowerInvariant()}",
                        Origin: TargetOrigin.ManualHeuristicCandidate,
                        Kind: TargetKind.SingleFile,
                        SpecialHandler: SpecialHandlerKind.None,
                        Tier: RiskTier.L2_SystemOrConfirm,
                        Category: "DuplicateLargeFile",
                        DisplayName: $"重复内容 ({Path.GetFileName(normEntry)})",
                        TargetPath: normEntry,
                        FilePattern: null,
                        EstimatedBytes: entry.SizeBytes,
                        IsSelectedByDefault: false,
                        RequiresExplicitSelection: true,
                        IsDeletable: true,
                        RequiresElevation: false,
                        RemoveContainerIfEmpty: false,
                        Evidence: $"校验一致 ({grp.Sha256[..Math.Min(16, grp.Sha256.Length)]}...)，保留副本: {newRetainedPath}",
                        StatusNote: "需人工确认（每组默认保留一份，建议移至回收站）",
                        InventoryKey: entityKey,
                        DuplicateGroupId: grp.Sha256,
                        IsRetainedDuplicateCopy: false,
                        DataSource: "BuiltInInventory");

                    _selectionStore.RegisterCandidate(newCand);
                    var candRow = new CandidateRowViewModel(newCand, OnCandidateSelectionRequested, initialSelected: false,
                        isExcluded: _selectionStore.IsExcluded(normEntry), isRetainedDuplicateCopy: false);
                    CleanupCandidates.Add(candRow);
                    _allReviewRows.Add(candRow);
                    if (string.IsNullOrEmpty(q) ||
                        newCand.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                        newCand.TargetPath.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                        candRow.OwnerLabel.Contains(q, StringComparison.OrdinalIgnoreCase))
                    {
                        ReviewRows.Add(candRow);
                    }
                }
            }

            SyncAllViewsAndRecalculate();
            StatusMessage = $"已将保留副本切换为：{row.Entry.FullPath}（旧计划已失效）";
        }
    }

    public void SaveBaselineSnapshot()
    {
        if (_lastScanReport == null) return;
        try
        {
            string baseDir = Path.Combine(AuditReportWriter.GetDefaultLogDirectory(), "Snapshots");
            VolumeSnapshot snap = _snapshotDiffService.CreateSnapshot(_lastScanReport, SpaceSnifferFilter);
            string saved = _snapshotDiffService.SaveSnapshot(snap, baseDir, "local-session");
            StatusMessage = $"已保存当前卷基线快照：{saved}";
        }
        catch (Exception ex)
        {
            NotifyErrorCallback?.Invoke("保存基线失败", ex.Message);
        }
    }

    public void CompareWithBaseline()
    {
        if (_lastScanReport == null) return;
        try
        {
            string baseDir = Path.Combine(AuditReportWriter.GetDefaultLogDirectory(), "Snapshots");
            string volId = _lastScanReport.Session?.Volume.CompositeId ?? SelectedDrive?.VolumeId ?? string.Empty;
            VolumeSnapshot? baseline = _snapshotDiffService.LoadLatestSnapshot(baseDir, "local-session", volId);
            if (baseline == null)
            {
                NotifyInfoCallback?.Invoke("未找到基线快照", "当前卷尚未保存过基线快照。请先点击「保存当前卷基线」。");
                return;
            }
            VolumeSnapshot current = _snapshotDiffService.CreateSnapshot(_lastScanReport, SpaceSnifferFilter);
            SnapshotDiffReport diff = _snapshotDiffService.Compare(baseline, current);
            _lastScanReport = _lastScanReport with { SnapshotDiff = diff };
            BuildTopRankings(_lastScanReport);
            StatusMessage = diff.IsComparable
                ? $"基线对比完成：共 {diff.Entries.Count} 处变化，净变化 {AuditReportWriter.FormatBytes(Math.Abs(diff.TotalDeltaBytes))}。"
                : $"基线不可对比：{diff.IncomparableReason}";
        }
        catch (Exception ex)
        {
            NotifyErrorCallback?.Invoke("基线对比失败", ex.Message);
        }
    }

    public void SaveTechnicianProfile()
    {
        var cfg = new TechnicianProfileConfig(
            ConfigVersion: "2.1",
            RulesVersion: "2.0",
            DefaultProfileKind: IsExhaustiveMode ? "Exhaustive" : "Deep",
            LargeFileThresholdMiB: LargeFileThresholdMiB,
            DuplicateMinKiB: DuplicateMinKiB,
            DeadFileAgeDays: DeadFileAgeDays,
            DefaultIncludeSpaceSniffer: IncludeSpaceSniffer,
            DefaultIncludeDism: IncludeDism);
        _configStore.SaveProfile(cfg);
        StatusMessage = "已保存技师扫描参数配置。";
    }

    public void ResetTechnicianProfile()
    {
        var def = TechnicianProfileConfig.CreateDefault();
        LargeFileThresholdMiB = def.LargeFileThresholdMiB;
        DuplicateMinKiB = def.DuplicateMinKiB;
        DeadFileAgeDays = def.DeadFileAgeDays;
        IncludeSpaceSniffer = def.DefaultIncludeSpaceSniffer;
        IncludeDism = def.DefaultIncludeDism;
        IsExhaustiveMode = false;
        _configStore.SaveProfile(def);
        StatusMessage = "已复位默认扫描参数配置。";
    }

    private void ExportClientReport()
    {
        if (_lastScanReport == null) return;
        try
        {
            string logDir = AuditReportWriter.GetDefaultLogDirectory();
            Directory.CreateDirectory(logDir);
            string file = Path.Combine(logDir, $"client_report_{DateTime.Now:yyyyMMdd_HHmmss}.md");
            string md = DiagnosticReportExporter.ExportClientMarkdown(_lastScanReport, _lastAuditReport, redactPersonalInfo: true);
            File.WriteAllText(file, md, new UTF8Encoding(false));
            StatusMessage = $"已导出脱敏客户版报告：{file}";
            Process.Start(new ProcessStartInfo { FileName = file, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            NotifyErrorCallback?.Invoke("导出客户版报告失败", ex.Message);
        }
    }

    private void OpenLogFolder()
    {
        try
        {
            string logDir = !string.IsNullOrWhiteSpace(_lastAuditReport?.MarkdownReportPath)
                ? Path.GetDirectoryName(_lastAuditReport.MarkdownReportPath)!
                : AuditReportWriter.GetDefaultLogDirectory();
            Directory.CreateDirectory(logDir);
            Process.Start(new ProcessStartInfo { FileName = "explorer.exe", Arguments = $"\"{logDir}\"", UseShellExecute = true });
        }
        catch (Exception ex) { NotifyErrorCallback?.Invoke("打开日志目录失败", ex.Message); }
    }

    private static string FormatNullableBytes(long? bytes) =>
        bytes.HasValue ? AuditReportWriter.FormatBytes(bytes.Value) : "未知";

    public async Task<SelfCheckRunReport?> RunSelfCheckAsync(
        SelfCheckProfile? profileOverride = null,
        bool isSyntheticFixture = false)
    {
        if (IsSelfCheckRunning) return _lastSelfCheckReport;
        _selfCheckCts?.Dispose();
        _selfCheckCts = new CancellationTokenSource();
        CancellationToken ct = _selfCheckCts.Token;

        IsSelfCheckRunning = true;
        SelfCheckProgressPercent = 5;
        SelfCheckStatusText = "正在启动只读自检（不修改任何用户文件）...";
        SelfCheckResults.Clear();

        try
        {
            SelfCheckProfile profile = profileOverride ?? SelectedSelfCheckProfile;
            (double? wDip, double? hDip, double? dpiPct, double? swPx, double? shPx) =
                UiMetricsProvider != null ? UiMetricsProvider() : (null, null, null, null, null);
            string targetDrive = SelectedDrive?.DriveRoot
                                 ?? Path.GetPathRoot(Environment.SystemDirectory)
                                 ?? @"C:\";
            var opts = new SelfCheckOptions(
                Profile: profile,
                TargetDriveRoot: targetDrive,
                IncludeDeepScan: SelfCheckIncludeDeepScan || profile == SelfCheckProfile.DeepPerformance,
                IncludeExhaustiveScan: SelfCheckIncludeExhaustiveScan,
                IsSyntheticFixture: isSyntheticFixture,
                ScreenWidthPx: swPx,
                ScreenHeightPx: shPx,
                DpiScalePercent: dpiPct,
                WindowWidthDip: wDip,
                WindowHeightDip: hDip,
                UiResponsivenessProbe: UiResponsivenessProbe);

            var progress = new Progress<(int Percent, string Stage, string Message)>(p =>
            {
                SelfCheckProgressPercent = p.Percent;
                SelfCheckStatusText = $"[{p.Stage}] {p.Message}";
            });

            SelfCheckRunReport report = await Task.Run(() => _selfCheckService.RunAsync(opts, progress, ct), ct);
            _lastSelfCheckReport = report;
            foreach (SelfCheckTestResult r in report.Results)
            {
                SelfCheckResults.Add(r);
            }

            int passCount = report.Results.Count(r => r.Status == SelfCheckItemStatus.PASS);
            int warnCount = report.Results.Count(r => r.Status == SelfCheckItemStatus.WARNING);
            int failCount = report.Results.Count(r => r.Status == SelfCheckItemStatus.FAIL);
            SelfCheckProgressPercent = 100;
            SelfCheckStatusText = $"只读自检完成：PASS {passCount} / WARNING {warnCount} / FAIL {failCount}。可点击「导出 AI 验收包」生成脱敏证据压缩包。";
            return report;
        }
        catch (OperationCanceledException)
        {
            SelfCheckProgressPercent = 0;
            SelfCheckStatusText = "只读自检已取消（未修改任何文件）。";
            return _lastSelfCheckReport;
        }
        catch (Exception ex)
        {
            SelfCheckProgressPercent = 0;
            SelfCheckStatusText = $"只读自检出现异常：{DiagnosticPrivacySanitizer.RedactFreeText(ex.Message)}";
            return _lastSelfCheckReport;
        }
        finally
        {
            IsSelfCheckRunning = false;
            RaiseCommandStates();
        }
    }

    public AiAcceptanceExportResult ExportAiAcceptanceBundleToDirectory(
        string targetDirectory,
        IReadOnlyList<string>? extraForbiddenTokens = null,
        CancellationToken cancellationToken = default)
    {
        if (_lastSelfCheckReport == null)
        {
            return new AiAcceptanceExportResult(false, null, "尚未运行只读自检，请先完成检测后再导出。", null, false, 0, null);
        }

        // Sync latest user-entered manual checklist selections without re-running self-check or scanning!
        IReadOnlyList<ManualCheckItem> syncedManual = ManualChecklist.Select(m => m.ToModel()).ToArray();
        SelfCheckRunReport reportToExport = _lastSelfCheckReport with { ManualChecklist = syncedManual };

        var exporter = new AiAcceptanceBundleExporter();
        AiAcceptanceExportResult res = exporter.ExportAndVerify(reportToExport, targetDirectory, extraForbiddenTokens, cancellationToken);
        if (res.Succeeded && res.UpdatedReport != null)
        {
            _lastSelfCheckReport = res.UpdatedReport;
            _lastAcceptanceZipPath = res.ZipPath;
            SelfCheckResults.Clear();
            foreach (SelfCheckTestResult r in res.UpdatedReport.Results)
            {
                SelfCheckResults.Add(r);
            }
            SelfCheckStatusText = $"AI 验收包已导出并完成回读校验（{res.VerifiedFileCount} 个文件）：{Path.GetFileName(res.ZipPath)}（未重复扫描）。";
        }
        else
        {
            // Keep existing _lastSelfCheckReport intact so user can fix path or retry without re-running!
            SelfCheckStatusText = $"导出 AI 验收包未完成：{res.ErrorMessage}（已保留本次自检结果，可更换目录重试）。";
        }

        RaiseCommandStates();
        return res;
    }

    private void ExportAiAcceptanceBundleInteractive()
    {
        string targetDir = !string.IsNullOrWhiteSpace(SelfCheckExportFolderOverride)
            ? SelfCheckExportFolderOverride!
            : Path.Combine(AuditReportWriter.GetDefaultLogDirectory(), "AcceptanceBundles");
        AiAcceptanceExportResult res = ExportAiAcceptanceBundleToDirectory(targetDir);
        if (res.Succeeded)
        {
            NotifyInfoCallback?.Invoke(
                "AI 验收包导出成功",
                $"已生成并通过隐私检查与回读校验：\n{res.ZipPath}\n可将此 ZIP 交给第三方审核或 AI 模型分析（未自动上传）。");
        }
        else
        {
            NotifyErrorCallback?.Invoke(
                "AI 验收包导出失败",
                $"{res.ErrorMessage}\n已保留本次检测结果，无需重新扫描；请更换可写目录后重试导出。");
        }
    }

    private void OpenAcceptanceBundleFolder()
    {
        if (string.IsNullOrWhiteSpace(_lastAcceptanceZipPath)) return;
        OpenContainingFolder(_lastAcceptanceZipPath);
    }
}

public sealed class ManualCheckItemViewModel : ObservableObject
{
    private readonly ManualCheckItem _base;
    private ManualCheckStatus _status;
    private string _note;

    public ManualCheckItemViewModel(ManualCheckItem model)
    {
        _base = model;
        _status = model.Status;
        _note = model.Note;
    }

    public string Id => _base.Id;
    public string Category => _base.Category;
    public string Prompt => _base.Prompt;

    public IReadOnlyList<ManualCheckStatus> StatusOptions { get; } =
        [ManualCheckStatus.Unchecked, ManualCheckStatus.Normal, ManualCheckStatus.Abnormal];

    public ManualCheckStatus Status
    {
        get => _status;
        set => SetProperty(ref _status, value);
    }

    public string Note
    {
        get => _note;
        set => SetProperty(ref _note, value);
    }

    public ManualCheckItem ToModel() => _base with { Status = _status, Note = _note };
}
