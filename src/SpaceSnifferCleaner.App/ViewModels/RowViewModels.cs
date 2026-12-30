using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.App.ViewModels;

public abstract class ObservableObject : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    protected bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}

public sealed class RelayCommand : ICommand
{
    private readonly Action<object?> _execute;
    private readonly Func<object?, bool>? _canExecute;

    public RelayCommand(Action execute, Func<bool>? canExecute = null)
        : this(_ => execute(), canExecute == null ? null : _ => canExecute())
    {
    }

    public RelayCommand(Action<object?> execute, Func<object?, bool>? canExecute = null)
    {
        _execute = execute ?? throw new ArgumentNullException(nameof(execute));
        _canExecute = canExecute;
    }

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => _canExecute?.Invoke(parameter) ?? true;

    public void Execute(object? parameter) => _execute(parameter);

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public sealed record RecentScannedDirItem(string DisplayPath, string FullPath, bool IsLatest = false);

public sealed class ScanStageProgressItem : ObservableObject
{
    private string _visualState = "Wait";
    private string _durationDisplay = "—";

    public ScanStageProgressItem(string stageTitle, string initialState = "Wait", string initialDuration = "—")
    {
        StageTitle = stageTitle;
        _visualState = initialState;
        _durationDisplay = initialDuration;
    }

    public string StageTitle { get; }

    public string VisualState
    {
        get => _visualState;
        set => SetProperty(ref _visualState, value);
    }

    public string DurationDisplay
    {
        get => _durationDisplay;
        set => SetProperty(ref _durationDisplay, value);
    }
}

public sealed class DriveOption : ObservableObject
{
    private bool _isSelected;

    public required string DriveRoot { get; init; }
    public required string DriveLetter { get; init; }
    public required string VolumeLabel { get; init; }
    public required string DriveTypeName { get; init; }
    public string FileSystemFormat { get; init; } = string.Empty;
    public required long TotalBytes { get; init; }
    public required long FreeBytes { get; init; }
    public string VolumeId { get; init; } = string.Empty;
    public bool IsSystemDrive { get; init; }

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (SetProperty(ref _isSelected, value))
            {
                OnPropertyChanged(nameof(CardBorderBrush));
                OnPropertyChanged(nameof(CardBackground));
                OnPropertyChanged(nameof(SelectionBadgeText));
            }
        }
    }

    public string CardBorderBrush => IsSelected ? "#0067C0" : "#E5E5E5";
    public string CardBackground => IsSelected ? "#FAFDFE" : "#FFFFFF";
    public string SelectionBadgeText => IsSelected ? "当前目标" : RoleBadge;

    public long UsedBytes => Math.Max(0L, TotalBytes - FreeBytes);
    public double UsedPercent => TotalBytes > 0 ? Math.Clamp(UsedBytes * 100.0 / TotalBytes, 0, 100) : 0;
    public string UsedPercentText => $"已用 {Math.Round(UsedPercent)}%";
    public string UsedBarLevel => UsedPercent >= 85 ? "High" : UsedPercent >= 65 ? "Mid" : "Normal";
    public string DriveMetaLine => string.IsNullOrWhiteSpace(FileSystemFormat)
        ? UsedPercentText
        : $"{FileSystemFormat} · {UsedPercentText}";
    public string FreeBytesText => AuditReportWriter.FormatBytes(FreeBytes);
    public string TotalBytesText => AuditReportWriter.FormatBytes(TotalBytes);
    public string RoleBadge => IsSystemDrive
        ? "系统盘"
        : (DriveTypeName.Contains("移动", StringComparison.OrdinalIgnoreCase) || DriveTypeName.Contains("Removable", StringComparison.OrdinalIgnoreCase)
            ? "移动盘"
            : "数据盘");
    public string TitleText => string.IsNullOrWhiteSpace(VolumeLabel)
        ? $"{DriveLetter}: {DriveTypeName}"
        : $"{DriveLetter}: {VolumeLabel}";
    public string CapacityText => $"可用 {AuditReportWriter.FormatBytes(FreeBytes)} / 共 {AuditReportWriter.FormatBytes(TotalBytes)}";

    public string DisplayText
    {
        get
        {
            string label = string.IsNullOrWhiteSpace(VolumeLabel) ? DriveTypeName : VolumeLabel;
            return $"{DriveRoot} ({label}) — 可用 {AuditReportWriter.FormatBytes(FreeBytes)} / 共 {AuditReportWriter.FormatBytes(TotalBytes)}";
        }
    }
}

public sealed class CandidateRowViewModel : ObservableObject
{
    private readonly Func<CandidateRowViewModel, bool, bool> _onSelectionRequested;
    private bool _isSelected;
    private bool _isExcluded;
    private bool _isRetainedDuplicateCopy;

    public CandidateRowViewModel(
        ScanCandidateItem item,
        Func<CandidateRowViewModel, bool, bool> onSelectionRequested,
        bool initialSelected = false,
        bool isExcluded = false,
        bool isRetainedDuplicateCopy = false)
    {
        Item = item;
        _onSelectionRequested = onSelectionRequested;
        _isExcluded = isExcluded;
        _isRetainedDuplicateCopy = isRetainedDuplicateCopy || item.IsRetainedDuplicateCopy;
        _isSelected = item.IsDeletable && !isExcluded && !_isRetainedDuplicateCopy && initialSelected;
    }

    public ScanCandidateItem Item { get; }

    // Numeric property for exact DataGrid sorting (never sort FormattedSize string!)
    public long SortBytes => Math.Max(0L, Item.EstimatedBytes);

    public bool CanSelect => Item.IsDeletable && !_isExcluded && !_isRetainedDuplicateCopy;

    public bool IsRetainedDuplicateCopy
    {
        get => _isRetainedDuplicateCopy;
        set
        {
            if (SetProperty(ref _isRetainedDuplicateCopy, value))
            {
                OnPropertyChanged(nameof(CanSelect));
                OnPropertyChanged(nameof(ActionText));
                if (value && _isSelected)
                {
                    _isSelected = false;
                    OnPropertyChanged(nameof(IsSelected));
                }
            }
        }
    }

    public bool IsExcluded
    {
        get => _isExcluded;
        set
        {
            if (SetProperty(ref _isExcluded, value))
            {
                OnPropertyChanged(nameof(CanSelect));
                OnPropertyChanged(nameof(ActionText));
                if (value && _isSelected)
                {
                    _isSelected = false;
                    OnPropertyChanged(nameof(IsSelected));
                }
            }
        }
    }

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (value == _isSelected) return;
            bool accepted = _onSelectionRequested(this, value);
            if (accepted)
            {
                _isSelected = value;
            }
            OnPropertyChanged(nameof(IsSelected));
        }
    }

    public void SetSelectedDirect(bool selected)
    {
        bool effective = CanSelect && selected;
        SetProperty(ref _isSelected, effective, nameof(IsSelected));
    }

    public string OwnerLabel => !string.IsNullOrWhiteSpace(Item.OwnerApp)
        ? Item.OwnerApp!
        : Item.Category;

    public string RiskBadge => Item.Tier switch
    {
        RiskTier.L1_SafeCleanup => "推荐核对",
        RiskTier.L2_SystemOrConfirm => Item.RequiresExplicitSelection ? "需确认" : "需核实",
        RiskTier.L0_ReadOnly => "仅查看",
        _ => "受保护"
    };

    public string RiskBadgeBackground => Item.Tier switch
    {
        RiskTier.L1_SafeCleanup => "#DCFCE7",
        RiskTier.L2_SystemOrConfirm => Item.RequiresExplicitSelection ? "#FEF3C7" : "#DBEAFE",
        RiskTier.L0_ReadOnly => "#F1F5F9",
        _ => "#FEE2E2"
    };

    public string RiskBadgeForeground => Item.Tier switch
    {
        RiskTier.L1_SafeCleanup => "#166534",
        RiskTier.L2_SystemOrConfirm => Item.RequiresExplicitSelection ? "#92400E" : "#1E40AF",
        RiskTier.L0_ReadOnly => "#475569",
        _ => "#991B1B"
    };

    public string ActionText
    {
        get
        {
            if (_isExcluded) return "已排除";
            if (_isRetainedDuplicateCopy) return "保留副本";
            if (!Item.IsDeletable || Item.Tier is RiskTier.L0_ReadOnly or RiskTier.L3_Forbidden) return "仅定位查看";
            if (Item.SpecialHandler == SpecialHandlerKind.WindowsOld) return "引导系统工具";
            if (Item.SpecialHandler == SpecialHandlerKind.RecycleBin) return "独立清空回收站（不可恢复）";
            if (Item.SpecialHandler == SpecialHandlerKind.DismComponentStore) return "系统组件维护（不可恢复）";
            if (Item.SpecialHandler == SpecialHandlerKind.VssShadowStorage) return "仅删最旧还原点（不可恢复）";
            if (Item.SpecialHandler == SpecialHandlerKind.WindowsUpdateDownload) return "系统更新维护（不可恢复）";
            if (Item.SpecialHandler == SpecialHandlerKind.DeliveryOptimization) return "传递优化维护（不可恢复）";
            if (Item.RequiresElevation) return "需管理员权限";
            return "默认可回收";
        }
    }

    public string ActionChipTone
    {
        get
        {
            if (_isExcluded || _isRetainedDuplicateCopy || !Item.IsDeletable || Item.Tier is RiskTier.L0_ReadOnly or RiskTier.L3_Forbidden)
                return "Neutral";
            if (Item.SpecialHandler is SpecialHandlerKind.RecycleBin
                or SpecialHandlerKind.DismComponentStore
                or SpecialHandlerKind.VssShadowStorage
                or SpecialHandlerKind.WindowsUpdateDownload
                or SpecialHandlerKind.DeliveryOptimization)
                return "Danger";
            if (Item.SpecialHandler == SpecialHandlerKind.WindowsOld || Item.RequiresElevation || Item.Tier == RiskTier.L2_SystemOrConfirm)
                return "Warn";
            return "Ok";
        }
    }

    public string ActionShortLabel
    {
        get
        {
            if (_isExcluded) return "已排除";
            if (_isRetainedDuplicateCopy) return "保留副本";
            if (!Item.IsDeletable || Item.Tier is RiskTier.L0_ReadOnly or RiskTier.L3_Forbidden) return "仅定位查看";
            return Item.SpecialHandler switch
            {
                SpecialHandlerKind.WindowsOld => "引导系统工具",
                SpecialHandlerKind.RecycleBin => "清空 · 不可恢复",
                SpecialHandlerKind.DismComponentStore => "组件维护 · 不可恢复",
                SpecialHandlerKind.VssShadowStorage => "删最旧 · 不可恢复",
                SpecialHandlerKind.WindowsUpdateDownload => "需管理员 · 不可恢复",
                SpecialHandlerKind.DeliveryOptimization => "传递优化 · 不可恢复",
                _ when Item.RequiresElevation => "需管理员",
                _ when Item.Tier == RiskTier.L2_SystemOrConfirm => "移入回收站 · 需核实",
                _ => "移入回收站"
            };
        }
    }

    public bool IsMaintenanceItem => Item.SpecialHandler != SpecialHandlerKind.None;

    public bool CanExcludeThisItem => !IsMaintenanceItem && !string.IsNullOrWhiteSpace(Item.TargetPath);

    public bool CanExcludeParentFolder => !IsMaintenanceItem && GetSafeParentDirectory(Item.TargetPath) != null;

    public string FormattedSize => AuditReportWriter.FormatBytes(Item.EstimatedBytes);

    public string FormattedAllocatedSize => Item.AllocatedBytes.HasValue
        ? AuditReportWriter.FormatBytes(Item.AllocatedBytes.Value)
        : FormattedSize;

    public string FriendlyPathDisplay
    {
        get
        {
            if (Item.SpecialHandler == SpecialHandlerKind.RecycleBin && !string.IsNullOrWhiteSpace(Item.TargetPath))
            {
                string drive = Item.TargetPath.Length >= 1 && char.IsLetter(Item.TargetPath[0])
                    ? $"{char.ToUpperInvariant(Item.TargetPath[0])}"
                    : "目标";
                return $"{drive} 盘回收站";
            }
            if (Item.SpecialHandler == SpecialHandlerKind.VssShadowStorage && !string.IsNullOrWhiteSpace(Item.TargetPath))
            {
                string drive = Item.TargetPath.Length >= 1 && char.IsLetter(Item.TargetPath[0])
                    ? $"{char.ToUpperInvariant(Item.TargetPath[0])}"
                    : "目标";
                return $"{drive} 盘最旧系统还原点";
            }
            return Item.TargetPath;
        }
    }

    public static string? GetSafeParentDirectory(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        string trimmed = path.Trim().TrimEnd('\\', '/');
        int idx = trimmed.LastIndexOf('\\');
        if (idx <= 0) return null;
        string parent = trimmed[..idx];
        return IsDriveRootString(parent) ? null : parent;
    }

    public static bool IsDriveRootString(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string trimmed = path.Trim().TrimEnd('\\', '/');
        return trimmed.Length == 2 && char.IsLetter(trimmed[0]) && trimmed[1] == ':';
    }
    public string SourceBadge => Item.DataSource switch
    {
        "BuiltInInventory" => "内置索引",
        "SpaceSniffer" => "SpaceSniffer",
        _ => "规则"
    };
    public string ElevationNote => Item.RequiresElevation ? "需管理员" : "标准权限";
}

public sealed class SpaceSnifferEntryRow
{
    public SpaceSnifferEntryRow(SpaceSnifferEntry entry)
    {
        Entry = entry;
    }

    public SpaceSnifferEntry Entry { get; }
    public long SortBytes => Math.Max(0L, Entry.DiskSizeBytes);
    public string KindLabel => Entry.IsDirectory ? "目录" : "文件";
    public string FormattedSize => AuditReportWriter.FormatBytes(Entry.DiskSizeBytes);
}

public sealed class IndexedEntryRow
{
    public IndexedEntryRow(IndexedVolumeEntry entry)
    {
        Entry = entry;
    }

    public IndexedVolumeEntry Entry { get; }
    public long SortBytes => Math.Max(0L, Entry.LogicalBytes);
    public string KindLabel => Entry.IsDirectory ? "目录" : "文件";
    public string FormattedLogicalSize => AuditReportWriter.FormatBytes(Entry.LogicalBytes);
    public string FormattedAllocatedSize => Entry.IsAllocatedKnown
        ? AuditReportWriter.FormatBytes(Entry.AllocatedBytes)
        : "未知";
    public string TagsText => Entry.Tags.Count > 0 ? string.Join(" · ", Entry.Tags) : string.Empty;
    public string StatusText => Entry.IsProtected ? (Entry.ProtectionReason ?? "受保护") : "可分析";
}

public sealed class DuplicateRowViewModel : ObservableObject
{
    private readonly Func<string, bool, bool> _syncByPath;
    private bool _isSelected;
    private bool _isRetained;
    private bool _isExcluded;
    private bool _isHardLinkAliasOfRetained;
    private string? _nonDeletableReason;

    public DuplicateRowViewModel(
        string groupHashShort,
        string fullSha256,
        long fileSizeBytes,
        long groupWastedBytes,
        DuplicateFileEntry entry,
        bool isPrimaryRetainedCopy,
        Func<string, bool, bool> syncByPath,
        string? nonDeletableReason = null)
    {
        GroupHashShort = groupHashShort;
        FullSha256 = fullSha256;
        FileSizeBytes = fileSizeBytes;
        GroupWastedBytes = groupWastedBytes;
        Entry = entry;
        _isRetained = isPrimaryRetainedCopy;
        _syncByPath = syncByPath;
        _nonDeletableReason = nonDeletableReason;
    }

    public string GroupHashShort { get; }
    public string FullSha256 { get; }
    public long FileSizeBytes { get; }
    public long SortBytes => Math.Max(0L, FileSizeBytes);
    public long GroupWastedBytes { get; }
    public DuplicateFileEntry Entry { get; }
    public bool IsPrimaryRetainedCopy => _isRetained;
    public bool CanMarkRetained => !_isRetained;

    public bool IsExcluded
    {
        get => _isExcluded;
        set
        {
            if (SetProperty(ref _isExcluded, value))
            {
                OnPropertyChanged(nameof(CanSelect));
                OnPropertyChanged(nameof(StatusBadge));
                OnPropertyChanged(nameof(StatusChipTone));
                OnPropertyChanged(nameof(StatusBackground));
                OnPropertyChanged(nameof(StatusForeground));
                if (value && _isSelected)
                {
                    _isSelected = false;
                    OnPropertyChanged(nameof(IsSelected));
                }
            }
        }
    }

    public bool IsHardLinkAliasOfRetained
    {
        get => _isHardLinkAliasOfRetained;
        set
        {
            if (SetProperty(ref _isHardLinkAliasOfRetained, value))
            {
                OnPropertyChanged(nameof(CanSelect));
                OnPropertyChanged(nameof(StatusBadge));
                OnPropertyChanged(nameof(StatusChipTone));
                OnPropertyChanged(nameof(StatusBackground));
                OnPropertyChanged(nameof(StatusForeground));
                if (value && _isSelected)
                {
                    _isSelected = false;
                    OnPropertyChanged(nameof(IsSelected));
                }
            }
        }
    }

    public string? NonDeletableReason
    {
        get => _nonDeletableReason;
        set
        {
            if (SetProperty(ref _nonDeletableReason, value))
            {
                OnPropertyChanged(nameof(CanSelect));
                OnPropertyChanged(nameof(StatusBadge));
                OnPropertyChanged(nameof(StatusChipTone));
                OnPropertyChanged(nameof(StatusBackground));
                OnPropertyChanged(nameof(StatusForeground));
                if (!string.IsNullOrEmpty(value) && _isSelected)
                {
                    _isSelected = false;
                    OnPropertyChanged(nameof(IsSelected));
                }
            }
        }
    }

    public void SetRetained(bool retained)
    {
        if (SetProperty(ref _isRetained, retained, nameof(IsPrimaryRetainedCopy)))
        {
            OnPropertyChanged(nameof(CanSelect));
            OnPropertyChanged(nameof(CanMarkRetained));
            OnPropertyChanged(nameof(StatusBadge));
            OnPropertyChanged(nameof(StatusChipTone));
            OnPropertyChanged(nameof(StatusBackground));
            OnPropertyChanged(nameof(StatusForeground));
            if (retained && _isSelected)
            {
                _isSelected = false;
                OnPropertyChanged(nameof(IsSelected));
            }
        }
    }

    public bool CanSelect =>
        !Entry.IsInProtectedPersonalPath &&
        !_isRetained &&
        !_isExcluded &&
        !_isHardLinkAliasOfRetained &&
        string.IsNullOrEmpty(_nonDeletableReason);

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (value == _isSelected) return;
            if (value && !CanSelect)
            {
                OnPropertyChanged(nameof(IsSelected));
                return;
            }
            bool accepted = _syncByPath(Entry.FullPath, value);
            if (accepted)
            {
                _isSelected = value;
            }
            OnPropertyChanged(nameof(IsSelected));
        }
    }

    public string FormattedSize => AuditReportWriter.FormatBytes(FileSizeBytes);

    public string StatusBadge
    {
        get
        {
            if (Entry.IsInProtectedPersonalPath) return "个人目录受保护";
            if (_isRetained) return "保留副本（不删）";
            if (_isHardLinkAliasOfRetained) return "与保留副本为同一物理文件（硬链接）";
            if (_isExcluded) return "已排除";
            if (!string.IsNullOrEmpty(_nonDeletableReason)) return _nonDeletableReason!;
            if (Entry.LinkCount > 1) return $"含硬链接别名 ({Entry.LinkCount})";
            return "可核实清理（建议回收）";
        }
    }

    public string StatusChipTone =>
        Entry.IsInProtectedPersonalPath || !string.IsNullOrEmpty(_nonDeletableReason)
            ? "Danger"
            : _isRetained
                ? "Ok"
                : _isHardLinkAliasOfRetained || _isExcluded
                    ? "Neutral"
                    : "Warn";

    public string StatusBackground =>
        Entry.IsInProtectedPersonalPath || !string.IsNullOrEmpty(_nonDeletableReason)
            ? "#FEE2E2"
            : _isRetained || _isHardLinkAliasOfRetained || _isExcluded
                ? "#F1F5F9"
                : "#FEF3C7";

    public string StatusForeground =>
        Entry.IsInProtectedPersonalPath || !string.IsNullOrEmpty(_nonDeletableReason)
            ? "#991B1B"
            : _isRetained || _isHardLinkAliasOfRetained || _isExcluded
                ? "#475569"
                : "#92400E";

    public void SetSelectedWithoutSync(bool selected)
    {
        bool effective = CanSelect && selected;
        SetProperty(ref _isSelected, effective, nameof(IsSelected));
    }
}

public sealed class DeadFileRowViewModel : ObservableObject
{
    private readonly Func<string, bool, bool> _syncByPath;
    private bool _isSelected;
    private bool _isRetainedDuplicateCopy;
    private bool _isExcluded;

    public DeadFileRowViewModel(
        DeadFileCandidate candidate,
        Func<string, bool, bool> syncByPath)
    {
        Candidate = candidate;
        _syncByPath = syncByPath;
    }

    public DeadFileCandidate Candidate { get; }
    public long SortBytes => Math.Max(0L, Candidate.SizeBytes);

    public bool IsRetainedDuplicateCopy
    {
        get => _isRetainedDuplicateCopy;
        set
        {
            if (SetProperty(ref _isRetainedDuplicateCopy, value))
            {
                OnPropertyChanged(nameof(CanSelect));
                OnPropertyChanged(nameof(DeletableBadge));
                OnPropertyChanged(nameof(StatusChipTone));
                if (value && _isSelected)
                {
                    _isSelected = false;
                    OnPropertyChanged(nameof(IsSelected));
                }
            }
        }
    }

    public bool IsExcluded
    {
        get => _isExcluded;
        set
        {
            if (SetProperty(ref _isExcluded, value))
            {
                OnPropertyChanged(nameof(CanSelect));
                OnPropertyChanged(nameof(DeletableBadge));
                OnPropertyChanged(nameof(StatusChipTone));
                if (value && _isSelected)
                {
                    _isSelected = false;
                    OnPropertyChanged(nameof(IsSelected));
                }
            }
        }
    }

    public bool CanSelect => Candidate.IsDeletable && !Candidate.IsActiveOrGrowing && !_isRetainedDuplicateCopy && !_isExcluded;

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (value == _isSelected) return;
            if (value && !CanSelect)
            {
                OnPropertyChanged(nameof(IsSelected));
                return;
            }
            bool accepted = _syncByPath(Candidate.FullPath, value);
            if (accepted)
            {
                _isSelected = value;
            }
            OnPropertyChanged(nameof(IsSelected));
        }
    }

    public string FormattedSize => AuditReportWriter.FormatBytes(Candidate.SizeBytes);
    public string LastWriteLocal => Candidate.LastWriteTimeUtc.ToLocalTime().ToString("yyyy-MM-dd");
    public string DeletableBadge => _isRetainedDuplicateCopy
        ? "保留副本（不删）"
        : _isExcluded
            ? "已排除"
            : Candidate.IsActiveOrGrowing
                ? "正在写入/活跃（仅查看）"
                : Candidate.IsDeletable ? "可人工核实" : "仅查看（受保护）";

    public string StatusChipTone => _isRetainedDuplicateCopy
        ? "Ok"
        : CanSelect
            ? "Warn"
            : "Neutral";

    public void SetSelectedWithoutSync(bool selected)
    {
        bool effective = CanSelect && selected;
        SetProperty(ref _isSelected, effective, nameof(IsSelected));
    }
}

public sealed class ExternalToolRowViewModel
{
    public ExternalToolRowViewModel(ExternalToolInfo tool) => Tool = tool;

    public ExternalToolInfo Tool { get; }
    public string StatusText => Tool.IsInstalled ? "已安装" : "未安装";
    public string StatusChipTone => Tool.IsInstalled ? "Ok" : "Neutral";
    public string StatusBackground => Tool.IsInstalled ? "#DCFCE7" : "#F1F5F9";
    public string StatusForeground => Tool.IsInstalled ? "#166534" : "#64748B";
    public bool CanLaunch => Tool.IsInstalled && !string.IsNullOrWhiteSpace(Tool.LaunchUriOrCommand);
}

public sealed class RankingItemViewModel
{
    public required string Title { get; init; }
    public required string Subtitle { get; init; }
    public required string ValueText { get; init; }
    public required string Badge { get; init; }
}

public sealed class AuditItemRowViewModel
{
    public AuditItemRowViewModel(CleanupExecutionItemResult item)
    {
        Item = item ?? throw new ArgumentNullException(nameof(item));
        FileDetailsLines = (item.FileDetails ?? [])
            .Select(d =>
            {
                string modeLabel = d.Mode == DeletionMode.MoveToRecycleBin
                    ? "[移入回收站-可还原]"
                    : "[永久删除-不可恢复]";
                return $"{modeLabel} {AuditReportWriter.FormatBytes(d.SizeBytes)} · {d.CanonicalPath}";
            })
            .ToArray();
    }

    public CleanupExecutionItemResult Item { get; }
    public IReadOnlyList<string> FileDetailsLines { get; }
    public bool HasFileDetails => FileDetailsLines.Count > 0;

    public bool IsMixed =>
        (Item.RecycledFiles > 0 && Item.PermanentDeletedFiles > 0) ||
        Item.Status.Contains("Mixed", StringComparison.OrdinalIgnoreCase);

    public bool HasAlert =>
        Item.IsReclaimedBytesUnknown ||
        Item.IsAfterBytesUnknown ||
        Item.Status.Contains("RestoreWarning", StringComparison.OrdinalIgnoreCase) ||
        Item.Status.Contains("Failed", StringComparison.OrdinalIgnoreCase) ||
        Item.Status.Contains("Partial", StringComparison.OrdinalIgnoreCase) ||
        Item.Status.Contains("Unknown", StringComparison.OrdinalIgnoreCase) ||
        Item.Status.StartsWith("Blocked", StringComparison.OrdinalIgnoreCase) ||
        Item.Status.StartsWith("CleanedAfterQuery", StringComparison.OrdinalIgnoreCase);

    public string StatusChipTone
    {
        get
        {
            if (Item.Status.StartsWith("Failed", StringComparison.OrdinalIgnoreCase) ||
                Item.Status is "RecycleFailedOrSkipped" or "PartialFailed")
                return "Danger";
            if (HasAlert ||
                Item.Status.StartsWith("Blocked", StringComparison.OrdinalIgnoreCase) ||
                Item.Status.StartsWith("Skipped", StringComparison.OrdinalIgnoreCase) ||
                Item.Status is "Cancelled" or "PartialCancelled" or "PartialCleaned" or "PartialMixedCleaned")
                return "Warn";
            if (Item.Status is "Cleaned" or "Recycled" or "MixedCleaned" or "GuidedExternalLaunch")
                return "Ok";
            return "Neutral";
        }
    }

    public string StatusDisplay => Item.Status switch
    {
        "DryRun" => "仅模拟预览",
        "Cleaned" => "已清理",
        "Recycled" => "已移入回收站",
        "MixedCleaned" => "混合完成",
        "PartialMixedCleaned" => "部分混合完成",
        "PartialCleaned" => "部分完成",
        "PartialCancelled" => "取消(部分完成)",
        "PartialFailed" => "异常(部分完成)",
        "Cancelled" => "已取消",
        "NotStarted" => "未开始",
        "GuidedExternalLaunch" => "已引导系统工具",
        "GuidanceOnly" => "需手动操作",
        "CleanedAfterQueryCancelled" => "已执行(后查取消/未知)",
        "CleanedAfterQueryTimeout" => "已执行(后查超时/未知)",
        "CleanedAfterQueryFailed" => "已执行(后查异常/未知)",
        "CleanedAfterQueryUnknown" => "已执行(释放量未知)",
        "CleanedWithServiceRestoreWarning" => "已清理(服务恢复告警)",
        "CancelledWithServiceRestoreWarning" => "已取消(服务恢复告警)",
        "FailedServiceQuery" => "服务查询失败，未执行",
        "FailedServiceQueryTimeout" => "服务查询超时，未执行",
        "FailedServiceStateUnknown" => "服务状态不明，未执行",
        "FailedServiceStop" => "停止服务失败，未执行",
        "FailedServiceStopTimeout" => "停止服务超时，未执行",
        "FailedServiceStopIncomplete" => "服务未确认停止，未执行",
        "FailedServiceStopUnconfirmed" => "停止状态未确认，未执行",
        "FailedServiceRestore" => "服务恢复失败",
        "FailedTimeout" => "执行超时",
        "Failed" => "执行失败",
        "RecycleFailedOrSkipped" => "回收失败/跳过",
        "SkippedLocked" => "跳过(锁定/不可读)",
        "SkippedLongPath" => "跳过(超长路径)",
        "SkippedModifiedOrLocked" => "跳过(变更/锁定)",
        "SkippedEmptyOrRetained" => "跳过(空/保留)",
        "SkippedRetainedCopyMissing" => "跳过(保留副本缺失)",
        "SkippedRetainedCopyChanged" => "跳过(保留副本变更)",
        "BlockedReadOnlyDiagnosticBuild" => "只读版已阻断，未执行",
        "BlockedNoApprovedPlan" => "缺少批准计划，未执行",
        "BlockedPlanNotApproved" => "计划未经批准，未执行",
        "BlockedPlanPolicyMismatch" => "策略不一致已拦截",
        "BlockedAuditDestinationUnavailable" => "审计目录不可写，未执行",
        _ when Item.Status.StartsWith("Failed", StringComparison.OrdinalIgnoreCase) => $"执行失败({Item.Status})",
        _ when Item.Status.StartsWith("Blocked", StringComparison.OrdinalIgnoreCase) => $"安全拦截({Item.Status})",
        _ when Item.Status.StartsWith("Skipped", StringComparison.OrdinalIgnoreCase) => $"已跳过({Item.Status})",
        _ => Item.Status
    };

    public string ActionSummaryDisplay
    {
        get
        {
            if (IsMixed)
            {
                return $"混合：回收 {Item.RecycledFiles} / 永久 {Item.PermanentDeletedFiles}";
            }

            if (Item.Status == "DryRun")
            {
                return "仅模拟（未执行写入）";
            }

            if (Item.Status is "GuidedExternalLaunch" or "GuidanceOnly")
            {
                return "引导系统工具";
            }

            if (Item.DeletedFiles == 0 && !Item.Status.StartsWith("Cleaned", StringComparison.OrdinalIgnoreCase) &&
                (Item.Status.StartsWith("Failed", StringComparison.OrdinalIgnoreCase) ||
                 Item.Status.StartsWith("Blocked", StringComparison.OrdinalIgnoreCase) ||
                 Item.Status.StartsWith("Skipped", StringComparison.OrdinalIgnoreCase) ||
                 Item.Status is "NotStarted" or "Cancelled"))
            {
                return "未执行（无文件变更）";
            }

            return Item.EffectiveMode == DeletionMode.MoveToRecycleBin
                ? "移入回收站（可还原）"
                : "永久删除（不可恢复）";
        }
    }

    public string AfterBytesDisplay => Item.IsAfterBytesUnknown
        ? "未知"
        : AuditReportWriter.FormatBytes(Item.AfterBytes);

    public string ReclaimedBytesDisplay => Item.IsReclaimedBytesUnknown
        ? "未知"
        : AuditReportWriter.FormatBytes(Item.ReclaimedBytes);

    public string DetailSummary => HasFileDetails
        ? $"逐文件动作明细（共 {FileDetailsLines.Count} 项） · {Item.Message}"
        : Item.Message;
}

public sealed class AuditHistoryEntry
{
    public required DateTime TimestampUtc { get; init; }
    public required string TargetDriveRoot { get; init; }
    public required bool IsDryRun { get; init; }
    public required bool WasCancelled { get; init; }
    public required string SummaryText { get; init; }
    public string? MarkdownReportPath { get; init; }

    public string DisplayTitle =>
        $"{TimestampUtc.ToLocalTime():HH:mm:ss} · {TargetDriveRoot} · {(IsDryRun ? "只读预览" : "执行")}{(WasCancelled ? "(已取消)" : string.Empty)}";
}

public enum BatchSplitChoice
{
    None,
    OrdinaryOnly,
    MaintenanceOnly
}

public sealed class ConfirmationDialogModel
{
    public required string TargetDriveRoot { get; init; }
    public required int SelectedCount { get; init; }
    public required long EstimatedReclaimBytes { get; init; }
    public required IReadOnlyList<ScanCandidateItem> HighRiskItems { get; init; }
    public required IReadOnlyList<ScanCandidateItem> ElevationRequiredItems { get; init; }
    public required bool IsProcessElevated { get; init; }

    // P1-05: Strict read-only review mode (cannot toggle into live delete!)
    public bool IsReadOnlyReview { get; init; }
    public bool IsReadOnlyDiagnosticBuild { get; init; }
    public CleanupPlan? Plan { get; init; }
    public Func<bool, bool, CleanupPlan>? PreviewPolicyPlan { get; init; }
    public string VolumeLabel { get; init; } = string.Empty;
    public DateTime? ScanTimestampUtc { get; init; }

    // M3: Centered batch-split support when ordinary recycle + irreversible maintenance are mixed
    public bool HasMixBatchConflict { get; init; }
    public IReadOnlyList<ScanCandidateItem> SelectedItemsSnapshot { get; init; } = [];
    public BatchSplitChoice ChosenBatchSplit { get; set; } = BatchSplitChoice.None;
    public Action? ExportReadOnlyReportAction { get; init; }

    // Default safe recoverable mode (MoveToRecycleBin)
    public DeletionMode L1DeletionMode { get; set; } = DeletionMode.MoveToRecycleBin;
    public DeletionMode L2DeletionMode { get; set; } = DeletionMode.MoveToRecycleBin;
    public bool AllowPermanentFallbackForLongPaths { get; set; }
    public bool ExplicitPermanentVerifiedCacheConfirmed { get; set; }
    public bool ExplicitHighRiskConfirmed { get; set; }
    public bool IsDryRun { get; set; }

    public bool HasHighRiskItems => HighRiskItems.Count > 0;
    public bool HasElevationRequiredWithoutAdmin => !IsProcessElevated && ElevationRequiredItems.Count > 0;
    public bool ProceedsToExecution { get; set; }
}

public sealed class AppBreakdownDisplayRow
{
    public AppBreakdownDisplayRow(AppSpaceBreakdown item, double percent, int colorSlot)
    {
        Item = item ?? throw new ArgumentNullException(nameof(item));
        Percent = Math.Clamp(percent, 0.0, 100.0);
        ColorSlot = Math.Clamp(colorSlot, 0, 4);
    }

    public AppSpaceBreakdown Item { get; }
    public string AppName => Item.AppName;
    public string SourceCategory => Item.SourceCategory;
    public long AllocatedBytes => Item.AllocatedBytes;
    public long LogicalBytes => Item.LogicalBytes;
    public long SortBytes => Item.AllocatedBytes > 0 ? Item.AllocatedBytes : Item.LogicalBytes;
    public int ItemCount => Item.ItemCount;
    public string ItemCountDisplay => Item.ItemCount.ToString("N0");
    public string FormattedAllocatedSize => AuditReportWriter.FormatBytes(Item.AllocatedBytes);
    public string FormattedLogicalSize => AuditReportWriter.FormatBytes(Item.LogicalBytes);
    public double Percent { get; }
    public string PercentText => $"{Percent:F1}%";
    public int ColorSlot { get; }
}

public sealed class SmallFileClusterDisplayRow
{
    public SmallFileClusterDisplayRow(SmallFileCluster cluster)
    {
        Cluster = cluster ?? throw new ArgumentNullException(nameof(cluster));
    }

    public SmallFileCluster Cluster { get; }
    public string DisplayName => Cluster.DisplayName;
    public int FileCount => Cluster.FileCount;
    public string FileCountDisplay => Cluster.FileCount.ToString("N0");
    public long SortBytes => Math.Max(0L, Cluster.LogicalBytes);
    public string FormattedLogicalSize => AuditReportWriter.FormatBytes(Cluster.LogicalBytes);
    public string OwnerApp => Cluster.OwnerApp;
    public string Explanation => Cluster.Explanation;
    public string RootPath => Cluster.RootPath;
}

public sealed class DuplicateDirectoryDisplayRow
{
    public DuplicateDirectoryDisplayRow(DuplicateDirectoryGroup group)
    {
        Group = group ?? throw new ArgumentNullException(nameof(group));
    }

    public DuplicateDirectoryGroup Group { get; }
    public string PrimaryPath => Group.PrimaryPath;
    public bool IsExactMatch => Group.IsExactMatch;
    public string MatchBadgeText => Group.IsExactMatch ? "完全一致" : "部分重叠";
    public string MatchBadgeTone => Group.IsExactMatch ? "Warn" : "Neutral";
    public int SharedFileCount => Group.SharedFileCount;
    public string SharedBytesText => AuditReportWriter.FormatBytes(Group.SharedBytes);
    public string OverlapSummary => Group.OverlapSummary;
}

public sealed class StageStatusDisplayRow
{
    public StageStatusDisplayRow(StageStatusInfo stage)
    {
        Stage = stage ?? throw new ArgumentNullException(nameof(stage));
    }

    public StageStatusInfo Stage { get; }
    public string DisplayName => Stage.DisplayName;
    public string Message => Stage.Message;

    public string StateBadgeText => Stage.State switch
    {
        ScanStageState.Running => "运行中",
        ScanStageState.Completed => "已完成",
        ScanStageState.PartialCompleted => "部分完成",
        ScanStageState.TimedOut => "已超时",
        ScanStageState.Failed => "失败",
        ScanStageState.AccessDenied => "无权限",
        ScanStageState.Cancelled => "已取消",
        ScanStageState.NotEnabled => "未启用",
        ScanStageState.EmptyResult => "无结果",
        _ => Stage.State.ToString()
    };

    public string StateBadgeTone => Stage.State switch
    {
        ScanStageState.Completed => "Ok",
        ScanStageState.PartialCompleted or ScanStageState.TimedOut or ScanStageState.EmptyResult or ScanStageState.AccessDenied => "Warn",
        ScanStageState.Failed => "Danger",
        _ => "Neutral"
    };

    public string DurationText => Stage.DurationMs switch
    {
        <= 0 => "—",
        < 1000 => $"{Stage.DurationMs} ms",
        < 60_000 => $"{Stage.DurationMs / 1000.0:F2} s",
        _ => TimeSpan.FromMilliseconds(Stage.DurationMs).ToString(@"mm\:ss")
    };
}
