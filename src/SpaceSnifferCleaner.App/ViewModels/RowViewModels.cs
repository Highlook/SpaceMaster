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

public sealed class DriveOption : ObservableObject
{
    private bool _isSelected;

    public required string DriveRoot { get; init; }
    public required string DriveLetter { get; init; }
    public required string VolumeLabel { get; init; }
    public required string DriveTypeName { get; init; }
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

    public string CardBorderBrush => IsSelected ? "#0284C7" : "#CBD5E1";
    public string CardBackground => IsSelected ? "#E0F2FE" : "#F8FAFC";
    public string SelectionBadgeText => IsSelected ? "当前目标" : RoleBadge;

    public long UsedBytes => Math.Max(0L, TotalBytes - FreeBytes);
    public double UsedPercent => TotalBytes > 0 ? Math.Clamp(UsedBytes * 100.0 / TotalBytes, 0, 100) : 0;
    public string RoleBadge => IsSystemDrive ? "系统盘" : "数据盘";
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

    public CandidateRowViewModel(
        ScanCandidateItem item,
        Func<CandidateRowViewModel, bool, bool> onSelectionRequested,
        bool initialSelected = false,
        bool isExcluded = false)
    {
        Item = item;
        _onSelectionRequested = onSelectionRequested;
        _isExcluded = isExcluded;
        _isSelected = item.IsDeletable && !isExcluded && initialSelected;
    }

    public ScanCandidateItem Item { get; }

    // Numeric property for exact DataGrid sorting (never sort FormattedSize string!)
    public long SortBytes => Math.Max(0L, Item.EstimatedBytes);

    public bool CanSelect => Item.IsDeletable && !_isExcluded && !Item.IsRetainedDuplicateCopy;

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
            if (Item.IsRetainedDuplicateCopy) return "保留副本";
            if (!Item.IsDeletable || Item.Tier is RiskTier.L0_ReadOnly or RiskTier.L3_Forbidden) return "仅定位查看";
            if (Item.SpecialHandler == SpecialHandlerKind.WindowsOld) return "引导系统工具";
            if (Item.SpecialHandler == SpecialHandlerKind.RecycleBin) return "独立清空回收站";
            if (Item.SpecialHandler == SpecialHandlerKind.DismComponentStore) return "系统组件维护";
            if (Item.SpecialHandler == SpecialHandlerKind.VssShadowStorage) return "仅删最旧还原点";
            if (Item.RequiresElevation) return "需管理员权限";
            return "默认可回收";
        }
    }

    public string FormattedSize => AuditReportWriter.FormatBytes(Item.EstimatedBytes);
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

    public DuplicateRowViewModel(
        string groupHashShort,
        string fullSha256,
        long fileSizeBytes,
        long groupWastedBytes,
        DuplicateFileEntry entry,
        bool isPrimaryRetainedCopy,
        Func<string, bool, bool> syncByPath)
    {
        GroupHashShort = groupHashShort;
        FullSha256 = fullSha256;
        FileSizeBytes = fileSizeBytes;
        GroupWastedBytes = groupWastedBytes;
        Entry = entry;
        _isRetained = isPrimaryRetainedCopy;
        _syncByPath = syncByPath;
    }

    public string GroupHashShort { get; }
    public string FullSha256 { get; }
    public long FileSizeBytes { get; }
    public long SortBytes => Math.Max(0L, FileSizeBytes);
    public long GroupWastedBytes { get; }
    public DuplicateFileEntry Entry { get; }
    public bool IsPrimaryRetainedCopy => _isRetained;
    public bool CanMarkRetained => !_isRetained;

    public void SetRetained(bool retained)
    {
        if (SetProperty(ref _isRetained, retained, nameof(IsPrimaryRetainedCopy)))
        {
            OnPropertyChanged(nameof(CanSelect));
            OnPropertyChanged(nameof(CanMarkRetained));
            OnPropertyChanged(nameof(StatusBadge));
            OnPropertyChanged(nameof(StatusBackground));
            OnPropertyChanged(nameof(StatusForeground));
        }
    }

    public bool CanSelect => !Entry.IsInProtectedPersonalPath && !_isRetained;

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (value == _isSelected) return;
            bool accepted = CanSelect && _syncByPath(Entry.FullPath, value);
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
            if (Entry.LinkCount > 1) return $"含硬链接别名 ({Entry.LinkCount})";
            return IsPrimaryRetainedCopy ? "保留副本（不删）" : "可核实清理（建议回收）";
        }
    }

    public string StatusBackground => Entry.IsInProtectedPersonalPath
        ? "#FEE2E2"
        : IsPrimaryRetainedCopy ? "#F1F5F9" : "#FEF3C7";

    public string StatusForeground => Entry.IsInProtectedPersonalPath
        ? "#991B1B"
        : IsPrimaryRetainedCopy ? "#475569" : "#92400E";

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

    public DeadFileRowViewModel(
        DeadFileCandidate candidate,
        Func<string, bool, bool> syncByPath)
    {
        Candidate = candidate;
        _syncByPath = syncByPath;
    }

    public DeadFileCandidate Candidate { get; }
    public long SortBytes => Math.Max(0L, Candidate.SizeBytes);

    public bool CanSelect => Candidate.IsDeletable && !Candidate.IsActiveOrGrowing;

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (value == _isSelected) return;
            bool accepted = CanSelect && _syncByPath(Candidate.FullPath, value);
            if (accepted)
            {
                _isSelected = value;
            }
            OnPropertyChanged(nameof(IsSelected));
        }
    }

    public string FormattedSize => AuditReportWriter.FormatBytes(Candidate.SizeBytes);
    public string LastWriteLocal => Candidate.LastWriteTimeUtc.ToLocalTime().ToString("yyyy-MM-dd");
    public string DeletableBadge => Candidate.IsActiveOrGrowing
        ? "正在写入/活跃（仅查看）"
        : Candidate.IsDeletable ? "可人工核实" : "仅查看（受保护）";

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
    public CleanupPlan? Plan { get; init; }
    public string VolumeLabel { get; init; } = string.Empty;
    public DateTime? ScanTimestampUtc { get; init; }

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
