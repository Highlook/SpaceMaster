using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using SpaceSnifferCleaner.App.Themes;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.App;

public partial class ConfirmationDialog : Window
{
    private sealed record SummaryItemRow(
        string Name,
        string Detail,
        string FullPath,
        string SizeText,
        string ActionLabel,
        string ChipTone);

    private readonly ConfirmationDialogModel _model;
    private readonly bool _hasSpecialMaintenance;
    private readonly bool _isSpecialMaintenanceOnly;
    private readonly bool _isGuidedOnly;
    private readonly bool _hasActionableWork;
    private readonly bool _isRecycleBinOnly;
    private readonly string _driveLetter;
    private CleanupPlan? _currentPreviewPlan;
    private long _verifiedRebuildableCacheLogicalBytes;
    private long _verifiedRebuildableCacheAllocatedBytes;
    private bool _isInitializing;

    public ConfirmationDialog(ConfirmationDialogModel model)
    {
        _isInitializing = true;
        ThemeManager.EnsureWindowThemed(this);
        InitializeComponent();
        _model = model ?? throw new ArgumentNullException(nameof(model));

        var allItems = _model.SelectedItemsSnapshot.Count > 0
            ? _model.SelectedItemsSnapshot.ToList()
            : _model.HighRiskItems.ToList();
        CleanupPlan? plan = _model.Plan;
        _currentPreviewPlan = plan;

        _driveLetter = !string.IsNullOrWhiteSpace(_model.TargetDriveRoot) && char.IsLetter(_model.TargetDriveRoot[0])
            ? char.ToUpperInvariant(_model.TargetDriveRoot[0]).ToString()
            : "目标";

        bool hasRecycleBinEmpty = allItems.Any(i => i.SpecialHandler == SpecialHandlerKind.RecycleBin) ||
                                  (plan?.Items.Any(p => p.SpecialHandler == SpecialHandlerKind.RecycleBin || p.Category.Equals("RecycleBin", StringComparison.OrdinalIgnoreCase)) ?? false);
        bool hasVss = allItems.Any(i => i.SpecialHandler == SpecialHandlerKind.VssShadowStorage) ||
                      (plan?.Items.Any(p => p.SpecialHandler == SpecialHandlerKind.VssShadowStorage) ?? false);
        bool hasWindowsOld = allItems.Any(i => i.SpecialHandler == SpecialHandlerKind.WindowsOld) ||
                             (plan?.Items.Any(p => p.SpecialHandler == SpecialHandlerKind.WindowsOld) ?? false);
        bool hasDism = allItems.Any(i => i.SpecialHandler == SpecialHandlerKind.DismComponentStore) ||
                       (plan?.Items.Any(p => p.SpecialHandler == SpecialHandlerKind.DismComponentStore) ?? false);
        bool hasWuDownload = allItems.Any(i => i.SpecialHandler == SpecialHandlerKind.WindowsUpdateDownload) ||
                             (plan?.Items.Any(p => p.SpecialHandler == SpecialHandlerKind.WindowsUpdateDownload) ?? false);
        bool hasDeliveryOpt = allItems.Any(i => i.SpecialHandler == SpecialHandlerKind.DeliveryOptimization) ||
                              (plan?.Items.Any(p => p.SpecialHandler == SpecialHandlerKind.DeliveryOptimization) ?? false);

        _hasSpecialMaintenance = hasRecycleBinEmpty || hasVss || hasWindowsOld || hasDism || hasWuDownload || hasDeliveryOpt;
        bool hasOrdinaryNonMaintenanceFiles =
            (plan?.Items.Any(p => p.SpecialHandler == SpecialHandlerKind.None && p.ExpandedFiles.Count > 0) ?? false) ||
            (_model.HasMixBatchConflict && _model.SelectedItemsSnapshot.Any(i => i.SpecialHandler == SpecialHandlerKind.None));
        _isSpecialMaintenanceOnly = _hasSpecialMaintenance && !hasOrdinaryNonMaintenanceFiles;
        _isGuidedOnly = hasWindowsOld && !hasRecycleBinEmpty && !hasVss && !hasDism && !hasWuDownload && !hasDeliveryOpt && !hasOrdinaryNonMaintenanceFiles;
        _isRecycleBinOnly = hasRecycleBinEmpty && !hasVss && !hasWindowsOld && !hasDism && !hasWuDownload && !hasDeliveryOpt && !hasOrdinaryNonMaintenanceFiles;

        _hasActionableWork = _model.HasMixBatchConflict || (plan == null
            ? (_model.EstimatedReclaimBytes > 0 || _model.HasHighRiskItems)
            : (hasOrdinaryNonMaintenanceFiles ||
               plan.Items.Any(p => p.Disposition is PlannedItemDisposition.ReadyToExecute or PlannedItemDisposition.PendingConfirmation &&
                                   (p.ExpandedFiles.Count > 0 || p.SpecialHandler != SpecialHandlerKind.None))));

        TargetDriveText.Text = string.IsNullOrWhiteSpace(_model.VolumeLabel)
            ? _model.TargetDriveRoot
            : $"{_model.TargetDriveRoot} ({_model.VolumeLabel})";
        TargetDriveText.ToolTip = TargetDriveText.Text;
        System.Windows.Automation.AutomationProperties.SetName(TargetDriveText, $"目标盘符 {TargetDriveText.Text}");
        PreviewKeyDown += OnDialogPreviewKeyDown;
        Loaded += (_, _) =>
        {
            ApplyWorkAreaBounds(MonitorWorkAreaHelper.GetMonitorWorkAreaDip(this));
            CancelButton.Focus();
        };
        DpiChanged += (_, _) => ApplyWorkAreaBounds(MonitorWorkAreaHelper.GetMonitorWorkAreaDip(this));

        ScanMetaText.Text = _model.ScanTimestampUtc.HasValue
            ? $"扫描时间：{_model.ScanTimestampUtc.Value.ToLocalTime():yyyy-MM-dd HH:mm:ss} · 已选 {_model.SelectedCount} 项"
            : $"已选 {_model.SelectedCount} 项";

        if (_model.HasElevationRequiredWithoutAdmin)
        {
            ElevationWarningBanner.Visibility = Visibility.Visible;
            ElevationWarningText.Text =
                $"{_model.ElevationRequiredItems.Count} 项需管理员权限，当前为标准用户模式，这些项目将被安全跳过。";
        }

        if (_model.HasMixBatchConflict)
        {
            MixedBatchHintBanner.Visibility = Visibility.Visible;
        }

        if (_model.HasHighRiskItems && !_model.HasMixBatchConflict)
        {
            IReadOnlyList<ScanCandidateItem> displayedHighRisk = plan != null
                ? _model.HighRiskItems
                    .Where(h => plan.Items.Any(p =>
                        string.Equals(p.ItemId, h.Id, StringComparison.OrdinalIgnoreCase) &&
                        p.Disposition != PlannedItemDisposition.Blocked))
                    .ToArray()
                : _model.HighRiskItems;

            if (displayedHighRisk.Count > 0)
            {
                HighRiskPanel.Visibility = Visibility.Visible;
                HighRiskListBox.ItemsSource = displayedHighRisk
                    .Select(DescribeConsequence)
                    .ToArray();
            }
        }

        if (_model.IsReadOnlyReview)
        {
            Title = "只读核对计划 — SpaceMaster";
            DialogHeadingText.Text = "核对计划";
            CancelButton.Content = "关闭";
            ExecutionOptionsPanel.Visibility = Visibility.Collapsed;
            HighRiskCheckRow.Visibility = Visibility.Collapsed;
            HighRiskConfirmCheck.Visibility = Visibility.Collapsed;
            ReadOnlyFooterBadge.Visibility = _model.IsReadOnlyDiagnosticBuild ? Visibility.Visible : Visibility.Collapsed;
            ReadOnlyExportButton.Visibility = (_model.IsReadOnlyDiagnosticBuild && _model.ExportReadOnlyReportAction != null)
                ? Visibility.Visible
                : Visibility.Collapsed;

            ApplyStepPillVisuals(isConfirmStep: false);
            ConfirmButton.Content = _model.IsReadOnlyDiagnosticBuild
                ? "只读诊断版（不可执行）"
                : _hasActionableWork ? "继续执行确认" : "无可处理文件";
            ConfirmButton.IsEnabled = !_model.IsReadOnlyDiagnosticBuild && _hasActionableWork;
            ApplyButtonStyle("FluentPrimaryButton");
        }
        else
        {
            Title = _isSpecialMaintenanceOnly ? "独立系统维护确认 — SpaceMaster" : "执行确认 — SpaceMaster";
            DialogHeadingText.Text = _isGuidedOnly
                ? "引导系统工具"
                : _isSpecialMaintenanceOnly
                    ? "不可逆维护确认"
                    : "执行确认";
            CancelButton.Content = "返回";
            ApplyStepPillVisuals(isConfirmStep: true);

            ExecutionOptionsPanel.Visibility = _isSpecialMaintenanceOnly ? Visibility.Collapsed : Visibility.Visible;
            bool showHighRiskBox = _model.HasHighRiskItems && !_model.HasMixBatchConflict;
            HighRiskCheckRow.Visibility = showHighRiskBox ? Visibility.Visible : Visibility.Collapsed;
            HighRiskConfirmCheck.Visibility = showHighRiskBox ? Visibility.Visible : Visibility.Collapsed;
        }

        RefreshFromCurrentPolicy();
        _isInitializing = false;
    }

    private void ApplyStepPillVisuals(bool isConfirmStep)
    {
        if (isConfirmStep)
        {
            Step1Pill.SetResourceReference(Border.BackgroundProperty, "Brush.OkBg");
            Step1Pill.SetResourceReference(Border.BorderBrushProperty, "Brush.OkBorder");
            Step1PillText.SetResourceReference(TextBlock.ForegroundProperty, "Brush.OkText");

            Step2Pill.SetResourceReference(Border.BackgroundProperty, "Brush.AccentSubtle");
            Step2Pill.SetResourceReference(Border.BorderBrushProperty, "Brush.AccentBorder");
            Step2PillText.SetResourceReference(TextBlock.ForegroundProperty, "Brush.Accent");
            Step2PillText.FontWeight = FontWeights.SemiBold;
        }
        else
        {
            Step1Pill.SetResourceReference(Border.BackgroundProperty, "Brush.AccentSubtle");
            Step1Pill.SetResourceReference(Border.BorderBrushProperty, "Brush.AccentBorder");
            Step1PillText.SetResourceReference(TextBlock.ForegroundProperty, "Brush.Accent");

            Step2Pill.SetResourceReference(Border.BackgroundProperty, "Brush.BadgeBg");
            Step2Pill.BorderBrush = System.Windows.Media.Brushes.Transparent;
            Step2PillText.SetResourceReference(TextBlock.ForegroundProperty, "Brush.BadgeText");
            Step2PillText.FontWeight = FontWeights.Medium;
        }
    }

    private string DescribeConsequence(ScanCandidateItem h)
    {
        string action = h.SpecialHandler switch
        {
            SpecialHandlerKind.RecycleBin => $"清空 {_driveLetter} 盘回收站（不可恢复）",
            SpecialHandlerKind.VssShadowStorage => $"删除 {_driveLetter} 盘最旧还原点（不可恢复）",
            SpecialHandlerKind.WindowsOld => "仅引导打开系统磁盘清理工具",
            SpecialHandlerKind.DismComponentStore => "系统组件维护 /StartComponentCleanup（不可恢复）",
            SpecialHandlerKind.WindowsUpdateDownload => "清理 Windows 更新下载缓存（确认 wuauserv 停止后删除，不可恢复）",
            SpecialHandlerKind.DeliveryOptimization => "清理传递优化缓存（系统 API，不可恢复）",
            _ => "需人工核实"
        };
        string pathLabel = h.SpecialHandler == SpecialHandlerKind.RecycleBin
            ? $"{_driveLetter} 盘回收站"
            : h.TargetPath;
        return $"{action} · {h.DisplayName}（{AuditReportWriter.FormatBytes(h.EstimatedBytes)}）— {pathLabel}";
    }

    internal void ApplyWorkAreaBounds(Rect workAreaDip)
    {
        double maxW = Math.Max(520, workAreaDip.Width - 24);
        double maxH = Math.Max(380, workAreaDip.Height - 24);
        MaxWidth = maxW;
        MaxHeight = maxH;
        Width = Math.Min(Width, maxW);
        if (ActualHeight > maxH)
        {
            Height = maxH;
        }
    }

    private void OnDialogPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key is not (Key.Enter or Key.Return))
        {
            return;
        }

        // Enter/Return MUST NEVER trigger destructive execution from anywhere inside ConfirmationDialog.
        DependencyObject? focused = Keyboard.FocusedElement as DependencyObject ?? e.OriginalSource as DependencyObject;
        if (IsInsideElement(focused, CancelButton) ||
            IsInsideElement(focused, ReadOnlyExportButton) ||
            IsInsideExpanderHeader(focused))
        {
            return;
        }

        e.Handled = true;
    }

    private static bool IsInsideElement(DependencyObject? node, DependencyObject target)
    {
        while (node != null)
        {
            if (ReferenceEquals(node, target)) return true;
            node = VisualTreeHelper.GetParent(node);
        }
        return false;
    }

    private static bool IsInsideExpanderHeader(DependencyObject? node)
    {
        while (node != null)
        {
            if (node is ToggleButton tb && tb.TemplatedParent is Expander)
            {
                return true;
            }
            node = VisualTreeHelper.GetParent(node);
        }
        return false;
    }

    private void PolicyOptionChanged(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;
        RefreshFromCurrentPolicy();
    }

    private void RefreshFromCurrentPolicy()
    {
        bool highRisk = HighRiskConfirmCheck.IsChecked == true;
        bool perm = !_model.IsReadOnlyReview && PermanentVerifiedCacheCheck.IsChecked == true;

        _currentPreviewPlan = _model.PreviewPolicyPlan != null
            ? _model.PreviewPolicyPlan(highRisk, perm)
            : _model.Plan;

        CleanupPlan? plan = _currentPreviewPlan;
        bool useSnapshotMath = _model.HasMixBatchConflict || plan == null;

        long snapshotOrdinaryRebuildableLogical = _model.SelectedItemsSnapshot
            .Where(i => i.SpecialHandler == SpecialHandlerKind.None && i.IsRebuildable)
            .Sum(i => Math.Max(0L, i.EstimatedBytes));
        long snapshotOrdinaryRebuildableAllocated = _model.SelectedItemsSnapshot
            .Where(i => i.SpecialHandler == SpecialHandlerKind.None && i.IsRebuildable)
            .Sum(i => Math.Max(0L, i.AllocatedBytes ?? i.EstimatedBytes));
        long snapshotOrdinaryNonRebuildableLogical = _model.SelectedItemsSnapshot
            .Where(i => i.SpecialHandler == SpecialHandlerKind.None && !i.IsRebuildable)
            .Sum(i => Math.Max(0L, i.EstimatedBytes));
        long snapshotOrdinaryLogical = snapshotOrdinaryRebuildableLogical + snapshotOrdinaryNonRebuildableLogical;
        long snapshotOrdinaryAllocated = _model.SelectedItemsSnapshot
            .Where(i => i.SpecialHandler == SpecialHandlerKind.None)
            .Sum(i => Math.Max(0L, i.AllocatedBytes ?? i.EstimatedBytes));
        long snapshotMaintEstBytes = _model.SelectedItemsSnapshot
            .Where(i => i.SpecialHandler != SpecialHandlerKind.None)
            .Sum(i => Math.Max(0L, i.EstimatedBytes));

        long maintEstBytes = _model.HasMixBatchConflict
            ? snapshotMaintEstBytes
            : (plan?.Items.Where(p => p.SpecialHandler != SpecialHandlerKind.None).Sum(p => Math.Max(0L, p.RawBytes))
               ?? (snapshotMaintEstBytes > 0
                   ? snapshotMaintEstBytes
                   : _model.HighRiskItems.Where(i => i.SpecialHandler != SpecialHandlerKind.None).Sum(i => Math.Max(0L, i.EstimatedBytes))));

        long execBytes;
        long allocBytes;
        long recycleBytes;
        long immediateBytes;

        if (_model.HasMixBatchConflict)
        {
            execBytes = _model.SelectedItemsSnapshot.Sum(i => Math.Max(0L, i.EstimatedBytes));
            allocBytes = _model.SelectedItemsSnapshot.Sum(i => Math.Max(0L, i.AllocatedBytes ?? i.EstimatedBytes));
            recycleBytes = perm ? snapshotOrdinaryNonRebuildableLogical : snapshotOrdinaryLogical;
            immediateBytes = perm ? snapshotOrdinaryRebuildableLogical + maintEstBytes : maintEstBytes;
        }
        else if (plan != null)
        {
            execBytes = (_isSpecialMaintenanceOnly && plan.ExecutableUniqueBytes == 0 && maintEstBytes > 0)
                ? maintEstBytes
                : plan.ExecutableUniqueBytes;
            allocBytes = plan.Items
                .Where(p => p.Disposition == PlannedItemDisposition.ReadyToExecute)
                .SelectMany(p => p.ExpandedFiles)
                .Sum(f => Math.Max(0L, f.AllocatedBytes));
            recycleBytes = plan.PlannedRecycleBytes;
            immediateBytes = plan.PlannedImmediateReleaseBytes;
        }
        else
        {
            bool hasSnapshot = _model.SelectedItemsSnapshot.Count > 0;
            execBytes = hasSnapshot
                ? (_isSpecialMaintenanceOnly ? maintEstBytes : snapshotOrdinaryLogical)
                : Math.Max(0L, _model.EstimatedReclaimBytes);
            allocBytes = hasSnapshot
                ? (_isSpecialMaintenanceOnly ? maintEstBytes : snapshotOrdinaryAllocated)
                : 0L;
            recycleBytes = _isSpecialMaintenanceOnly
                ? 0L
                : (perm ? (hasSnapshot ? snapshotOrdinaryNonRebuildableLogical : execBytes) : (hasSnapshot ? snapshotOrdinaryLogical : execBytes));
            immediateBytes = _isSpecialMaintenanceOnly
                ? maintEstBytes
                : (perm && hasSnapshot ? snapshotOrdinaryRebuildableLogical : 0L);
        }

        if (useSnapshotMath)
        {
            _verifiedRebuildableCacheLogicalBytes = snapshotOrdinaryRebuildableLogical;
            _verifiedRebuildableCacheAllocatedBytes = snapshotOrdinaryRebuildableAllocated;
        }
        else
        {
            var verifiedFiles = plan!.Items
                .Where(p => p.Disposition == PlannedItemDisposition.ReadyToExecute)
                .SelectMany(p => p.ExpandedFiles)
                .Where(f => f.IsVerifiedRebuildableCache)
                .ToArray();
            _verifiedRebuildableCacheLogicalBytes = verifiedFiles.Sum(f => Math.Max(0L, f.SizeBytes));
            _verifiedRebuildableCacheAllocatedBytes = verifiedFiles.Sum(f => Math.Max(0L, f.AllocatedBytes));
        }

        ExecutableSizeText.Text = AuditReportWriter.FormatBytes(execBytes);
        ImmediateSizeText.Text = AuditReportWriter.FormatBytes(immediateBytes);
        RecycleSizeText.Text = AuditReportWriter.FormatBytes(recycleBytes);

        // Zero-filler metric card visibility & color tone
        if (_isSpecialMaintenanceOnly)
        {
            ExecutableLabelText.Text = "独立维护估算";
            ExecutableMetricCard.SetResourceReference(Border.BackgroundProperty, "Brush.DangerBg");
            ExecutableMetricCard.SetResourceReference(Border.BorderBrushProperty, "Brush.DangerBorder");
            ExecutableSizeText.SetResourceReference(TextBlock.ForegroundProperty, "Brush.DangerText");
            RecycleMetricCard.Visibility = Visibility.Collapsed;
            ImmediateMetricCard.Visibility = Visibility.Collapsed;
            MaintenanceModeCard.Visibility = Visibility.Visible;
            MaintenanceModeValueText.Text = _isGuidedOnly ? "仅引导系统工具" : "不经回收站 · 不可恢复";
            AllocatedSubText.Visibility = Visibility.Collapsed;
        }
        else
        {
            ExecutableLabelText.Text = "准备处理（逻辑）";
            ExecutableMetricCard.SetResourceReference(Border.BackgroundProperty, "Brush.ElevatedBg");
            ExecutableMetricCard.SetResourceReference(Border.BorderBrushProperty, "Brush.StrokeDivider");
            ExecutableSizeText.SetResourceReference(TextBlock.ForegroundProperty, "Brush.TextPrimary");
            AllocatedSubText.Text = allocBytes > 0 ? $"分配 {AuditReportWriter.FormatBytes(allocBytes)}" : string.Empty;
            AllocatedSubText.Visibility = allocBytes > 0 ? Visibility.Visible : Visibility.Collapsed;

            RecycleMetricCard.Visibility = recycleBytes > 0 ? Visibility.Visible : Visibility.Collapsed;
            ImmediateMetricCard.Visibility = Visibility.Visible;
            ImmediateMetricCard.SetResourceReference(Border.BackgroundProperty, immediateBytes > 0 ? "Brush.DangerBg" : "Brush.ElevatedBg");
            ImmediateMetricCard.SetResourceReference(Border.BorderBrushProperty, immediateBytes > 0 ? "Brush.DangerBorder" : "Brush.StrokeDivider");
            ImmediateSizeText.SetResourceReference(TextBlock.ForegroundProperty, immediateBytes > 0 ? "Brush.DangerText" : "Brush.TextPrimary");
            MaintenanceModeCard.Visibility = Visibility.Collapsed;
        }

        // Plain-language selected summary rows (live badge switches to red 永久删除 when perm opt-in is checked!)
        PopulateSummaryRows(plan, perm);

        // Action manifest & bucket summary
        if (plan != null)
        {
            string extraEmptyNote = !_hasActionableWork
                ? "\n• 当前计划无可处理文件（所选内容均受保护、为保留副本或已跳过），已阻止提交。"
                : string.Empty;
            int maintenanceTaskCount = plan.Items.Count(p => p.SpecialHandler != SpecialHandlerKind.None);
            int expandedFileCount = plan.Items.Sum(p => p.ExpandedFiles.Count);
            PlanBucketText.Text =
                $"维护任务 {maintenanceTaskCount} 项 · 展开文件 {expandedFileCount} 个 · " +
                $"受保护剪枝 {plan.TotalPrunedProtectedFiles} · 保留期跳过 {plan.TotalSkippedRecentFiles} · " +
                $"超长路径跳过 {plan.TotalSkippedLongPathFiles} · 锁定跳过 {plan.TotalSkippedInaccessibleFiles}" +
                extraEmptyNote;

            var manifestLines = new List<string>();
            if (plan.RetainedDuplicates != null)
            {
                foreach (RetainedDuplicateSnapshot ret in plan.RetainedDuplicates.Values)
                {
                    string verifyTag = ret.IsVerified
                        ? "已验证有效"
                        : $"校验失败，已暂停整组: {ret.VerificationError}";
                    manifestLines.Add($"[保留副本 - 不删除] {ret.RetainedCanonicalPath} ({verifyTag})");
                }
            }

            foreach (PlannedItemSummary p in plan.Items)
            {
                if (p.SpecialHandler != SpecialHandlerKind.None)
                {
                    string scopeNote = p.SpecialHandler switch
                    {
                        SpecialHandlerKind.WindowsUpdateDownload => "不可恢复 · 确认 wuauserv 停止后按冻结清单删除",
                        SpecialHandlerKind.DeliveryOptimization => "不可恢复 · 系统 API 清理传递优化缓存",
                        SpecialHandlerKind.RecycleBin => $"不可恢复 · 仅清空 {_driveLetter} 盘回收站",
                        SpecialHandlerKind.VssShadowStorage => $"不可恢复 · 仅删除 {_driveLetter} 盘最旧还原点",
                        SpecialHandlerKind.DismComponentStore => "不可恢复 · 执行 /StartComponentCleanup，绝不使用 /ResetBase",
                        SpecialHandlerKind.WindowsOld => "仅引导启动 cleanmgr.exe，不直接删除",
                        _ => "特殊系统维护"
                    };
                    string dispTag = p.Disposition switch
                    {
                        PlannedItemDisposition.ElevationRequired => "需管理员权限（标准用户跳过）",
                        PlannedItemDisposition.PendingConfirmation => "待独立确认",
                        PlannedItemDisposition.Blocked => "已拦截",
                        _ => "维护任务"
                    };
                    manifestLines.Add($"[{dispTag}] {p.DisplayName} — {p.TargetPath} | {scopeNote} | 估算 {AuditReportWriter.FormatBytes(p.RawBytes)}");
                }

                foreach (PlannedFileEntry f in p.ExpandedFiles)
                {
                    string actionTag = p.Disposition == PlannedItemDisposition.PendingConfirmation
                        ? (f.EffectiveMode == DeletionMode.PermanentDelete ? "待确认-永久删除" : "待勾选确认")
                        : f.EffectiveMode == DeletionMode.PermanentDelete
                            ? "永久删除"
                            : "移入回收站";
                    string evidenceSuffix = !string.IsNullOrWhiteSpace(f.VerificationEvidence)
                        ? $" | 依据: {f.VerificationEvidence}"
                        : string.Empty;
                    manifestLines.Add($"[{actionTag}] {f.CanonicalPath} (逻辑 {AuditReportWriter.FormatBytes(f.SizeBytes)} / 分配 {AuditReportWriter.FormatBytes(f.AllocatedBytes)}){evidenceSuffix}");
                }

                if (p.SkippedLongPathEntries != null)
                {
                    foreach (string lp in p.SkippedLongPathEntries)
                    {
                        manifestLines.Add($"[超长路径跳过-不可回收] {lp}");
                    }
                }

                foreach (string pruned in p.PrunedProtectedPaths)
                {
                    manifestLines.Add($"[已剪枝/保护] {pruned}");
                }
            }

            if (manifestLines.Count == 0 && !_hasActionableWork)
            {
                manifestLines.Add("[无可处理文件] 计划中不包含任何可执行文件。");
            }

            FileManifestListBox.ItemsSource = manifestLines;
            FileManifestExpander.Header = expandedFileCount > 0
                ? $"动作清单（{expandedFileCount:N0} 个文件 · 共 {manifestLines.Count} 条）"
                : $"动作清单（共 {manifestLines.Count} 条）";
        }
        else
        {
            PlanBucketText.Text = $"已选 {_model.SelectedCount} 项，估算 {AuditReportWriter.FormatBytes(_model.EstimatedReclaimBytes)}。";
            FileManifestListBox.ItemsSource = Array.Empty<string>();
        }

        // Zero-jump in-place highlight for PermanentVerifiedCacheCheck row
        if (!_model.IsReadOnlyReview)
        {
            bool hasVerified = _verifiedRebuildableCacheLogicalBytes > 0 || _verifiedRebuildableCacheAllocatedBytes > 0;
            PermanentVerifiedCacheCheck.IsEnabled = hasVerified;
            string allocSuffix = (_verifiedRebuildableCacheAllocatedBytes > 0 && _verifiedRebuildableCacheAllocatedBytes != _verifiedRebuildableCacheLogicalBytes)
                ? $"，分配 {AuditReportWriter.FormatBytes(_verifiedRebuildableCacheAllocatedBytes)}"
                : string.Empty;
            PermanentVerifiedCacheLabel.Text = hasVerified
                ? $"永久删除已核实可重建缓存（{AuditReportWriter.FormatBytes(_verifiedRebuildableCacheLogicalBytes)}{allocSuffix}）"
                : "永久删除已核实可重建缓存（当前无符合项）";

            bool activePerm = perm && hasVerified;
            ExecutionOptionsPanel.SetResourceReference(Border.BackgroundProperty, activePerm ? "Brush.DangerBg" : "Brush.LayerBg");
            ExecutionOptionsPanel.SetResourceReference(Border.BorderBrushProperty, activePerm ? "Brush.DangerBorder" : "Brush.StrokeDivider");
            PermanentVerifiedCacheLabel.SetResourceReference(TextBlock.ForegroundProperty, activePerm ? "Brush.DangerText" : "Brush.TextPrimary");
            PermCacheTagBorder.SetResourceReference(Border.BackgroundProperty, activePerm ? "Brush.DangerBg" : "Brush.TagNeutralBg");
            PermCacheTagBorder.SetResourceReference(Border.BorderBrushProperty, activePerm ? "Brush.DangerBorder" : "Brush.TagNeutralBorder");
            PermCacheTagText.SetResourceReference(TextBlock.ForegroundProperty, activePerm ? "Brush.DangerText" : "Brush.TagNeutralText");
            PermCacheTagText.Text = activePerm ? "不可恢复" : "可选";

            UpdateExecutionButtonVisual();
        }
        else
        {
            ConfirmButton.IsEnabled = !_model.IsReadOnlyDiagnosticBuild && _hasActionableWork;
            ConfirmButton.Content = _model.IsReadOnlyDiagnosticBuild
                ? "只读诊断版（不可执行）"
                : _hasActionableWork ? "继续执行确认" : "无可处理文件";
        }
    }

    private void PopulateSummaryRows(CleanupPlan? plan, bool permOptIn)
    {
        var rows = new List<SummaryItemRow>();
        if (_model.SelectedItemsSnapshot.Count > 0)
        {
            foreach (ScanCandidateItem it in _model.SelectedItemsSnapshot)
            {
                bool willPerm = !_model.IsReadOnlyReview && permOptIn && it.SpecialHandler == SpecialHandlerKind.None && it.IsRebuildable;
                bool isIrrev = it.SpecialHandler is SpecialHandlerKind.RecycleBin
                    or SpecialHandlerKind.VssShadowStorage
                    or SpecialHandlerKind.DismComponentStore
                    or SpecialHandlerKind.WindowsUpdateDownload
                    or SpecialHandlerKind.DeliveryOptimization;
                string detail = it.SpecialHandler == SpecialHandlerKind.RecycleBin
                    ? $"清空 {_driveLetter} 盘回收站"
                    : it.SpecialHandler == SpecialHandlerKind.VssShadowStorage
                        ? $"删除 {_driveLetter} 盘最旧还原点"
                        : MainViewModel.MiddleEllipsis(it.TargetPath, 54);
                string label = willPerm
                    ? "永久删除"
                    : isIrrev
                        ? "不可恢复"
                        : it.SpecialHandler == SpecialHandlerKind.WindowsOld
                            ? "引导工具"
                            : "移入回收站";
                string tone = (isIrrev || willPerm) ? "Danger" : it.SpecialHandler == SpecialHandlerKind.WindowsOld ? "Warn" : "Ok";
                rows.Add(new SummaryItemRow(it.DisplayName, detail, it.TargetPath, AuditReportWriter.FormatBytes(it.EstimatedBytes), label, tone));
            }
        }
        else if (plan != null)
        {
            foreach (PlannedItemSummary p in plan.Items)
            {
                bool hasPerm = p.EffectiveMode == DeletionMode.PermanentDelete || p.ExpandedFiles.Any(f => f.EffectiveMode == DeletionMode.PermanentDelete);
                bool isIrrev = p.SpecialHandler is SpecialHandlerKind.RecycleBin
                    or SpecialHandlerKind.VssShadowStorage
                    or SpecialHandlerKind.DismComponentStore
                    or SpecialHandlerKind.WindowsUpdateDownload
                    or SpecialHandlerKind.DeliveryOptimization;
                string detail = p.SpecialHandler == SpecialHandlerKind.RecycleBin
                    ? $"清空 {_driveLetter} 盘回收站"
                    : p.SpecialHandler == SpecialHandlerKind.VssShadowStorage
                        ? $"删除 {_driveLetter} 盘最旧还原点"
                        : MainViewModel.MiddleEllipsis(p.TargetPath, 54);
                string label = (isIrrev || hasPerm) ? "不可恢复" : "移入回收站";
                string tone = (isIrrev || hasPerm) ? "Danger" : "Ok";
                rows.Add(new SummaryItemRow(p.DisplayName, detail, p.TargetPath, AuditReportWriter.FormatBytes(p.RawBytes), label, tone));
            }
        }

        SelectedSummaryItemsControl.ItemsSource = rows;
        SelectedSummaryListBorder.Visibility = rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void UpdateExecutionButtonVisual()
    {
        if (_model.IsReadOnlyReview) return;
        bool perm = PermanentVerifiedCacheCheck.IsChecked == true &&
                    (_verifiedRebuildableCacheLogicalBytes > 0 || _verifiedRebuildableCacheAllocatedBytes > 0);
        CleanupPlan? plan = _currentPreviewPlan;
        bool hasAnyPermanentAction =
            perm ||
            (plan?.Items.Any(p =>
                p.Disposition is PlannedItemDisposition.ReadyToExecute or PlannedItemDisposition.PendingConfirmation &&
                ((p.SpecialHandler != SpecialHandlerKind.None && p.SpecialHandler != SpecialHandlerKind.WindowsOld) ||
                 p.EffectiveMode == DeletionMode.PermanentDelete ||
                 p.ExpandedFiles.Any(f => f.EffectiveMode == DeletionMode.PermanentDelete))) ?? false);

        if (_model.IsReadOnlyDiagnosticBuild)
        {
            ConfirmButton.IsEnabled = false;
            ConfirmButton.Content = "只读诊断版（不可执行）";
            ApplyButtonStyle("FluentPrimaryButton");
            return;
        }

        if (!_hasActionableWork)
        {
            ConfirmButton.IsEnabled = false;
            ConfirmButton.Content = "无可处理文件";
            ApplyButtonStyle("FluentPrimaryButton");
            return;
        }

        if (_model.HasMixBatchConflict)
        {
            ConfirmButton.IsEnabled = true;
            ConfirmButton.Content = "确认执行…";
            ApplyButtonStyle("FluentPrimaryButton");
            return;
        }

        ConfirmButton.IsEnabled = true;
        if (_isGuidedOnly)
        {
            ConfirmButton.Content = "启动系统磁盘清理（仅引导）";
            ApplyButtonStyle("FluentPrimaryButton");
        }
        else if (_isRecycleBinOnly)
        {
            ConfirmButton.Content = $"清空 {_driveLetter} 盘回收站";
            ApplyButtonStyle("FluentDangerButton");
        }
        else if (_isSpecialMaintenanceOnly)
        {
            ConfirmButton.Content = "确认执行不可逆维护";
            ApplyButtonStyle("FluentDangerButton");
        }
        else if (hasAnyPermanentAction || _hasSpecialMaintenance)
        {
            ConfirmButton.Content = "确认执行（含不可恢复项）";
            ApplyButtonStyle("FluentDangerButton");
        }
        else
        {
            ConfirmButton.Content = "确认移入回收站";
            ApplyButtonStyle("FluentPrimaryButton");
        }
    }

    private void ApplyButtonStyle(string resourceKey)
    {
        if (TryFindResource(resourceKey) is Style style)
        {
            ConfirmButton.Style = style;
        }
    }

    private void ReadOnlyExportButton_Click(object sender, RoutedEventArgs e)
    {
        _model.ExportReadOnlyReportAction?.Invoke();
    }

    private void ConfirmButton_Click(object sender, RoutedEventArgs e)
    {
        if (_model.IsReadOnlyReview)
        {
            _model.ProceedsToExecution = true;
            _model.IsDryRun = true;
            DialogResult = true;
            Close();
            return;
        }

        if (_model.HasMixBatchConflict)
        {
            var ordinaryItems = _model.SelectedItemsSnapshot.Where(i => i.SpecialHandler == SpecialHandlerKind.None).ToArray();
            var maintItems = _model.SelectedItemsSnapshot.Where(i => i.SpecialHandler != SpecialHandlerKind.None).ToArray();
            bool ordPerm = PermanentVerifiedCacheCheck.IsChecked == true &&
                           (_verifiedRebuildableCacheLogicalBytes > 0 || _verifiedRebuildableCacheAllocatedBytes > 0);

            var splitDlg = new BatchSplitDialog(
                _driveLetter,
                ordinaryItems,
                maintItems,
                ordinaryIncludesPermanent: ordPerm,
                preAckIrreversible: HighRiskConfirmCheck.IsChecked == true)
            {
                Owner = this
            };
            if (splitDlg.ShowDialog() != true)
            {
                return;
            }

            _model.ChosenBatchSplit = splitDlg.ChosenBatch;
            _model.ExplicitHighRiskConfirmed = splitDlg.ChosenBatch == BatchSplitChoice.MaintenanceOnly
                ? splitDlg.IrreversibleConfirmed
                : false;
            _model.ExplicitPermanentVerifiedCacheConfirmed = splitDlg.ChosenBatch == BatchSplitChoice.OrdinaryOnly && ordPerm;
            _model.L1DeletionMode = DeletionMode.MoveToRecycleBin;
            _model.L2DeletionMode = DeletionMode.MoveToRecycleBin;
            _model.AllowPermanentFallbackForLongPaths = false;
            _model.IsDryRun = false;
            DialogResult = true;
            Close();
            return;
        }

        bool highRiskConfirmed = HighRiskConfirmCheck.IsChecked == true;
        if (_model.HasHighRiskItems && !highRiskConfirmed)
        {
            MessageBox.Show(
                this,
                "已选中需人工确认的项目，请先勾选复选框方框本身进行确认。",
                "需要确认",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        _model.ExplicitHighRiskConfirmed = highRiskConfirmed;
        _model.ExplicitPermanentVerifiedCacheConfirmed = PermanentVerifiedCacheCheck.IsChecked == true;
        _model.L1DeletionMode = DeletionMode.MoveToRecycleBin;
        _model.L2DeletionMode = DeletionMode.MoveToRecycleBin;
        _model.AllowPermanentFallbackForLongPaths = false;
        _model.IsDryRun = false;

        DialogResult = true;
        Close();
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        _model.ProceedsToExecution = false;
        DialogResult = false;
        Close();
    }
}
