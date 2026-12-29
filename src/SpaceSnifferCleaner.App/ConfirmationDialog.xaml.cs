using System.Windows;
using System.Windows.Media;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.App;

public partial class ConfirmationDialog : Window
{
    private readonly ConfirmationDialogModel _model;
    private readonly bool _hasSpecialMaintenance;
    private readonly bool _isSpecialMaintenanceOnly;
    private readonly bool _isGuidedOnly;
    private readonly bool _hasActionableWork;
    private CleanupPlan? _currentPreviewPlan;
    private long _verifiedRebuildableCacheBytes;
    private bool _isInitializing;

    public ConfirmationDialog(ConfirmationDialogModel model)
    {
        _isInitializing = true;
        InitializeComponent();
        _model = model ?? throw new ArgumentNullException(nameof(model));

        var allItems = _model.HighRiskItems.ToList();
        CleanupPlan? plan = _model.Plan;
        _currentPreviewPlan = plan;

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
        bool hasOrdinaryNonMaintenanceFiles = plan?.Items.Any(p => p.SpecialHandler == SpecialHandlerKind.None && p.ExpandedFiles.Count > 0) ?? false;
        _isSpecialMaintenanceOnly = _hasSpecialMaintenance && !hasOrdinaryNonMaintenanceFiles;
        _isGuidedOnly = hasWindowsOld && !hasRecycleBinEmpty && !hasVss && !hasDism && !hasWuDownload && !hasDeliveryOpt && !hasOrdinaryNonMaintenanceFiles;
        _hasActionableWork = plan == null
            ? (_model.EstimatedReclaimBytes > 0 || _model.HasHighRiskItems)
            : (hasOrdinaryNonMaintenanceFiles ||
               plan.Items.Any(p => p.Disposition is PlannedItemDisposition.ReadyToExecute or PlannedItemDisposition.PendingConfirmation &&
                                   (p.ExpandedFiles.Count > 0 || p.SpecialHandler != SpecialHandlerKind.None)));

        TargetDriveText.Text = string.IsNullOrWhiteSpace(_model.VolumeLabel)
            ? _model.TargetDriveRoot
            : $"{_model.TargetDriveRoot} ({_model.VolumeLabel})";
        TargetDriveText.ToolTip = TargetDriveText.Text;
        System.Windows.Automation.AutomationProperties.SetName(TargetDriveText, $"目标盘符 {TargetDriveText.Text}");
        Loaded += (_, _) => CancelButton.Focus();

        ScanMetaText.Text = _model.ScanTimestampUtc.HasValue
            ? $"扫描时间：{_model.ScanTimestampUtc.Value.ToLocalTime():yyyy-MM-dd HH:mm:ss} · 原始勾选 {_model.SelectedCount} 项"
            : $"原始勾选 {_model.SelectedCount} 项";

        if (_model.HasElevationRequiredWithoutAdmin)
        {
            ElevationWarningBanner.Visibility = Visibility.Visible;
            ElevationWarningText.Text =
                $"提示：所选项目中有 {_model.ElevationRequiredItems.Count} 项需要管理员权限；当前为标准用户模式，这些项目将被安全跳过。";
        }

        if (_model.HasHighRiskItems)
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
            // P1-05: Read-only review has NO toggle to switch into live execution!
            Title = "只读核对计划 — SpaceSniffer Cleaner";
            DialogHeadingText.Text = "只读核对计划（不会修改任何文件）";
            ExecutionOptionsPanel.Visibility = Visibility.Collapsed;
            HighRiskConfirmCheck.Visibility = Visibility.Collapsed;
            ConfirmButton.Content = _model.IsReadOnlyDiagnosticBuild
                ? "只读诊断版（不可执行）"
                : _hasActionableWork ? "进入独立执行确认..." : "无可处理文件";
            ConfirmButton.IsEnabled = !_model.IsReadOnlyDiagnosticBuild && _hasActionableWork;
            ConfirmButton.Background = new SolidColorBrush(Color.FromRgb(2, 132, 199));
            ConfirmButton.BorderBrush = new SolidColorBrush(Color.FromRgb(3, 105, 161));
        }
        else
        {
            Title = _isSpecialMaintenanceOnly ? "独立系统维护确认 — SpaceSniffer Cleaner" : "独立执行确认 — SpaceSniffer Cleaner";
            DialogHeadingText.Text = _isGuidedOnly
                ? "引导系统工具确认（不会直接删除文件）"
                : _isSpecialMaintenanceOnly
                    ? "不可逆系统维护确认（不经过回收站）"
                    : "最终执行确认（普通文件默认移至回收站）";

            // Hide irrelevant ordinary-file options when confirming special maintenance only!
            ExecutionOptionsPanel.Visibility = _isSpecialMaintenanceOnly ? Visibility.Collapsed : Visibility.Visible;
            HighRiskConfirmCheck.Visibility = _model.HasHighRiskItems ? Visibility.Visible : Visibility.Collapsed;
        }

        RefreshFromCurrentPolicy();
        _isInitializing = false;
    }

    private static string DescribeConsequence(ScanCandidateItem h)
    {
        string action = h.SpecialHandler switch
        {
            SpecialHandlerKind.RecycleBin => "【不可逆清空目标盘回收站】",
            SpecialHandlerKind.VssShadowStorage => "【不可逆删除最旧还原点 /oldest】",
            SpecialHandlerKind.WindowsOld => "【仅引导打开系统磁盘清理】",
            SpecialHandlerKind.DismComponentStore => "【不可逆系统组件维护 /StartComponentCleanup】",
            SpecialHandlerKind.WindowsUpdateDownload => "【不可逆清理 Windows 更新下载缓存（需确认 wuauserv 已停止）】",
            SpecialHandlerKind.DeliveryOptimization => "【不可逆系统 API 清理传递优化缓存】",
            _ => "【需人工核实】"
        };
        return $"{action} [{h.OwnerApp ?? h.Category}] {h.DisplayName} ({AuditReportWriter.FormatBytes(h.EstimatedBytes)}) — {h.TargetPath}";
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
        long execBytes = plan?.ExecutableUniqueBytes ?? _model.EstimatedReclaimBytes;
        long allocBytes = plan?.Items
            .Where(p => p.Disposition == PlannedItemDisposition.ReadyToExecute)
            .SelectMany(p => p.ExpandedFiles)
            .Sum(f => Math.Max(0L, f.AllocatedBytes)) ?? execBytes;
        long recycleBytes = plan?.PlannedRecycleBytes ?? (_isSpecialMaintenanceOnly ? 0L : execBytes);
        long immediateBytes = plan?.PlannedImmediateReleaseBytes ?? 0L;

        _verifiedRebuildableCacheBytes = plan?.Items
            .Where(p => p.Disposition == PlannedItemDisposition.ReadyToExecute)
            .SelectMany(p => p.ExpandedFiles)
            .Where(f => f.IsVerifiedRebuildableCache)
            .Sum(f => Math.Max(0L, f.AllocatedBytes)) ?? 0L;

        ExecutableSizeText.Text = AuditReportWriter.FormatBytes(execBytes);
        AllocatedSizeText.Text = AuditReportWriter.FormatBytes(allocBytes);
        RecycleSizeText.Text = AuditReportWriter.FormatBytes(recycleBytes);
        ImmediateSizeText.Text = AuditReportWriter.FormatBytes(immediateBytes);

        if (plan != null)
        {
            string extraEmptyNote = !_hasActionableWork
                ? "\n• 当前计划无可处理文件（所选内容均受保护、为指定保留副本或已跳过），已阻止提交。"
                : string.Empty;
            int maintenanceTaskCount = plan.Items.Count(p => p.SpecialHandler != SpecialHandlerKind.None);
            int expandedFileCount = plan.Items.Sum(p => p.ExpandedFiles.Count);
            PlanBucketText.Text =
                $"• 原始选中唯一量：{AuditReportWriter.FormatBytes(plan.RawSelectedUniqueBytes)}\n" +
                $"• 维护任务数：{maintenanceTaskCount} 项 · 展开文件数：{expandedFileCount} 个\n" +
                $"• 当前可执行逻辑量：{AuditReportWriter.FormatBytes(plan.ExecutableUniqueBytes)}（磁盘分配量：{AuditReportWriter.FormatBytes(allocBytes)}）\n" +
                $"• 待本人确认：{plan.PendingConfirmationCount} 项 ({AuditReportWriter.FormatBytes(plan.PendingConfirmationBytes)})\n" +
                $"• 需管理员权限：{plan.ElevationRequiredCount} 项 ({AuditReportWriter.FormatBytes(plan.ElevationRequiredBytes)})\n" +
                $"• 安全拦截：{plan.BlockedCount} 项 ({AuditReportWriter.FormatBytes(plan.BlockedBytes)})\n" +
                $"• 已剪枝受保护/保留子项：{plan.TotalPrunedProtectedFiles} · 保留期内：{plan.TotalSkippedRecentFiles} · 超长路径跳过：{plan.TotalSkippedLongPathFiles} · 核对期锁定跳过：{plan.TotalSkippedInaccessibleFiles}" +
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
                // Explicitly disclose every SpecialHandler item (scope limits, recoverability, elevation status, estimate basis)
                if (p.SpecialHandler != SpecialHandlerKind.None)
                {
                    string scopeNote = p.SpecialHandler switch
                    {
                        SpecialHandlerKind.WindowsUpdateDownload => "不可恢复 · 确认 wuauserv 停止后按下方冻结清单删除",
                        SpecialHandlerKind.DeliveryOptimization => "不可恢复 · 调用 Delete-DeliveryOptimizationCache -Force（系统 API，无法逐文件展开）",
                        SpecialHandlerKind.RecycleBin => "不可恢复 · 仅清空目标盘回收站（系统 API，无法逐文件展开）",
                        SpecialHandlerKind.VssShadowStorage => "不可恢复 · 仅删除最旧还原点 /oldest（系统 API，无法逐文件展开）",
                        SpecialHandlerKind.DismComponentStore => "不可恢复 · 执行 /StartComponentCleanup，绝不使用 /ResetBase（系统 API，无法逐文件展开）",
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
            FileManifestExpander.Header = $"展开逐文件最终动作清单与保留副本（共 {manifestLines.Count} 条）";
        }
        else
        {
            PlanBucketText.Text = $"已选 {_model.SelectedCount} 项，预估 {AuditReportWriter.FormatBytes(_model.EstimatedReclaimBytes)}。";
            FileManifestListBox.ItemsSource = Array.Empty<string>();
        }

        if (!_model.IsReadOnlyReview)
        {
            PermanentVerifiedCacheCheck.IsEnabled = _verifiedRebuildableCacheBytes > 0;
            PermanentVerifiedCacheCheck.Content = _verifiedRebuildableCacheBytes > 0
                ? $"仅永久删除已核实可重建缓存（{AuditReportWriter.FormatBytes(_verifiedRebuildableCacheBytes)}，不可恢复）"
                : "仅永久删除已核实可重建缓存（当前无符合项）";
            PermanentImpactText.Visibility = perm ? Visibility.Visible : Visibility.Collapsed;
            if (perm)
            {
                PermanentImpactText.Text = $"仅对已核实可重建缓存（分配量 {AuditReportWriter.FormatBytes(_verifiedRebuildableCacheBytes)}）绕过回收站直接移除；其余需确认/L2 文件仍移入回收站。";
            }

            UpdateExecutionButtonVisual();
        }
        else
        {
            ConfirmButton.IsEnabled = !_model.IsReadOnlyDiagnosticBuild && _hasActionableWork;
            ConfirmButton.Content = _model.IsReadOnlyDiagnosticBuild
                ? "只读诊断版（不可执行）"
                : _hasActionableWork ? "进入独立执行确认..." : "无可处理文件";
        }
    }

    private void UpdateExecutionButtonVisual()
    {
        if (_model.IsReadOnlyReview) return;
        bool perm = PermanentVerifiedCacheCheck.IsChecked == true;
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
            ConfirmButton.Background = new SolidColorBrush(Color.FromRgb(148, 163, 184));
            ConfirmButton.BorderBrush = new SolidColorBrush(Color.FromRgb(100, 116, 139));
            return;
        }

        if (!_hasActionableWork)
        {
            ConfirmButton.IsEnabled = false;
            ConfirmButton.Content = "无可处理文件";
            ConfirmButton.Background = new SolidColorBrush(Color.FromRgb(148, 163, 184));
            ConfirmButton.BorderBrush = new SolidColorBrush(Color.FromRgb(100, 116, 139));
            return;
        }

        ConfirmButton.IsEnabled = true;
        if (_isGuidedOnly)
        {
            ConfirmButton.Content = "启动系统磁盘清理（仅引导）";
            ConfirmButton.Background = new SolidColorBrush(Color.FromRgb(2, 132, 199));
            ConfirmButton.BorderBrush = new SolidColorBrush(Color.FromRgb(3, 105, 161));
        }
        else if (_isSpecialMaintenanceOnly)
        {
            ConfirmButton.Content = "确认执行不可逆维护";
            ConfirmButton.Background = new SolidColorBrush(Color.FromRgb(220, 38, 38));
            ConfirmButton.BorderBrush = new SolidColorBrush(Color.FromRgb(185, 28, 28));
        }
        else if (hasAnyPermanentAction || _hasSpecialMaintenance)
        {
            ConfirmButton.Content = "确认执行（含不可恢复项）";
            ConfirmButton.Background = new SolidColorBrush(Color.FromRgb(220, 38, 38));
            ConfirmButton.BorderBrush = new SolidColorBrush(Color.FromRgb(185, 28, 28));
        }
        else
        {
            ConfirmButton.Content = "确认移入回收站";
            ConfirmButton.Background = new SolidColorBrush(Color.FromRgb(15, 118, 110));
            ConfirmButton.BorderBrush = new SolidColorBrush(Color.FromRgb(17, 94, 89));
        }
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

        bool highRiskConfirmed = HighRiskConfirmCheck.IsChecked == true;
        if (_model.HasHighRiskItems && !highRiskConfirmed)
        {
            MessageBox.Show(
                this,
                "已选中需人工确认的项目，请先勾选“我已逐项核实以上项目，确认允许纳入执行”。",
                "需要确认",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        _model.ExplicitHighRiskConfirmed = highRiskConfirmed;
        _model.ExplicitPermanentVerifiedCacheConfirmed = PermanentVerifiedCacheCheck.IsChecked == true;
        // L1/L2 stay MoveToRecycleBin; permanent deletion is strictly gated per-file via ExplicitPermanentVerifiedCacheConfirmed
        _model.L1DeletionMode = DeletionMode.MoveToRecycleBin;
        _model.L2DeletionMode = DeletionMode.MoveToRecycleBin;
        // Long-path silent permanent fallback is always OFF from UI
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
