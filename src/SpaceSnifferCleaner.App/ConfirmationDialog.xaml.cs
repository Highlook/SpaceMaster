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
    private readonly long _verifiedRebuildableCacheBytes;

    public ConfirmationDialog(ConfirmationDialogModel model)
    {
        InitializeComponent();
        _model = model ?? throw new ArgumentNullException(nameof(model));

        var allItems = _model.HighRiskItems.ToList();
        var plan = _model.Plan;

        bool hasRecycleBinEmpty = allItems.Any(i => i.SpecialHandler == SpecialHandlerKind.RecycleBin) ||
                                  (plan?.Items.Any(p => p.Category.Equals("RecycleBin", StringComparison.OrdinalIgnoreCase)) ?? false);
        bool hasVss = allItems.Any(i => i.SpecialHandler == SpecialHandlerKind.VssShadowStorage);
        bool hasWindowsOld = allItems.Any(i => i.SpecialHandler == SpecialHandlerKind.WindowsOld);
        bool hasDism = allItems.Any(i => i.SpecialHandler == SpecialHandlerKind.DismComponentStore);

        _hasSpecialMaintenance = hasRecycleBinEmpty || hasVss || hasWindowsOld || hasDism;
        bool hasOrdinaryFiles = (plan?.Items.Any(p => p.ExpandedFiles.Count > 0) ?? false);
        _isSpecialMaintenanceOnly = _hasSpecialMaintenance && !hasOrdinaryFiles;
        _isGuidedOnly = hasWindowsOld && !hasRecycleBinEmpty && !hasVss && !hasDism && !hasOrdinaryFiles;

        // Compute EXACT verified-rebuildable L1 cache bytes for Risk 2 (never mix L2 or unverified files!)
        _verifiedRebuildableCacheBytes = plan?.Items
            .SelectMany(p => p.ExpandedFiles)
            .Where(f => f.IsVerifiedRebuildableCache)
            .Sum(f => Math.Max(0L, f.AllocatedBytes)) ?? 0L;

        TargetDriveText.Text = string.IsNullOrWhiteSpace(_model.VolumeLabel)
            ? _model.TargetDriveRoot
            : $"{_model.TargetDriveRoot} ({_model.VolumeLabel})";

        ScanMetaText.Text = _model.ScanTimestampUtc.HasValue
            ? $"扫描时间：{_model.ScanTimestampUtc.Value.ToLocalTime():yyyy-MM-dd HH:mm:ss} · 原始勾选 {_model.SelectedCount} 项"
            : $"原始勾选 {_model.SelectedCount} 项";

        long execBytes = plan?.ExecutableUniqueBytes ?? _model.EstimatedReclaimBytes;
        long recycleBytes = plan?.PlannedRecycleBytes ?? (_isSpecialMaintenanceOnly ? 0L : execBytes);
        long immediateBytes = plan?.PlannedImmediateReleaseBytes ?? 0L;

        ExecutableSizeText.Text = AuditReportWriter.FormatBytes(execBytes);
        RecycleSizeText.Text = AuditReportWriter.FormatBytes(recycleBytes);
        ImmediateSizeText.Text = AuditReportWriter.FormatBytes(immediateBytes);

        if (plan != null)
        {
            PlanBucketText.Text =
                $"• 原始选中唯一量：{AuditReportWriter.FormatBytes(plan.RawSelectedUniqueBytes)}\n" +
                $"• 当前可执行：{AuditReportWriter.FormatBytes(plan.ExecutableUniqueBytes)}\n" +
                $"• 待本人确认：{plan.PendingConfirmationCount} 项 ({AuditReportWriter.FormatBytes(plan.PendingConfirmationBytes)})\n" +
                $"• 需管理员权限：{plan.ElevationRequiredCount} 项 ({AuditReportWriter.FormatBytes(plan.ElevationRequiredBytes)})\n" +
                $"• 安全拦截：{plan.BlockedCount} 项 ({AuditReportWriter.FormatBytes(plan.BlockedBytes)})\n" +
                $"• 已剪枝受保护子项：{plan.TotalPrunedProtectedFiles} · 已跳过保留期内文件：{plan.TotalSkippedRecentFiles}";
        }
        else
        {
            PlanBucketText.Text = $"已选 {_model.SelectedCount} 项，预估 {AuditReportWriter.FormatBytes(_model.EstimatedReclaimBytes)}。";
        }

        if (_model.HasElevationRequiredWithoutAdmin)
        {
            ElevationWarningBanner.Visibility = Visibility.Visible;
            ElevationWarningText.Text =
                $"提示：所选项目中有 {_model.ElevationRequiredItems.Count} 项需要管理员权限；当前为标准用户模式，这些项目将被安全跳过。";
        }

        if (_model.HasHighRiskItems)
        {
            HighRiskPanel.Visibility = Visibility.Visible;
            HighRiskListBox.ItemsSource = _model.HighRiskItems
                .Select(h => DescribeConsequence(h))
                .ToArray();
        }

        if (_model.IsReadOnlyReview)
        {
            // P1-05: Read-only review has NO toggle to switch into live execution!
            Title = "只读核对计划 — SpaceSniffer Cleaner";
            DialogHeadingText.Text = "只读核对计划（不会修改任何文件）";
            ExecutionOptionsPanel.Visibility = Visibility.Collapsed;
            HighRiskConfirmCheck.Visibility = Visibility.Collapsed;
            bool canProceed = (plan?.ExecutableUniqueBytes ?? _model.EstimatedReclaimBytes) > 0 || _model.HasHighRiskItems;
            ConfirmButton.Content = canProceed ? "进入独立执行确认..." : "无可执行项";
            ConfirmButton.IsEnabled = canProceed;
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
            PermanentVerifiedCacheCheck.IsEnabled = _verifiedRebuildableCacheBytes > 0;
            PermanentVerifiedCacheCheck.Content = _verifiedRebuildableCacheBytes > 0
                ? $"仅永久删除已核实可重建缓存（{AuditReportWriter.FormatBytes(_verifiedRebuildableCacheBytes)}，不可恢复）"
                : "仅永久删除已核实可重建缓存（当前无符合项）";
            HighRiskConfirmCheck.Visibility = _model.HasHighRiskItems ? Visibility.Visible : Visibility.Collapsed;
            UpdateExecutionButtonVisual();
        }
    }

    private static string DescribeConsequence(ScanCandidateItem h)
    {
        string action = h.SpecialHandler switch
        {
            SpecialHandlerKind.RecycleBin => "【不可逆清空目标盘回收站】",
            SpecialHandlerKind.VssShadowStorage => "【不可逆删除最旧还原点 /oldest】",
            SpecialHandlerKind.WindowsOld => "【仅引导打开系统磁盘清理】",
            SpecialHandlerKind.DismComponentStore => "【系统组件维护 /StartComponentCleanup】",
            _ => "【需人工核实】"
        };
        return $"{action} [{h.OwnerApp ?? h.Category}] {h.DisplayName} ({AuditReportWriter.FormatBytes(h.EstimatedBytes)}) — {h.TargetPath}";
    }

    private void PermanentOptionChanged(object sender, RoutedEventArgs e)
    {
        bool perm = PermanentVerifiedCacheCheck.IsChecked == true;
        PermanentImpactText.Visibility = perm ? Visibility.Visible : Visibility.Collapsed;
        if (perm)
        {
            PermanentImpactText.Text = $"仅对已核实可重建缓存 ({AuditReportWriter.FormatBytes(_verifiedRebuildableCacheBytes)}) 绕过回收站直接移除；其余需确认/L2 文件仍移入回收站。";
            ImmediateSizeText.Text = AuditReportWriter.FormatBytes(_verifiedRebuildableCacheBytes);
            long remainingRecycle = Math.Max(0L, (_model.Plan?.PlannedRecycleBytes ?? 0L) - _verifiedRebuildableCacheBytes);
            RecycleSizeText.Text = AuditReportWriter.FormatBytes(remainingRecycle);
        }
        else
        {
            ImmediateSizeText.Text = AuditReportWriter.FormatBytes(_model.Plan?.PlannedImmediateReleaseBytes ?? 0L);
            RecycleSizeText.Text = AuditReportWriter.FormatBytes(_model.Plan?.PlannedRecycleBytes ?? 0L);
        }

        UpdateExecutionButtonVisual();
    }

    private void UpdateExecutionButtonVisual()
    {
        if (_model.IsReadOnlyReview) return;
        bool perm = PermanentVerifiedCacheCheck.IsChecked == true;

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
        else if (perm || _hasSpecialMaintenance)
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
