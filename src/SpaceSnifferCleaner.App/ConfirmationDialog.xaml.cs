using System.Windows;
using System.Windows.Media;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.App;

public partial class ConfirmationDialog : Window
{
    private readonly ConfirmationDialogModel _model;

    public ConfirmationDialog(ConfirmationDialogModel model)
    {
        InitializeComponent();
        _model = model ?? throw new ArgumentNullException(nameof(model));

        TargetDriveText.Text = string.IsNullOrWhiteSpace(_model.VolumeLabel)
            ? _model.TargetDriveRoot
            : $"{_model.TargetDriveRoot} ({_model.VolumeLabel})";

        ScanMetaText.Text = _model.ScanTimestampUtc.HasValue
            ? $"扫描时间：{_model.ScanTimestampUtc.Value.ToLocalTime():yyyy-MM-dd HH:mm:ss} · 原始勾选 {_model.SelectedCount} 项"
            : $"原始勾选 {_model.SelectedCount} 项";

        CleanupPlan? plan = _model.Plan;
        long execBytes = plan?.ExecutableUniqueBytes ?? _model.EstimatedReclaimBytes;
        long recycleBytes = plan?.PlannedRecycleBytes ?? execBytes;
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
                .Select(h => $"[{h.OwnerApp ?? h.Category}] {h.DisplayName} ({AuditReportWriter.FormatBytes(h.EstimatedBytes)}) — {h.TargetPath}")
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
            Title = "独立执行确认 — SpaceSniffer Cleaner";
            DialogHeadingText.Text = "最终执行确认（默认可恢复移入回收站）";
            ExecutionOptionsPanel.Visibility = Visibility.Visible;
            HighRiskConfirmCheck.Visibility = _model.HasHighRiskItems ? Visibility.Visible : Visibility.Collapsed;
            UpdateExecutionButtonVisual();
        }
    }

    private void PermanentOptionChanged(object sender, RoutedEventArgs e)
    {
        bool perm = PermanentVerifiedCacheCheck.IsChecked == true;
        PermanentImpactText.Visibility = perm ? Visibility.Visible : Visibility.Collapsed;
        if (perm)
        {
            PermanentImpactText.Text = "注意：勾选后，已核实可重建缓存将绕过回收站直接移除，无法从回收站还原。";
            ImmediateSizeText.Text = AuditReportWriter.FormatBytes(_model.Plan?.ExecutableUniqueBytes ?? _model.EstimatedReclaimBytes);
        }
        else
        {
            ImmediateSizeText.Text = AuditReportWriter.FormatBytes(_model.Plan?.PlannedImmediateReleaseBytes ?? 0L);
        }

        UpdateExecutionButtonVisual();
    }

    private void UpdateExecutionButtonVisual()
    {
        if (_model.IsReadOnlyReview) return;
        bool perm = PermanentVerifiedCacheCheck.IsChecked == true;
        ConfirmButton.Content = perm ? "确认执行（含不可恢复项）" : "确认移入回收站";
        ConfirmButton.Background = perm
            ? new SolidColorBrush(Color.FromRgb(220, 38, 38))
            : new SolidColorBrush(Color.FromRgb(15, 118, 110));
        ConfirmButton.BorderBrush = perm
            ? new SolidColorBrush(Color.FromRgb(185, 28, 28))
            : new SolidColorBrush(Color.FromRgb(17, 94, 89));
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
        _model.L1DeletionMode = _model.ExplicitPermanentVerifiedCacheConfirmed
            ? DeletionMode.PermanentDelete
            : DeletionMode.MoveToRecycleBin;
        _model.L2DeletionMode = DeletionMode.MoveToRecycleBin;
        _model.AllowPermanentFallbackForLongPaths = LongPathFallbackCheck.IsChecked == true;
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
