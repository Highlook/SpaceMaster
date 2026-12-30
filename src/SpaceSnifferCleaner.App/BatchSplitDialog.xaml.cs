using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using SpaceSnifferCleaner.App.Themes;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.App;

public partial class BatchSplitDialog : Window
{
    private readonly int _ordinaryCount;
    private readonly long _ordinaryLogical;
    private readonly long _ordinaryAllocated;
    private readonly bool _ordinaryIncludesPermanent;
    private readonly int _maintenanceCount;
    private readonly long _maintenanceEstimate;
    private readonly bool _maintenanceIsRecycleBinOnly;
    private readonly string _maintenanceNames;
    private readonly string _driveLetter;
    private readonly bool _isInitializing;

    public BatchSplitChoice ChosenBatch { get; private set; } = BatchSplitChoice.OrdinaryOnly;
    public bool IrreversibleConfirmed { get; private set; }

    public BatchSplitDialog(
        string driveLetter,
        IReadOnlyList<ScanCandidateItem> ordinaryItems,
        IReadOnlyList<ScanCandidateItem> maintenanceItems,
        bool ordinaryIncludesPermanent,
        bool preAckIrreversible)
    {
        _isInitializing = true;
        ThemeManager.EnsureWindowThemed(this);
        InitializeComponent();

        _driveLetter = string.IsNullOrWhiteSpace(driveLetter) ? "目标" : driveLetter.Trim().TrimEnd(':', '\\').ToUpperInvariant();
        _ordinaryCount = ordinaryItems.Count;
        _ordinaryLogical = ordinaryItems.Sum(i => Math.Max(0L, i.EstimatedBytes));
        _ordinaryAllocated = ordinaryItems.Sum(i => Math.Max(0L, i.AllocatedBytes ?? i.EstimatedBytes));
        _ordinaryIncludesPermanent = ordinaryIncludesPermanent;

        _maintenanceCount = maintenanceItems.Count;
        _maintenanceEstimate = maintenanceItems.Sum(i => Math.Max(0L, i.EstimatedBytes));
        _maintenanceIsRecycleBinOnly = maintenanceItems.Count == 1 && maintenanceItems[0].SpecialHandler == SpecialHandlerKind.RecycleBin;
        _maintenanceNames = maintenanceItems.Count > 0
            ? string.Join("、", maintenanceItems.Select(m => m.DisplayName))
            : $"{_driveLetter} 盘回收站";

        OrdinaryTitleText.Text = $"普通文件清理（{_ordinaryCount} 项）";
        OrdinarySummaryText.Text = $"{AuditReportWriter.FormatBytes(_ordinaryLogical)}（分配 {AuditReportWriter.FormatBytes(_ordinaryAllocated)}）· {_maintenanceNames} 留待下一批";
        if (_ordinaryIncludesPermanent)
        {
            OrdinaryTagText.Text = "含永久删除";
            OrdinaryTagBorder.SetResourceReference(System.Windows.Controls.Border.BackgroundProperty, "Brush.DangerBg");
            OrdinaryTagBorder.SetResourceReference(System.Windows.Controls.Border.BorderBrushProperty, "Brush.DangerBorder");
            OrdinaryTagText.SetResourceReference(System.Windows.Controls.TextBlock.ForegroundProperty, "Brush.DangerText");
        }

        MaintenanceTitleText.Text = $"{_maintenanceNames}（{_maintenanceCount} 项）";
        MaintenanceSummaryText.Text = $"{AuditReportWriter.FormatBytes(_maintenanceEstimate)} · 普通项留待下一批";
        BatchSplitIrrevLabel.Text = $"确认执行 {_maintenanceNames}（{AuditReportWriter.FormatBytes(_maintenanceEstimate)}，不可恢复）";
        BatchSplitIrrevCheck.IsChecked = preAckIrreversible;

        PreviewKeyDown += OnDialogPreviewKeyDown;
        Loaded += (_, _) =>
        {
            ApplyWorkAreaBounds(MonitorWorkAreaHelper.GetMonitorWorkAreaDip(this));
            SplitCancelButton.Focus();
        };
        DpiChanged += (_, _) => ApplyWorkAreaBounds(MonitorWorkAreaHelper.GetMonitorWorkAreaDip(this));
        _isInitializing = false;
        UpdateVisualState();
    }

    internal void ApplyWorkAreaBounds(Rect workAreaDip)
    {
        double maxW = Math.Max(440, workAreaDip.Width - 24);
        double maxH = Math.Max(360, workAreaDip.Height - 24);
        MaxWidth = maxW;
        MaxHeight = maxH;
        Width = Math.Min(Width, maxW);
    }

    private void OnDialogPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key is not (Key.Enter or Key.Return))
        {
            return;
        }

        DependencyObject? focused = Keyboard.FocusedElement as DependencyObject ?? e.OriginalSource as DependencyObject;
        if (IsInsideElement(focused, SplitCancelButton))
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

    private void OrdinaryCard_Click(object sender, MouseButtonEventArgs e)
    {
        OrdinaryRadioButton.IsChecked = true;
    }

    private void MaintenanceCard_Click(object sender, MouseButtonEventArgs e)
    {
        MaintenanceRadioButton.IsChecked = true;
    }

    private void BatchChoice_Changed(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;
        UpdateVisualState();
    }

    private void IrrevCheck_Changed(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;
        UpdateVisualState();
    }

    private void UpdateVisualState()
    {
        bool ordSelected = OrdinaryRadioButton.IsChecked == true;
        ChosenBatch = ordSelected ? BatchSplitChoice.OrdinaryOnly : BatchSplitChoice.MaintenanceOnly;

        OrdinaryCardBorder.SetResourceReference(
            System.Windows.Controls.Border.BorderBrushProperty,
            ordSelected ? (_ordinaryIncludesPermanent ? "Brush.DangerText" : "Brush.Accent") : "Brush.StrokeControl");
        OrdinaryCardBorder.BorderThickness = ordSelected ? new Thickness(2) : new Thickness(1);
        OrdinaryCardBorder.SetResourceReference(
            System.Windows.Controls.Border.BackgroundProperty,
            ordSelected ? (_ordinaryIncludesPermanent ? "Brush.DangerBg" : "Brush.TileSelBg") : "Brush.CardBg");

        MaintenanceCardBorder.SetResourceReference(
            System.Windows.Controls.Border.BorderBrushProperty,
            !ordSelected ? "Brush.DangerText" : "Brush.StrokeControl");
        MaintenanceCardBorder.BorderThickness = !ordSelected ? new Thickness(2) : new Thickness(1);
        MaintenanceCardBorder.SetResourceReference(
            System.Windows.Controls.Border.BackgroundProperty,
            !ordSelected ? "Brush.DangerBg" : "Brush.CardBg");

        IrrevAckPanel.Visibility = !ordSelected ? Visibility.Visible : Visibility.Collapsed;

        bool isDangerBtn = (!ordSelected) || _ordinaryIncludesPermanent;
        if (TryFindResource(isDangerBtn ? "FluentDangerButton" : "FluentPrimaryButton") is Style st)
        {
            SplitConfirmButton.Style = st;
        }

        if (ordSelected)
        {
            SplitConfirmButton.Content = _ordinaryIncludesPermanent ? "确认执行（含永久删除）" : "确认移入回收站";
            SplitConfirmButton.IsEnabled = _ordinaryCount > 0;
        }
        else
        {
            SplitConfirmButton.Content = _maintenanceIsRecycleBinOnly
                ? $"确认清空 {_driveLetter} 盘回收站"
                : "确认执行维护";
            SplitConfirmButton.IsEnabled = _maintenanceCount > 0 && BatchSplitIrrevCheck.IsChecked == true;
        }
    }

    private void SplitConfirmButton_Click(object sender, RoutedEventArgs e)
    {
        IrreversibleConfirmed = BatchSplitIrrevCheck.IsChecked == true;
        if (ChosenBatch == BatchSplitChoice.MaintenanceOnly && !IrreversibleConfirmed)
        {
            return;
        }
        DialogResult = true;
        Close();
    }

    private void SplitCancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
