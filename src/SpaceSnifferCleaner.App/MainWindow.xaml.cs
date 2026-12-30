using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using SpaceSnifferCleaner.App.Themes;
using SpaceSnifferCleaner.App.ViewModels;

namespace SpaceSnifferCleaner.App;

public partial class MainWindow : Window
{
    public static readonly DependencyProperty IsCompactRailProperty =
        DependencyProperty.Register(
            nameof(IsCompactRail),
            typeof(bool),
            typeof(MainWindow),
            new PropertyMetadata(false));

    public static readonly DependencyProperty IsNarrowLayoutProperty =
        DependencyProperty.Register(
            nameof(IsNarrowLayout),
            typeof(bool),
            typeof(MainWindow),
            new PropertyMetadata(false));

    public static readonly DependencyProperty IsWideLayoutProperty =
        DependencyProperty.Register(
            nameof(IsWideLayout),
            typeof(bool),
            typeof(MainWindow),
            new PropertyMetadata(false));

    public bool IsCompactRail
    {
        get => (bool)GetValue(IsCompactRailProperty);
        set => SetValue(IsCompactRailProperty, value);
    }

    public bool IsNarrowLayout
    {
        get => (bool)GetValue(IsNarrowLayoutProperty);
        set => SetValue(IsNarrowLayoutProperty, value);
    }

    public bool IsWideLayout
    {
        get => (bool)GetValue(IsWideLayoutProperty);
        set => SetValue(IsWideLayoutProperty, value);
    }

    private IntPtr _lastMonitorHandle;

    public MainWindow()
        : this(null)
    {
    }

    public MainWindow(string? initialDriveArg)
    {
        ThemeManager.EnsureWindowThemed(this);
        InitializeComponent();

        var viewModel = new MainViewModel(initialDriveArg)
        {
            ConfirmCleanupCallback = ShowConfirmationDialog,
            ConfirmManualNotesShareCallback = ShowManualNotesSharePreviewDialog,
            NotifyInfoCallback = (title, msg) => MessageBox.Show(this, msg, title, MessageBoxButton.OK, MessageBoxImage.Information),
            NotifyErrorCallback = (title, msg) => MessageBox.Show(this, msg, title, MessageBoxButton.OK, MessageBoxImage.Error),
            RequestShutdownCallback = () => Application.Current.Shutdown(),
            UiMetricsProvider = () =>
            {
                DpiScale dpi = VisualTreeHelper.GetDpi(this);
                return (
                    WindowWidthDip: ActualWidth > 0 ? ActualWidth : Width,
                    WindowHeightDip: ActualHeight > 0 ? ActualHeight : Height,
                    DpiScalePercent: Math.Round(dpi.DpiScaleX * 100.0, 1),
                    ScreenWidthPx: SystemParameters.PrimaryScreenWidth * dpi.DpiScaleX,
                    ScreenHeightPx: SystemParameters.PrimaryScreenHeight * dpi.DpiScaleY);
            },
            UiResponsivenessProbe = async () =>
            {
                var sw = Stopwatch.StartNew();
                await Dispatcher.InvokeAsync(() => { });
                sw.Stop();
                return sw.Elapsed.TotalMilliseconds;
            }
        };

        DataContext = viewModel;
        void OnTelemetryUpdated(object? _, EventArgs __)
        {
            if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) return;
            if (Dispatcher.CheckAccess())
            {
                RenderThroughputSparkline();
            }
            else
            {
                _ = Dispatcher.BeginInvoke(RenderThroughputSparkline);
            }
        }
        viewModel.TelemetryChartUpdated += OnTelemetryUpdated;
        ThemeManager.ThemeChanged += OnTelemetryUpdated;

        SizeChanged += (_, e) => UpdateResponsiveLayout(e.NewSize.Width, e.NewSize.Height);
        Loaded += (_, _) =>
        {
            _lastMonitorHandle = MonitorWorkAreaHelper.GetMonitorHandle(this);
            ApplyWorkAreaBounds(MonitorWorkAreaHelper.GetMonitorWorkAreaDip(this));
            UpdateResponsiveLayout(ActualWidth > 0 ? ActualWidth : Width, ActualHeight > 0 ? ActualHeight : Height);
        };
        DpiChanged += (_, _) =>
        {
            _lastMonitorHandle = MonitorWorkAreaHelper.GetMonitorHandle(this);
            ApplyWorkAreaBounds(MonitorWorkAreaHelper.GetMonitorWorkAreaDip(this));
            UpdateResponsiveLayout(ActualWidth > 0 ? ActualWidth : Width, ActualHeight > 0 ? ActualHeight : Height);
        };
        LocationChanged += (_, _) =>
        {
            IntPtr hMon = MonitorWorkAreaHelper.GetMonitorHandle(this);
            if (hMon != IntPtr.Zero && hMon != _lastMonitorHandle)
            {
                _lastMonitorHandle = hMon;
                ApplyWorkAreaBounds(MonitorWorkAreaHelper.GetMonitorWorkAreaDip(this));
                UpdateResponsiveLayout(ActualWidth > 0 ? ActualWidth : Width, ActualHeight > 0 ? ActualHeight : Height);
            }
        };
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape && viewModel.IsBusy && viewModel.CancelAndUnlockDriveCommand.CanExecute(null))
            {
                viewModel.CancelAndUnlockDriveCommand.Execute(null);
                e.Handled = true;
            }
        };
        Closing += (_, _) => viewModel.CancelActiveOperationsForClose();
        Closed += (_, _) =>
        {
            viewModel.TelemetryChartUpdated -= OnTelemetryUpdated;
            ThemeManager.ThemeChanged -= OnTelemetryUpdated;
            viewModel.CancelActiveOperationsForClose();
            viewModel.CleanupSubscriptions();
        };
        HeaderSelfCheckButton.Click += (_, _) =>
        {
            Dispatcher.BeginInvoke(
                System.Windows.Threading.DispatcherPriority.Input,
                new Action(() =>
                {
                    if (StartSelfCheckButton.IsVisible && StartSelfCheckButton.IsEnabled)
                    {
                        StartSelfCheckButton.Focus();
                    }
                }));
        };
    }

    internal void ApplyWorkAreaBounds(Rect workAreaDip)
    {
        if (workAreaDip.Width <= 0 || workAreaDip.Height <= 0)
        {
            return;
        }

        double maxW = Math.Max(780, workAreaDip.Width - 12);
        double maxH = Math.Max(430, workAreaDip.Height - 12);
        MinWidth = Math.Min(960, maxW);
        MinHeight = Math.Min(620, maxH);
        if (Width > maxW) Width = maxW;
        if (Height > maxH) Height = maxH;
    }

    private void UpdateResponsiveLayout(double width, double height = 0)
    {
        if (double.IsNaN(width) || width <= 0)
        {
            return;
        }

        bool compact = width < 1120;
        bool narrow = width < 1000;
        bool wide = width >= 1600;

        IsCompactRail = compact;
        IsNarrowLayout = narrow;
        IsWideLayout = wide;

        if (CleanupInspectorColumn != null && CleanupInspectorRow != null && CleanupInspectorBorder != null)
        {
            if (compact)
            {
                CleanupInspectorColumn.Width = new GridLength(0);
                CleanupInspectorRow.Height = GridLength.Auto;
                Grid.SetColumn(CleanupInspectorBorder, 0);
                Grid.SetRow(CleanupInspectorBorder, 1);
                CleanupInspectorBorder.MaxHeight = height > 0 && height < 560 ? 124 : 168;
                CleanupInspectorBorder.BorderThickness = new Thickness(0, 1, 0, 0);
            }
            else
            {
                CleanupInspectorColumn.Width = new GridLength(wide ? 360 : 304);
                CleanupInspectorRow.Height = new GridLength(0);
                Grid.SetColumn(CleanupInspectorBorder, 1);
                Grid.SetRow(CleanupInspectorBorder, 0);
                CleanupInspectorBorder.MaxHeight = double.PositiveInfinity;
                CleanupInspectorBorder.BorderThickness = new Thickness(1, 0, 0, 0);
            }
        }

        if (ScanKpiGrid != null && ScanRightGapColumn != null && ScanRightStageColumn != null &&
            ScanStackedStageRow != null && ScanStagesCard != null && SparklineBorder != null)
        {
            if (narrow)
            {
                ScanKpiGrid.Columns = 3;
                ScanRightGapColumn.Width = new GridLength(0);
                ScanRightStageColumn.Width = new GridLength(0);
                ScanStackedStageRow.Height = GridLength.Auto;
                Grid.SetColumn(ScanStagesCard, 0);
                Grid.SetRow(ScanStagesCard, 1);
                ScanStagesCard.Margin = new Thickness(0, 12, 0, 0);
                SparklineBorder.Height = 90;
            }
            else
            {
                ScanKpiGrid.Columns = 5;
                ScanRightGapColumn.Width = new GridLength(12);
                ScanRightStageColumn.Width = new GridLength(1, GridUnitType.Star);
                ScanStackedStageRow.Height = new GridLength(0);
                Grid.SetColumn(ScanStagesCard, 2);
                Grid.SetRow(ScanStagesCard, 0);
                ScanStagesCard.Margin = new Thickness(0);
                SparklineBorder.Height = 116;
            }
        }

        if (SettingsCardsGrid != null && SettingsSwitchesCard != null && SettingsThresholdsCard != null)
        {
            if (narrow)
            {
                SettingsCardsGrid.Columns = 1;
                SettingsSwitchesCard.Margin = new Thickness(0, 0, 0, 12);
                SettingsThresholdsCard.Margin = new Thickness(0);
            }
            else
            {
                SettingsCardsGrid.Columns = 2;
                SettingsSwitchesCard.Margin = new Thickness(0, 0, 6, 0);
                SettingsThresholdsCard.Margin = new Thickness(6, 0, 0, 0);
            }
        }

        if (HomeContentStack != null) HomeContentStack.MaxWidth = wide ? 1240 : 960;
        if (ScanContentStack != null) ScanContentStack.MaxWidth = wide ? 1240 : 960;
        if (SettingsContentStack != null) SettingsContentStack.MaxWidth = wide ? 1160 : 920;
        if (DiagnosticsContentStack != null) DiagnosticsContentStack.MaxWidth = wide ? 1160 : 920;
        if (ProtectedPathsCard != null) ProtectedPathsCard.MaxWidth = wide ? 1160 : 920;
    }

    private void ThroughputSparklineCanvas_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        RenderThroughputSparkline();
    }

    private void RenderThroughputSparkline()
    {
        if (ThroughputSparklineCanvas == null || DataContext is not MainViewModel vm)
        {
            return;
        }

        double w = ThroughputSparklineCanvas.ActualWidth;
        double h = ThroughputSparklineCanvas.ActualHeight;
        if (w < 20 || h < 20)
        {
            return;
        }

        ThroughputSparklineCanvas.Children.Clear();

        Brush gridBrush = TryFindResource("Brush.SparkGrid") as Brush ?? Brushes.LightGray;
        Brush strokeBrush = TryFindResource(vm.IsScanStalled ? "Brush.WarnText" : "Brush.Accent") as Brush ?? Brushes.SteelBlue;
        Brush fillBrush = TryFindResource(vm.IsScanStalled ? "Brush.SparkStallFill" : "Brush.SparkFill") as Brush ?? Brushes.Transparent;

        for (int i = 1; i <= 3; i++)
        {
            double y = Math.Round((h / 4.0) * i) + 0.5;
            ThroughputSparklineCanvas.Children.Add(new Line
            {
                X1 = 0, Y1 = y, X2 = w, Y2 = y,
                Stroke = gridBrush, StrokeThickness = 1
            });
        }
        for (int i = 1; i <= 5; i++)
        {
            double x = Math.Round((w / 6.0) * i) + 0.5;
            ThroughputSparklineCanvas.Children.Add(new Line
            {
                X1 = x, Y1 = 0, X2 = x, Y2 = h,
                Stroke = gridBrush, StrokeThickness = 1
            });
        }

        IReadOnlyList<double> rates = vm.ThroughputRates;
        if (rates.Count == 0)
        {
            return;
        }

        double maxVal = 100.0;
        for (int i = 0; i < rates.Count; i++)
        {
            double candidate = rates[i] * 1.15;
            if (candidate > maxVal) maxVal = candidate;
        }

        double stepX = w / Math.Max(1, rates.Count - 1);
        var linePoints = new PointCollection(rates.Count);
        var areaPoints = new PointCollection(rates.Count + 2);
        for (int i = 0; i < rates.Count; i++)
        {
            double x = i * stepX;
            double y = h - 6.0 - (Math.Max(0, rates[i]) / maxVal) * (h - 16.0);
            var pt = new Point(x, y);
            linePoints.Add(pt);
            areaPoints.Add(pt);
        }
        areaPoints.Add(new Point(w, h));
        areaPoints.Add(new Point(0, h));

        ThroughputSparklineCanvas.Children.Add(new Polygon
        {
            Points = areaPoints,
            Fill = fillBrush
        });
        ThroughputSparklineCanvas.Children.Add(new Polyline
        {
            Points = linePoints,
            Stroke = strokeBrush,
            StrokeThickness = 2,
            StrokeLineJoin = PenLineJoin.Round
        });
    }

    private void AboutButton_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel vm) return;
        var about = new AboutWindow(vm.AppVersion, vm.IsReadOnlyDiagnosticBuild, vm.HomeSafetyNoticeText)
        {
            Owner = this
        };
        about.ShowDialog();
    }

    private bool ShowManualNotesSharePreviewDialog(string title, string message)
    {
        bool approved = false;
        Window dialog = CreateManualNotesSharePreviewDialog(this, title, message, decision => approved = decision);
        dialog.ShowDialog();
        return approved;
    }

    public static Window CreateManualNotesSharePreviewDialog(
        Window? owner,
        string title,
        string message,
        Action<bool>? onDecision = null)
    {
        var dialog = new Window
        {
            Title = title,
            Width = 640,
            Height = 440,
            MinWidth = 460,
            MinHeight = 320,
            MaxWidth = 760,
            MaxHeight = 500,
            ResizeMode = ResizeMode.CanResizeWithGrip,
            ShowInTaskbar = false,
            FontFamily = new FontFamily("Microsoft YaHei UI, Segoe UI"),
            WindowStartupLocation = owner is { IsLoaded: true }
                ? WindowStartupLocation.CenterOwner
                : WindowStartupLocation.CenterScreen
        };

        ThemeManager.EnsureWindowThemed(dialog);
        dialog.SetResourceReference(BackgroundProperty, "Brush.LayerBg");
        dialog.SetResourceReference(ForegroundProperty, "Brush.TextPrimary");

        if (owner is { IsLoaded: true })
        {
            dialog.Owner = owner;
        }

        var root = new Grid { Margin = new Thickness(16) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var bannerText = new TextBlock
        {
            Text = "分享前隐私逐条核对：下方展示即将写入可分享验收包的人工备注脱敏预览。若存在不确定或未识别的私人信息，请取消导出（将保留当前自检结果与本地草稿）。",
            TextWrapping = TextWrapping.Wrap,
            FontSize = 12
        };
        bannerText.SetResourceReference(TextBlock.ForegroundProperty, "Brush.WarnText");

        var banner = new Border
        {
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 8, 10, 8),
            Margin = new Thickness(0, 0, 0, 10),
            Child = bannerText
        };
        banner.SetResourceReference(Border.BackgroundProperty, "Brush.WarnBg");
        banner.SetResourceReference(Border.BorderBrushProperty, "Brush.WarnBorder");
        Grid.SetRow(banner, 0);
        root.Children.Add(banner);

        var previewBox = new TextBox
        {
            Name = "ManualNotesPreviewTextBox",
            Text = message,
            IsReadOnly = true,
            IsTabStop = true,
            Focusable = true,
            TextWrapping = TextWrapping.Wrap,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            AcceptsReturn = true,
            FontSize = 12.5,
            Padding = new Thickness(8),
            BorderThickness = new Thickness(1)
        };
        previewBox.SetResourceReference(Control.BackgroundProperty, "Brush.InputBg");
        previewBox.SetResourceReference(Control.ForegroundProperty, "Brush.TextPrimary");
        previewBox.SetResourceReference(Control.BorderBrushProperty, "Brush.StrokeDivider");
        Grid.SetRow(previewBox, 1);
        root.Children.Add(previewBox);

        var buttonBar = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 12, 0, 0)
        };

        var declineBtn = new Button
        {
            Name = "DeclineShareButton",
            Content = "取消导出并保留草稿 (Esc)",
            IsCancel = true,
            IsDefault = false,
            Padding = new Thickness(14, 6, 14, 6),
            Margin = new Thickness(0, 0, 8, 0),
            MinWidth = 170
        };
        declineBtn.Click += (_, _) =>
        {
            onDecision?.Invoke(false);
            dialog.DialogResult = false;
            dialog.Close();
        };

        var approveBtn = new Button
        {
            Name = "ApproveShareButton",
            Content = "确认预览安全并继续导出",
            IsCancel = false,
            IsDefault = false,
            Padding = new Thickness(14, 6, 14, 6),
            MinWidth = 170
        };
        if (dialog.TryFindResource("FluentPrimaryButton") is Style primaryStyle)
        {
            approveBtn.Style = primaryStyle;
        }
        approveBtn.Click += (_, _) =>
        {
            onDecision?.Invoke(true);
            dialog.DialogResult = true;
            dialog.Close();
        };

        buttonBar.Children.Add(declineBtn);
        buttonBar.Children.Add(approveBtn);
        Grid.SetRow(buttonBar, 2);
        root.Children.Add(buttonBar);

        dialog.Content = root;
        dialog.ContentRendered += (_, _) => declineBtn.Focus();
        return dialog;
    }

    private ConfirmationDialogModel? ShowConfirmationDialog(ConfirmationDialogModel model)
    {
        var dialog = new ConfirmationDialog(model)
        {
            Owner = this
        };

        bool? result = dialog.ShowDialog();
        return result == true ? model : null;
    }
}
