using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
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

    public bool IsCompactRail
    {
        get => (bool)GetValue(IsCompactRailProperty);
        set => SetValue(IsCompactRailProperty, value);
    }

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
        SizeChanged += (_, e) => IsCompactRail = e.NewSize.Width < 1120;
        Closing += (_, _) => viewModel.CancelActiveOperationsForClose();
        Closed += (_, _) =>
        {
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
