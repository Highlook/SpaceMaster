using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using SpaceSnifferCleaner.App.ViewModels;

namespace SpaceSnifferCleaner.App;

public partial class MainWindow : Window
{
    public MainWindow()
        : this(null)
    {
    }

    public MainWindow(string? initialDriveArg)
    {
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
        Closing += (_, _) => viewModel.CancelActiveOperationsForClose();
        Closed += (_, _) => viewModel.CancelActiveOperationsForClose();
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
            Background = new SolidColorBrush(Color.FromRgb(248, 250, 252)),
            WindowStartupLocation = owner is { IsLoaded: true }
                ? WindowStartupLocation.CenterOwner
                : WindowStartupLocation.CenterScreen
        };

        if (owner is { IsLoaded: true })
        {
            dialog.Owner = owner;
        }

        var root = new Grid { Margin = new Thickness(14) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var banner = new Border
        {
            Background = new SolidColorBrush(Color.FromRgb(255, 251, 235)),
            BorderBrush = new SolidColorBrush(Color.FromRgb(245, 158, 11)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 8, 10, 8),
            Margin = new Thickness(0, 0, 0, 10),
            Child = new TextBlock
            {
                Text = "分享前隐私逐条核对：下方展示即将写入可分享验收包的人工备注脱敏预览。若存在不确定或未识别的私人信息，请取消导出（将保留当前自检结果与本地草稿）。",
                TextWrapping = TextWrapping.Wrap,
                FontSize = 12,
                Foreground = new SolidColorBrush(Color.FromRgb(146, 64, 14))
            }
        };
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
            Background = Brushes.White,
            BorderBrush = new SolidColorBrush(Color.FromRgb(203, 213, 225)),
            BorderThickness = new Thickness(1)
        };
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
            MinWidth = 170,
            Background = new SolidColorBrush(Color.FromRgb(2, 132, 199)),
            Foreground = Brushes.White,
            BorderBrush = new SolidColorBrush(Color.FromRgb(3, 105, 161))
        };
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
