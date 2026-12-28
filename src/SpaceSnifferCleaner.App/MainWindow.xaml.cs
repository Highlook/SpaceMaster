using System.Diagnostics;
using System.Windows;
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
