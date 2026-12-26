using System.Windows;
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
            RequestShutdownCallback = () => Application.Current.Shutdown()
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
