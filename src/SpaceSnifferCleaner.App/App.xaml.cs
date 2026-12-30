using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Threading;
using SpaceSnifferCleaner.App.Themes;
using SpaceSnifferCleaner.Core.Execution;

namespace SpaceSnifferCleaner.App;

public partial class App : Application
{
    public static string? InitialDriveArgument { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        ThemeManager.Initialize();

        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

        InitialDriveArgument = ParseDriveArgument(e.Args);

        var mainWindow = new MainWindow(InitialDriveArgument);
        MainWindow = mainWindow;
        mainWindow.Show();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        ThemeManager.Shutdown();
        base.OnExit(e);
    }

    public static string? ParseDriveArgument(string[] args)
    {
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if ((string.Equals(arg, "--drive", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(arg, "-d", StringComparison.OrdinalIgnoreCase)) &&
                i + 1 < args.Length)
            {
                return args[i + 1];
            }
            if (arg.StartsWith("--drive=", StringComparison.OrdinalIgnoreCase) && arg.Length > "--drive=".Length)
            {
                return arg["--drive=".Length..];
            }
            if (arg.StartsWith("-d=", StringComparison.OrdinalIgnoreCase) && arg.Length > "-d=".Length)
            {
                return arg["-d=".Length..];
            }
        }

        return null;
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        string logPath = LogUnhandledException("DispatcherUnhandledException", e.Exception);
        MessageBox.Show(
            $"发生未处理界面异常：{e.Exception.Message}\n\n错误日志已保存至：\n{logPath}",
            "SpaceMaster 错误",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
        e.Handled = true;
    }

    private static void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        if (e.ExceptionObject is Exception ex)
        {
            LogUnhandledException("AppDomainUnhandledException", ex);
        }
    }

    private static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        LogUnhandledException("UnobservedTaskException", e.Exception);
        e.SetObserved();
    }

    private static string LogUnhandledException(string source, Exception ex)
    {
        try
        {
            string logDir = AuditReportWriter.GetDefaultLogDirectory();
            Directory.CreateDirectory(logDir);
            string logFile = Path.Combine(logDir, $"app_error_{DateTime.Now:yyyyMMdd}.log");
            string entry = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] [{source}] {ex}{Environment.NewLine}{new string('-', 60)}{Environment.NewLine}";
            File.AppendAllText(logFile, entry, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            return logFile;
        }
        catch
        {
            return "(unable to write log file)";
        }
    }
}
