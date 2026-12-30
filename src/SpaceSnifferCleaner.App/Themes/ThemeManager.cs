using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Interop;
using Microsoft.Win32;
using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.App.Themes;

public enum AppThemeMode
{
    System,
    Light,
    Dark
}

public static class ThemeManager
{
    private const string ThemeDictionaryMarker = "SpaceMasterThemePalette";
    private const string ControlsUri = "pack://application:,,,/SpaceMaster;component/Themes/FluentControls.xaml";
    private const string LightUri = "pack://application:,,,/SpaceMaster;component/Themes/Light.xaml";
    private const string DarkUri = "pack://application:,,,/SpaceMaster;component/Themes/Dark.xaml";

    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaUseImmersiveDarkModeLegacy = 19;

    private static readonly object SyncLock = new();
    private static readonly List<WeakReference<Window>> TrackedWindows = [];
    private static bool _initialized;
    private static bool _subscribedSystemEvents;
    private static AppThemeMode _currentMode = AppThemeMode.System;
    private static bool _systemIsDark;

    public static event EventHandler? ThemeChanged;

    public static AppThemeMode CurrentMode => _currentMode;

    public static bool SystemIsDark => _systemIsDark;

    public static bool IsDarkResolved => _currentMode switch
    {
        AppThemeMode.Dark => true,
        AppThemeMode.Light => false,
        _ => _systemIsDark
    };

    public static string SystemResolvedLabel => _systemIsDark ? "深色" : "浅色";

    public static string ThemeStatusText => _currentMode switch
    {
        AppThemeMode.Dark => "已锁定深色模式",
        AppThemeMode.Light => "已锁定浅色模式",
        _ => $"当前跟随系统：{SystemResolvedLabel}"
    };

    public static void Initialize()
    {
        lock (SyncLock)
        {
            if (_initialized)
            {
                return;
            }

            _systemIsDark = ReadSystemUsesDarkTheme();
            _currentMode = LoadSavedMode();
            _initialized = true;

            if (!_subscribedSystemEvents)
            {
                try
                {
                    SystemEvents.UserPreferenceChanged += OnUserPreferenceChanged;
                    _subscribedSystemEvents = true;
                }
                catch
                {
                    // Non-interactive / restricted hosts may reject SystemEvents subscription.
                }
            }
        }

        ApplyToApplication();
    }

    public static void EnsureWindowThemed(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);
        Initialize();

        bool hasApp = Application.Current != null;
        if (hasApp)
        {
            ApplyToApplication();
        }
        else
        {
            EnsureWindowLocalDictionaries(window);
        }

        TrackWindow(window);
        ApplyDwmTitleBarTheme(window, IsDarkResolved);
    }

    public static void SetThemeMode(AppThemeMode mode, bool persist = true)
    {
        Initialize();

        lock (SyncLock)
        {
            _currentMode = mode;
        }

        if (persist)
        {
            TryPersistMode(mode, ProductBuildPolicy.IsReadOnlyDiagnosticBuild);
        }

        ApplyToApplication();
        RefreshTrackedWindows(attachLocalThemeIfNoApp: Application.Current == null);
        ThemeChanged?.Invoke(null, EventArgs.Empty);
    }

    public static void Shutdown()
    {
        lock (SyncLock)
        {
            if (_subscribedSystemEvents)
            {
                try
                {
                    SystemEvents.UserPreferenceChanged -= OnUserPreferenceChanged;
                }
                catch
                {
                }
                _subscribedSystemEvents = false;
            }
            TrackedWindows.Clear();
        }
    }

    public static bool ReadSystemUsesDarkTheme()
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                writable: false);
            object? value = key?.GetValue("AppsUseLightTheme");
            if (value is int intVal)
            {
                return intVal == 0;
            }
        }
        catch
        {
        }

        return false;
    }

    internal static string? ConfigFilePathOverrideForTests { get; set; }

    internal static string GetConfigFilePath()
    {
        if (!string.IsNullOrWhiteSpace(ConfigFilePathOverrideForTests))
        {
            return ConfigFilePathOverrideForTests!;
        }
        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SpaceSnifferCleaner",
            "Config",
            "ui_theme.txt");
    }

    internal static bool TryPersistMode(AppThemeMode mode, bool isReadOnlyBuild)
    {
        if (isReadOnlyBuild)
        {
            return false;
        }
        TrySaveMode(mode);
        return true;
    }

    private static AppThemeMode LoadSavedMode()
    {
        try
        {
            string path = GetConfigFilePath();
            if (!File.Exists(path))
            {
                return AppThemeMode.System;
            }

            string raw = File.ReadAllText(path, Encoding.UTF8).Trim();
            return Enum.TryParse<AppThemeMode>(raw, ignoreCase: true, out AppThemeMode parsed)
                ? parsed
                : AppThemeMode.System;
        }
        catch
        {
            return AppThemeMode.System;
        }
    }

    private static void TrySaveMode(AppThemeMode mode)
    {
        try
        {
            string path = GetConfigFilePath();
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }
            File.WriteAllText(path, mode.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch
        {
            // Keep theme switching resilient even if profile storage is read-only.
        }
    }

    private static void OnUserPreferenceChanged(object sender, UserPreferenceChangedEventArgs e)
    {
        if (e.Category is not (UserPreferenceCategory.General or UserPreferenceCategory.Color or UserPreferenceCategory.VisualStyle))
        {
            return;
        }

        bool newSystemDark = ReadSystemUsesDarkTheme();
        bool changed;
        lock (SyncLock)
        {
            changed = newSystemDark != _systemIsDark;
            _systemIsDark = newSystemDark;
        }

        if (!changed)
        {
            return;
        }

        void Update()
        {
            if (_currentMode == AppThemeMode.System)
            {
                ApplyToApplication();
                RefreshTrackedWindows(attachLocalThemeIfNoApp: Application.Current == null);
            }
            ThemeChanged?.Invoke(null, EventArgs.Empty);
        }

        if (Application.Current?.Dispatcher != null && !Application.Current.Dispatcher.CheckAccess())
        {
            Application.Current.Dispatcher.BeginInvoke(Update);
        }
        else
        {
            Update();
        }
    }

    private static ResourceDictionary CreatePaletteDictionary(bool dark)
    {
        var dict = new ResourceDictionary
        {
            Source = new Uri(dark ? DarkUri : LightUri, UriKind.Absolute)
        };
        dict[ThemeDictionaryMarker] = dark ? "Dark" : "Light";
        return dict;
    }

    private static bool IsThemeDictionary(ResourceDictionary dict)
    {
        if (dict.Contains(ThemeDictionaryMarker))
        {
            return true;
        }
        string? src = dict.Source?.OriginalString;
        return !string.IsNullOrEmpty(src) &&
               (src.EndsWith("Themes/Light.xaml", StringComparison.OrdinalIgnoreCase) ||
                src.EndsWith("Themes/Dark.xaml", StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsControlsDictionary(ResourceDictionary dict)
    {
        string? src = dict.Source?.OriginalString;
        return !string.IsNullOrEmpty(src) &&
               src.EndsWith("Themes/FluentControls.xaml", StringComparison.OrdinalIgnoreCase);
    }

    private static void SwapPaletteDictionary(ResourceDictionary targetRoot, bool ensureControls)
    {
        bool dark = IsDarkResolved;
        string expected = dark ? "Dark" : "Light";

        int themeIndex = -1;
        bool hasControls = false;
        for (int i = 0; i < targetRoot.MergedDictionaries.Count; i++)
        {
            ResourceDictionary d = targetRoot.MergedDictionaries[i];
            if (IsThemeDictionary(d))
            {
                if (themeIndex < 0)
                {
                    themeIndex = i;
                }
            }
            else if (IsControlsDictionary(d))
            {
                hasControls = true;
            }
        }

        if (themeIndex >= 0)
        {
            ResourceDictionary existing = targetRoot.MergedDictionaries[themeIndex];
            string? tag = existing.Contains(ThemeDictionaryMarker) ? existing[ThemeDictionaryMarker] as string : null;
            if (!string.Equals(tag, expected, StringComparison.OrdinalIgnoreCase))
            {
                targetRoot.MergedDictionaries[themeIndex] = CreatePaletteDictionary(dark);
            }
        }
        else
        {
            targetRoot.MergedDictionaries.Insert(0, CreatePaletteDictionary(dark));
        }

        if (ensureControls && !hasControls)
        {
            targetRoot.MergedDictionaries.Add(new ResourceDictionary
            {
                Source = new Uri(ControlsUri, UriKind.Absolute)
            });
        }
    }

    private static void ApplyToApplication()
    {
        Application? app = Application.Current;
        if (app == null)
        {
            return;
        }

        if (!app.Dispatcher.CheckAccess())
        {
            app.Dispatcher.BeginInvoke(() => SwapPaletteDictionary(app.Resources, ensureControls: true));
            return;
        }

        SwapPaletteDictionary(app.Resources, ensureControls: true);
    }

    private static void EnsureWindowLocalDictionaries(Window window)
    {
        SwapPaletteDictionary(window.Resources, ensureControls: true);
    }

    private static void TrackWindow(Window window)
    {
        bool alreadyTracked = false;
        lock (SyncLock)
        {
            for (int i = TrackedWindows.Count - 1; i >= 0; i--)
            {
                if (!TrackedWindows[i].TryGetTarget(out Window? w))
                {
                    TrackedWindows.RemoveAt(i);
                }
                else if (ReferenceEquals(w, window))
                {
                    alreadyTracked = true;
                }
            }

            if (!alreadyTracked)
            {
                TrackedWindows.Add(new WeakReference<Window>(window));
            }
        }

        if (!alreadyTracked)
        {
            window.SourceInitialized += (_, _) => ApplyDwmTitleBarTheme(window, IsDarkResolved);
        }
    }

    private static void RefreshTrackedWindows(bool attachLocalThemeIfNoApp)
    {
        bool dark = IsDarkResolved;
        List<Window> alive = [];
        lock (SyncLock)
        {
            for (int i = TrackedWindows.Count - 1; i >= 0; i--)
            {
                if (TrackedWindows[i].TryGetTarget(out Window? w))
                {
                    alive.Add(w);
                }
                else
                {
                    TrackedWindows.RemoveAt(i);
                }
            }
        }

        foreach (Window w in alive)
        {
            void UpdateWin()
            {
                if (attachLocalThemeIfNoApp)
                {
                    EnsureWindowLocalDictionaries(w);
                }
                ApplyDwmTitleBarTheme(w, dark);
            }

            if (w.Dispatcher.CheckAccess())
            {
                UpdateWin();
            }
            else
            {
                w.Dispatcher.BeginInvoke(UpdateWin);
            }
        }
    }

    private static void ApplyDwmTitleBarTheme(Window window, bool dark)
    {
        try
        {
            var helper = new WindowInteropHelper(window);
            IntPtr hwnd = helper.Handle;
            if (hwnd == IntPtr.Zero)
            {
                return;
            }

            int useDark = dark ? 1 : 0;
            int hr = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref useDark, sizeof(int));
            if (hr != 0)
            {
                _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkModeLegacy, ref useDark, sizeof(int));
            }
        }
        catch
        {
            // Ignore on older OS builds or headless test hosts.
        }
    }

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
}
