using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;

namespace SpaceSnifferCleaner.App.Themes;

internal static class MonitorWorkAreaHelper
{
    private const uint MonitorDefaultToNearest = 0x00000002;

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private struct MonitorInfo
    {
        public int Size;
        public NativeRect Monitor;
        public NativeRect Work;
        public uint Flags;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint dwFlags);

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    private static extern bool GetMonitorInfo(IntPtr hMonitor, ref MonitorInfo lpmi);

    public static IntPtr GetMonitorHandle(Window window)
    {
        try
        {
            IntPtr hwnd = new WindowInteropHelper(window).Handle;
            if (hwnd == IntPtr.Zero)
            {
                return IntPtr.Zero;
            }
            return MonitorFromWindow(hwnd, MonitorDefaultToNearest);
        }
        catch
        {
            return IntPtr.Zero;
        }
    }

    public static Rect GetMonitorWorkAreaDip(Window window)
    {
        try
        {
            IntPtr hMonitor = GetMonitorHandle(window);
            if (hMonitor != IntPtr.Zero)
            {
                var info = new MonitorInfo { Size = Marshal.SizeOf<MonitorInfo>() };
                if (GetMonitorInfo(hMonitor, ref info))
                {
                    int pxW = info.Work.Right - info.Work.Left;
                    int pxH = info.Work.Bottom - info.Work.Top;
                    if (pxW > 0 && pxH > 0)
                    {
                        DpiScale dpi = VisualTreeHelper.GetDpi(window);
                        double sx = dpi.DpiScaleX > 0 ? dpi.DpiScaleX : 1.0;
                        double sy = dpi.DpiScaleY > 0 ? dpi.DpiScaleY : 1.0;
                        return new Rect(
                            info.Work.Left / sx,
                            info.Work.Top / sy,
                            pxW / sx,
                            pxH / sy);
                    }
                }
            }
        }
        catch
        {
            // Fall back to primary monitor work area when Win32 monitor lookup is unavailable.
        }

        return SystemParameters.WorkArea;
    }
}
