using System;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace AgentVault.Companion.Windows;

internal static class TrayRegistration
{
    // WinForms keeps the shell identity private. Only the smoke test queries it.
    public static bool Exists(NotifyIcon icon)
    {
        const BindingFlags fields = BindingFlags.Instance | BindingFlags.NonPublic;
        if (typeof(NotifyIcon).GetField("_window", fields)?.GetValue(icon) is not NativeWindow window ||
            typeof(NotifyIcon).GetField("_id", fields)?.GetValue(icon) is not uint id)
            return false;
        var identifier = new IconIdentifier { Size = Marshal.SizeOf<IconIdentifier>(), Window = window.Handle, Id = id };
        return Shell_NotifyIconGetRect(ref identifier, out _) == 0;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IconIdentifier
    {
        public int Size;
        public IntPtr Window;
        public uint Id;
        public Guid Guid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IconRectangle { public int Left, Top, Right, Bottom; }

    [DllImport("shell32.dll")]
    private static extern int Shell_NotifyIconGetRect(ref IconIdentifier identifier, out IconRectangle rectangle);
}
