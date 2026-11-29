using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Xml.Linq;
using Microsoft.Win32;
using Windows.Data.Xml.Dom;
using Windows.UI.Notifications;

namespace AgentVault.Companion.Windows;

internal static class Settings
{
    private const string Preferences = @"Software\ioLite Labs\agent-vault-companion";
    private const string Run = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunName = "agent-vault-companion";
    public static bool Notifications
    {
        get { using var key = Registry.CurrentUser.OpenSubKey(Preferences); return key?.GetValue("Notifications") is not 0; }
        set { using var key = Registry.CurrentUser.CreateSubKey(Preferences); key.SetValue("Notifications", value ? 1 : 0); }
    }
    public static bool StartAtLogin
    {
        get { using var key = Registry.CurrentUser.OpenSubKey(Run); return string.Equals(key?.GetValue(RunName) as string, QuotedExecutable, StringComparison.OrdinalIgnoreCase); }
        set
        {
            using var key = Registry.CurrentUser.CreateSubKey(Run);
            if (value && IsTemporary) throw new IOException("Extract the companion to a permanent folder before enabling Start at login.");
            if (value) key.SetValue(RunName, QuotedExecutable);
            else key.DeleteValue(RunName, throwOnMissingValue: false);
        }
    }
    private static bool IsTemporary => Environment.ProcessPath is { } path &&
        Path.GetFullPath(path).StartsWith(Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar)
            + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    public static void RepairStartupPath()
    {
        using var key = Registry.CurrentUser.OpenSubKey(Run);
        if (key?.GetValue(RunName) is string previous && !StartAtLogin && !IsTemporary)
            StartAtLogin = true;
    }

    public static string QuotedExecutable => $"\"{Environment.ProcessPath}\"";

    public static void Open(string target) => Process.Start(new ProcessStartInfo(target) { UseShellExecute = true });
}

internal sealed class Toasts : IDisposable
{
    public const string Id = "com.iolitelabs.agentvault.companion";
    private static readonly Guid ActivationId = new("E9A9420C-D013-4C43-803D-05D5D99A1B9E");
    private readonly ToastNotifier? notifier;
    private readonly uint registration;
    private readonly string? registrationProblem;

    public Toasts(Action showFlyout)
    {
        try
        {
            using var app = Registry.CurrentUser.CreateSubKey($@"Software\Classes\AppUserModelId\{Id}");
            app.SetValue("DisplayName", "agent-vault");
            app.SetValue("CustomActivator", ActivationId.ToString("B"));
            using var server = Registry.CurrentUser.CreateSubKey($@"Software\Classes\CLSID\{ActivationId:B}\LocalServer32");
            server.SetValue("", Settings.QuotedExecutable + " --toast-activated");
            Marshal.ThrowExceptionForHR(SetCurrentProcessExplicitAppUserModelID(Id));
            ToastShortcut.Install(Id, ActivationId);
            var id = ActivationId;
            Marshal.ThrowExceptionForHR(CoRegisterClassObject(ref id, new ToastClassFactory(showFlyout), 4, 1, out registration));
            notifier = ToastNotificationManager.CreateToastNotifier(Id);
        }
        catch (Exception error) when (error is COMException or IOException or UnauthorizedAccessException or SecurityException)
        {
            registrationProblem = $"Toast registration failed ({error.GetType().Name}, 0x{error.HResult:X8}).";
        }
    }

    public bool Blocked => AvailabilityProblem is not null;

    internal string? AvailabilityProblem
    {
        get
        {
            if (registrationProblem is not null) return registrationProblem;
            try
            {
                var setting = notifier?.Setting;
                return setting == NotificationSetting.Enabled ? null : $"Windows notification setting: {setting}.";
            }
            catch (COMException error) { return $"Windows could not read notification settings (0x{error.HResult:X8})."; }
        }
    }

    public string? Post(Notice notice)
    {
        if (notifier is null) return registrationProblem;
        // The shell enforces notification settings even when they cannot be
        // queried yet, such as before the app's first notification.
        try
        {
            notifier.Show(new ToastNotification(Payload(notice)));
            return null;
        }
        catch (COMException error) { return $"Windows could not post the toast (0x{error.HResult:X8})."; }
    }

    internal static XmlDocument Payload(Notice notice)
    {
        var xml = new XElement("toast", new XElement("visual", new XElement("binding",
            new XAttribute("template", "ToastGeneric"),
            new XElement("text", notice.Title),
            new XElement("text", notice.Hint is null ? notice.Body :
                notice.Body[..^notice.Hint.Length].TrimEnd()),
            notice.Hint is null ? null : new XElement("text",
                new XAttribute("placement", "attribution"), notice.Hint))));
        var document = new XmlDocument();
        document.LoadXml(xml.ToString(SaveOptions.DisableFormatting));
        return document;
    }

    public void Dispose()
    {
        if (registration != 0) _ = CoRevokeClassObject(registration);
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SetCurrentProcessExplicitAppUserModelID(string appId);
    [DllImport("ole32.dll")]
    private static extern int CoRegisterClassObject(ref Guid clsid, [MarshalAs(UnmanagedType.Interface)] IToastClassFactory factory,
        uint context, uint flags, out uint cookie);
    [DllImport("ole32.dll")]
    private static extern int CoRevokeClassObject(uint cookie);
}

[ComVisible(true), Guid("00000001-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IToastClassFactory
{
    [PreserveSig] int CreateInstance(IntPtr outer, ref Guid iid, out IntPtr instance);
    [PreserveSig] int LockServer([MarshalAs(UnmanagedType.Bool)] bool locked);
}

[ComVisible(true), ClassInterface(ClassInterfaceType.None)]
public sealed class ToastClassFactory(Action showFlyout) : IToastClassFactory
{
    public int CreateInstance(IntPtr outer, ref Guid iid, out IntPtr instance)
    {
        instance = IntPtr.Zero;
        if (outer != IntPtr.Zero) return unchecked((int)0x80040110); // CLASS_E_NOAGGREGATION
        var unknown = Marshal.GetIUnknownForObject(new ToastActivation(showFlyout));
        try { return Marshal.QueryInterface(unknown, in iid, out instance); }
        finally { Marshal.Release(unknown); }
    }

    public int LockServer(bool locked) => 0;
}

[ComVisible(true), Guid("53E31837-6600-4A81-9395-75CFFE746F94"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IToastActivation
{
    [PreserveSig] int Activate([MarshalAs(UnmanagedType.LPWStr)] string appId,
        [MarshalAs(UnmanagedType.LPWStr)] string arguments, IntPtr input, uint inputCount);
}

[ComVisible(true), ClassInterface(ClassInterfaceType.None)]
public sealed class ToastActivation(Action showFlyout) : IToastActivation
{
    public int Activate(string appId, string arguments, IntPtr input, uint inputCount)
    {
        if (appId == Toasts.Id) showFlyout();
        return 0;
    }
}

internal static class Listeners
{
    public static bool OwnedBy(Uri link, int pid)
    {
        var found = false;
        // IPv4 and IPv6 listener tables must both agree about this port.
        return CheckTable(2, link.Port, pid, ref found) &&
               CheckTable(23, link.Port, pid, ref found) && found;
    }

    private static bool CheckTable(int family, int port, int pid, ref bool found)
    {
        const uint insufficientBuffer = 122;
        const int ownerPidListener = 3;
        var size = 0;
        if (GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, ownerPidListener, 0) != insufficientBuffer)
            return false;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var capacity = size;
            var buffer = Marshal.AllocHGlobal(capacity);
            try
            {
                var result = GetExtendedTcpTable(buffer, ref size, false, family, ownerPidListener, 0);
                if (result == insufficientBuffer) continue;
                if (result != 0 || size > capacity) return false;
                var table = new byte[size];
                Marshal.Copy(buffer, table, 0, size);
                return ListenerTable.Check(table, family == 23, port, pid, ref found);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        return false;
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool sort,
        int family, int tableClass, uint reserved);
}
