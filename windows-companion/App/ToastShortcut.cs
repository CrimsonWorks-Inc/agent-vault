using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

namespace AgentVault.Companion.Windows;

// The Start menu shortcut supplies the unpackaged app identity to the shell.
internal static class ToastShortcut
{
    private static readonly Guid ShellLinkClass = new("00021401-0000-0000-C000-000000000046");
    private static readonly Guid AppUserModel = new("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3");

    public static void Install(string id, Guid activator)
    {
        var programs = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
        if (string.IsNullOrEmpty(programs)) return;
        Directory.CreateDirectory(programs);
        var path = Path.Combine(programs, "agent-vault companion.lnk");
        var link = Activator.CreateInstance(Type.GetTypeFromCLSID(ShellLinkClass, throwOnError: true)!)!;
        var shell = (IShellLink)link;
        var file = (IPersistFile)link;
        var properties = (IPropertyStore)link;
        var executable = Environment.ProcessPath!;
        // Avoid rewriting the shortcut on every login. Recreate it if the
        // portable executable moved to a different folder.
        if (File.Exists(path))
        {
            try
            {
                file.Load(path, 0);
                var current = new System.Text.StringBuilder(32768);
                shell.GetPath(current, current.Capacity, IntPtr.Zero, 4); // SLGP_RAWPATH
                if (string.Equals(current.ToString(), executable, StringComparison.OrdinalIgnoreCase))
                    return;
            }
            catch (COMException) { }
        }

        shell.SetPath(executable);
        shell.SetDescription("agent-vault companion");
        var name = Marshal.StringToCoTaskMemUni(id);
        var guid = Marshal.AllocCoTaskMem(Marshal.SizeOf<Guid>());
        try
        {
            Marshal.StructureToPtr(activator, guid, fDeleteOld: false);
            var identity = new PropertyKey(AppUserModel, 5); // PKEY_AppUserModel_ID
            var clsid = new PropertyKey(AppUserModel, 26); // PKEY_AppUserModel_ToastActivatorCLSID
            properties.SetValue(in identity, new PropertyValue { Type = 31, Pointer = name }); // VT_LPWSTR
            properties.SetValue(in clsid, new PropertyValue { Type = 72, Pointer = guid }); // VT_CLSID
            properties.Commit();
            file.Save(path, true);
        }
        finally
        {
            Marshal.FreeCoTaskMem(guid);
            Marshal.FreeCoTaskMem(name);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct PropertyKey(Guid Format, uint Id);

    // PROPVARIANT includes a 16-byte union on x64, including its two-pointer forms.
    [StructLayout(LayoutKind.Explicit, Size = 24)]
    private struct PropertyValue
    {
        [FieldOffset(0)] public ushort Type;
        [FieldOffset(8)] public IntPtr Pointer;
    }

    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IPropertyStore
    {
        void GetCount(out uint count);
        void GetAt(uint index, out PropertyKey key);
        void GetValue(in PropertyKey key, out PropertyValue value);
        void SetValue(in PropertyKey key, in PropertyValue value);
        void Commit();
    }

    [ComImport, Guid("000214F9-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellLink
    {
        void GetPath([MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder path, int length, IntPtr findData, uint flags);
        void GetIDList(out IntPtr list);
        void SetIDList(IntPtr list);
        void GetDescription([MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder description, int length);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string description);
        void GetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder directory, int length);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string directory);
        void GetArguments([MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder arguments, int length);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string arguments);
        void GetHotkey(out short hotkey);
        void SetHotkey(short hotkey);
        void GetShowCmd(out int command);
        void SetShowCmd(int command);
        void GetIconLocation([MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder path, int length, out int index);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string path, int index);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string path, uint reserved);
        void Resolve(IntPtr window, uint flags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string path);
    }
}
