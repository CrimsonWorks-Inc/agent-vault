using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace AgentVault.Companion;

internal static class ProcessPolicy
{
    internal static void ApplyEnvironment(ProcessStartInfo info)
    {
        info.Environment.Clear();
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var temp = Path.Combine(local, "Temp");
        info.Environment["SystemRoot"] = windows;
        info.Environment["windir"] = windows;
        info.Environment["PATH"] = string.Join(Path.PathSeparator, Path.Combine(windows, "System32"), windows);
        info.Environment["USERNAME"] = Environment.UserName;
        info.Environment["USERPROFILE"] = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        info.Environment["LOCALAPPDATA"] = local;
        info.Environment["APPDATA"] = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        info.Environment["ProgramData"] = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        info.Environment["ProgramFiles"] = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        info.Environment["TEMP"] = temp;
        info.Environment["TMP"] = temp;
    }

    [SupportedOSPlatform("windows")]
    internal static bool TrustedInstall(string path)
    {
        try
        {
            var file = new FileInfo(path);
            var folder = file.Directory!;
            for (DirectoryInfo? directory = folder; directory is not null; directory = directory.Parent)
            {
                if ((directory.Attributes & FileAttributes.ReparsePoint) != 0) return false;
                if (!TrustedAcl(directory.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access),
                    protectReplacementOnly: directory != folder)) return false;
            }
            return (file.Attributes & FileAttributes.ReparsePoint) == 0 &&
                TrustedAcl(file.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    internal static bool TrustedAcl(FileSystemSecurity security, bool protectReplacementOnly = false)
    {
        static bool Administrator(IdentityReference? identity) => identity?.Value is
            "S-1-5-32-544" or "S-1-5-18" or "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        if (!Administrator(security.GetOwner(typeof(SecurityIdentifier)))) return false;
        const uint replace = (uint)(FileSystemRights.Delete |
            FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership)
            | 0x10000000; // GENERIC_ALL
        var write = protectReplacementOnly ? replace : replace | (uint)FileSystemRights.Write | 0x40000000; // GENERIC_WRITE
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        if (descriptor.DiscretionaryAcl is not { } acl) return false;
        foreach (GenericAce entry in acl)
        {
            if (entry.AceFlags.HasFlag(AceFlags.InheritOnly)) continue;
            if (entry is not QualifiedAce ace) return false;
            if (ace.AceQualifier == AceQualifier.AccessAllowed &&
                ((uint)ace.AccessMask & write) != 0 && !Administrator(ace.SecurityIdentifier)) return false;
        }
        return true;
    }

    internal static bool LocalPath(string directory)
    {
        if (!Path.IsPathFullyQualified(directory)) return false;
        var root = Path.GetPathRoot(directory);
        return root is { Length: 3 } && char.IsAsciiLetter(root[0]) && root[1] == ':' &&
            new DriveInfo(root).DriveType == DriveType.Fixed;
    }
}

internal sealed class ChildJob : IDisposable
{
    private readonly SafeFileHandle handle;

    public ChildJob()
    {
        handle = CreateJobObject(IntPtr.Zero, IntPtr.Zero);
        var limits = new ExtendedLimits { Basic = new BasicLimits { Flags = 0x2000 } };
        if (!handle.IsInvalid && SetInformationJobObject(handle, 9, ref limits, Marshal.SizeOf<ExtendedLimits>()))
            return;
        var error = Marshal.GetLastWin32Error();
        handle.Dispose();
        throw new System.ComponentModel.Win32Exception(error);
    }

    public bool Add(Process process) => AssignProcessToJobObject(handle, process.SafeHandle);
    public void Dispose() => handle.Dispose();

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimits
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr MinWorkingSet, MaxWorkingSet;
        public uint ActiveProcesses;
        public UIntPtr Affinity;
        public uint Priority, Scheduling;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimits
    {
        public BasicLimits Basic;
        public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
        public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle CreateJobObject(IntPtr attributes, IntPtr name);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int informationClass, ref ExtendedLimits information, int length);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);
}
