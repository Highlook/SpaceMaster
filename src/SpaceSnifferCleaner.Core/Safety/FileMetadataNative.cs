using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.Core.Safety;

public interface IFileMetadataProvider
{
    IEnumerable<string> EnumerateDirectories(string directoryPath);
    IEnumerable<string> EnumerateFiles(string directoryPath);
    FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory);
}

public sealed class WindowsFileMetadataProvider : IFileMetadataProvider
{
    private const uint FileAttributeOffline = 0x00001000;
    private const uint FileAttributeRecallOnOpen = 0x00040000;
    private const uint FileAttributeRecallOnDataAccess = 0x00400000;
    private const uint CloudPlaceholderMask = FileAttributeOffline | FileAttributeRecallOnOpen | FileAttributeRecallOnDataAccess;

    public IEnumerable<string> EnumerateDirectories(string directoryPath)
    {
        return Directory.EnumerateDirectories(ProtectedPathCatalog.ToLongIoPath(directoryPath));
    }

    public IEnumerable<string> EnumerateFiles(string directoryPath)
    {
        return Directory.EnumerateFiles(ProtectedPathCatalog.ToLongIoPath(directoryPath));
    }

    public FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory)
    {
        string canonical = ProtectedPathCatalog.CanonicalizePath(path);
        if (string.IsNullOrEmpty(canonical))
        {
            return null;
        }

        string longPath = ProtectedPathCatalog.ToLongIoPath(canonical);
        FileAttributes attrs;
        try
        {
            attrs = File.GetAttributes(longPath);
        }
        catch (UnauthorizedAccessException)
        {
            return new FileMetadataSnapshot(
                canonical, 0L, 0L, false, DateTime.MinValue, DateTime.MinValue,
                FileAttributes.Normal, ReparsePointState.Unknown, null, null, 1,
                false, false, false, isDirectory);
        }
        catch (IOException)
        {
            return new FileMetadataSnapshot(
                canonical, 0L, 0L, false, DateTime.MinValue, DateTime.MinValue,
                FileAttributes.Normal, ReparsePointState.Unknown, null, null, 1,
                false, false, false, isDirectory);
        }
        catch
        {
            return null;
        }

        bool isReparse = (attrs & FileAttributes.ReparsePoint) != 0;
        bool isSparse = (attrs & FileAttributes.SparseFile) != 0;
        bool isCompressed = (attrs & FileAttributes.Compressed) != 0;
        bool isCloudPlaceholder = ((uint)attrs & CloudPlaceholderMask) != 0;
        ReparsePointState reparseState = isReparse ? ReparsePointState.ReparsePoint : ReparsePointState.Normal;

        if (isDirectory)
        {
            DateTime dirWrite = DateTime.MinValue;
            DateTime dirAccess = DateTime.MinValue;
            try
            {
                dirWrite = Directory.GetLastWriteTimeUtc(longPath);
                dirAccess = Directory.GetLastAccessTimeUtc(longPath);
            }
            catch { }

            return new FileMetadataSnapshot(
                canonical, 0L, 0L, false, dirWrite, dirAccess, attrs,
                reparseState, null, null, 1, isCloudPlaceholder, isSparse, isCompressed, IsDirectory: true);
        }

        long logicalBytes = 0L;
        DateTime lastWriteUtc = DateTime.MinValue;
        DateTime lastAccessUtc = DateTime.MinValue;
        try
        {
            var fi = new FileInfo(longPath);
            logicalBytes = fi.Length;
            lastWriteUtc = fi.LastWriteTimeUtc;
            lastAccessUtc = fi.LastAccessTimeUtc;
        }
        catch
        {
            return null;
        }

        long allocatedBytes = logicalBytes;
        bool allocatedKnown = false;
        string? volSerial = null;
        string? fileIndex = null;
        int linkCount = 1;

        // Safety invariant: NEVER open cloud placeholder files or reparse points for handle info (prevents triggering downloads!)
        if (!isReparse && !isCloudPlaceholder)
        {
            try
            {
                uint low = GetCompressedFileSizeW(longPath, out uint high);
                int err = Marshal.GetLastWin32Error();
                if (!(low == 0xFFFFFFFF && err != 0))
                {
                    allocatedBytes = (long)(((ulong)high << 32) | low);
                    allocatedKnown = true;
                }
            }
            catch { }

            try
            {
                using SafeFileHandle handle = CreateFileW(
                    longPath,
                    dwDesiredAccess: 0, // FILE_READ_ATTRIBUTES only; no content read
                    dwShareMode: FileShare.ReadWrite | FileShare.Delete,
                    lpSecurityAttributes: IntPtr.Zero,
                    dwCreationDisposition: FileMode.Open,
                    dwFlagsAndAttributes: 0x02000000, // FILE_FLAG_BACKUP_SEMANTICS
                    hTemplateFile: IntPtr.Zero);

                if (!handle.IsInvalid && GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION info))
                {
                    volSerial = info.dwVolumeSerialNumber.ToString("X8");
                    ulong idx = ((ulong)info.nFileIndexHigh << 32) | info.nFileIndexLow;
                    fileIndex = idx.ToString("X16");
                    linkCount = Math.Max(1, (int)info.nNumberOfLinks);
                }
            }
            catch { }
        }

        return new FileMetadataSnapshot(
            CanonicalPath: canonical,
            LogicalBytes: logicalBytes,
            AllocatedBytes: allocatedKnown ? allocatedBytes : logicalBytes,
            IsAllocatedKnown: allocatedKnown,
            LastWriteTimeUtc: lastWriteUtc,
            LastAccessTimeUtc: lastAccessUtc,
            Attributes: attrs,
            ReparseState: reparseState,
            VolumeSerial: volSerial,
            FileIndex: fileIndex,
            LinkCount: linkCount,
            IsCloudPlaceholder: isCloudPlaceholder,
            IsSparse: isSparse,
            IsCompressed: isCompressed,
            IsDirectory: false);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint dwFileAttributes;
        public FILETIME ftCreationTime;
        public FILETIME ftLastAccessTime;
        public FILETIME ftLastWriteTime;
        public uint dwVolumeSerialNumber;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint nNumberOfLinks;
        public uint nFileIndexHigh;
        public uint nFileIndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetCompressedFileSizeW(string lpFileName, out uint lpFileSizeHigh);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        FileShare dwShareMode,
        IntPtr lpSecurityAttributes,
        FileMode dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);
}
