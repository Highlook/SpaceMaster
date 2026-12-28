using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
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

public sealed record HandleBoundDeleteResult(
    bool Deleted,
    string FailureCode,
    string Message,
    string? LivePhysicalFileId = null
);

/// <summary>
/// Opens a target file exclusively without following reparse points, validates its exact identity,
/// metadata, final resolved path, link count, and full SHA-256 content hash on THAT SAME kernel handle,
/// and deletes THAT SAME handle via SetFileInformationByHandle (never closing and deleting by path).
/// Fail-closed on every unknown, locked, mismatch, or OS API failure.
/// </summary>
public static class HandleBoundFileDeleter
{
    private const uint FileReadData = 0x0001;
    private const uint FileReadAttributes = 0x0080;
    private const uint FileWriteAttributes = 0x0100;
    private const uint DeleteAccess = 0x00010000;
    private const uint RequiredAccess = FileReadData | FileReadAttributes | FileWriteAttributes | DeleteAccess;

    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileFlagSequentialScan = 0x08000000;
    private const uint OpenFlags = FileFlagOpenReparsePoint | FileFlagSequentialScan;

    private const uint FileAttributeReadOnly = 0x00000001;
    private const uint FileAttributeDirectory = 0x00000010;
    private const uint FileAttributeNormal = 0x00000080;
    private const uint FileAttributeReparsePoint = 0x00000400;
    private const uint FileAttributeSparseFile = 0x00000200;
    private const uint FileAttributeOffline = 0x00001000;
    private const uint FileAttributeRecallOnOpen = 0x00040000;
    private const uint FileAttributeRecallOnDataAccess = 0x00400000;
    private const uint CloudPlaceholderMask = FileAttributeOffline | FileAttributeRecallOnOpen | FileAttributeRecallOnDataAccess;

    private const uint FileDispositionDelete = 0x00000001;
    private const uint FileDispositionPosixSemantics = 0x00000002;

    private const int ErrorInvalidFunction = 1;
    private const int ErrorNotSupported = 50;
    private const int ErrorInvalidParameter = 87;

    private enum FILE_INFO_BY_HANDLE_CLASS
    {
        FileBasicInfo = 0,
        FileDispositionInfo = 4,
        FileDispositionInfoEx = 21
    }

    public static HandleBoundDeleteResult VerifyAndDeletePermanentlyByHandle(
        PlannedFileEntry expected,
        string expectedTargetDriveRoot,
        IReadOnlySet<string> retainedPhysicalIds,
        Func<string, (bool Ok, string? Status, string? Message)>? verifyRetainedCopy = null)
    {
        ArgumentNullException.ThrowIfNull(expected);
        if (ProductBuildPolicy.IsReadOnlyDiagnosticBuild)
        {
            return new HandleBoundDeleteResult(
                false,
                "BlockedReadOnlyDiagnosticBuild",
                "只读诊断候选版禁止永久删除文件。",
                null);
        }
        string normFile = ProtectedPathCatalog.CanonicalizePath(expected.CanonicalPath);
        string normDriveRoot = ProtectedPathCatalog.CanonicalizePath(expectedTargetDriveRoot);
        if (string.IsNullOrEmpty(normFile) || string.IsNullOrEmpty(normDriveRoot))
        {
            return new HandleBoundDeleteResult(false, "InvalidPath", "文件路径或目标卷路径无效，已拒绝永久删除。");
        }

        if (!ProtectedPathCatalog.IsEqualOrDescendant(normFile, normDriveRoot))
        {
            return new HandleBoundDeleteResult(false, "WrongDrive", $"文件路径 '{normFile}' 超出目标卷 '{normDriveRoot}'。");
        }

        if (string.IsNullOrWhiteSpace(expected.FullContentHash))
        {
            return new HandleBoundDeleteResult(false, "MissingFullContentCredential",
                $"缺少完整内容哈希凭据，拒绝永久删除（请重新核对）: {Path.GetFileName(normFile)}");
        }

        if (string.IsNullOrWhiteSpace(expected.PhysicalFileId))
        {
            return new HandleBoundDeleteResult(false, "MissingPhysicalIdentity",
                $"缺少文件实体标识凭据，拒绝永久删除（请重新核对）: {Path.GetFileName(normFile)}");
        }

        if (new PathGuard().CheckReparsePointOrInside(normFile, normDriveRoot) != ReparsePointState.Normal)
        {
            return new HandleBoundDeleteResult(false, "ReparsePointOrUnknown",
                $"路径存在重解析点或属性未知，已拒绝永久删除: {Path.GetFileName(normFile)}");
        }

        string longPath = ProtectedPathCatalog.ToLongIoPath(normFile);
        using SafeFileHandle handle = CreateFileW(
            longPath,
            RequiredAccess,
            dwShareMode: FileShare.None, // Exclusive lock prevents concurrent rename/write/replacement
            IntPtr.Zero,
            FileMode.Open,
            OpenFlags,
            IntPtr.Zero);

        if (handle.IsInvalid)
        {
            int openErr = Marshal.GetLastWin32Error();
            return new HandleBoundDeleteResult(false, "LockedOrInaccessible",
                $"无法独占打开目标文件 (Win32={openErr})，已跳过永久删除: {Path.GetFileName(normFile)}");
        }

        if (!GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION info))
        {
            int infoErr = Marshal.GetLastWin32Error();
            return new HandleBoundDeleteResult(false, "HandleInfoFailed",
                $"无法读取文件句柄信息 (Win32={infoErr})，已拒绝永久删除: {Path.GetFileName(normFile)}");
        }

        if ((info.dwFileAttributes & FileAttributeDirectory) != 0)
        {
            return new HandleBoundDeleteResult(false, "IsDirectory", "目标变为目录，已拒绝永久删除。");
        }

        if ((info.dwFileAttributes & FileAttributeReparsePoint) != 0)
        {
            return new HandleBoundDeleteResult(false, "ReparsePoint", "目标文件为重解析点，已拒绝永久删除。");
        }

        if ((info.dwFileAttributes & CloudPlaceholderMask) != 0 || (info.dwFileAttributes & FileAttributeSparseFile) != 0)
        {
            return new HandleBoundDeleteResult(false, "SpecialReadOnlyAttribute", "目标文件为云占位符或稀疏文件，已拒绝永久删除。");
        }

        string liveVolSerial = info.dwVolumeSerialNumber.ToString("X8");
        ulong liveFileIndex = ((ulong)info.nFileIndexHigh << 32) | info.nFileIndexLow;
        string livePhysId = $"{liveVolSerial}:{liveFileIndex:X16}";

        if (!string.Equals(livePhysId, expected.PhysicalFileId, StringComparison.OrdinalIgnoreCase))
        {
            return new HandleBoundDeleteResult(false, "PhysicalIdentityMismatch",
                $"文件实体身份已变更（原 {expected.PhysicalFileId}，现 {livePhysId}），已拒绝删除新对象，请重新核对: {Path.GetFileName(normFile)}",
                livePhysId);
        }

        if (retainedPhysicalIds.Contains(livePhysId))
        {
            return new HandleBoundDeleteResult(false, "RetainedHardLinkAlias",
                $"命中保留副本的物理硬链接别名，已拒绝永久删除: {Path.GetFileName(normFile)}",
                livePhysId);
        }

        int liveLinks = Math.Max(1, (int)info.nNumberOfLinks);
        if (liveLinks > Math.Max(1, expected.LinkCount))
        {
            return new HandleBoundDeleteResult(false, "LinkCountIncreased",
                $"文件在核对后新增了硬链接（原 {expected.LinkCount}，现 {liveLinks}），已拒绝永久删除: {Path.GetFileName(normFile)}",
                livePhysId);
        }

        long liveSize = ((long)info.nFileSizeHigh << 32) | info.nFileSizeLow;
        if (liveSize != expected.SizeBytes)
        {
            return new HandleBoundDeleteResult(false, "SizeMismatch",
                $"文件大小已变化（预期 {expected.SizeBytes} B，实际 {liveSize} B），已拒绝永久删除: {Path.GetFileName(normFile)}",
                livePhysId);
        }

        long writeTicks = ((long)info.ftLastWriteTime.dwHighDateTime << 32) | info.ftLastWriteTime.dwLowDateTime;
        DateTime liveWriteUtc = DateTime.FromFileTimeUtc(writeTicks);
        if (liveWriteUtc != expected.LastWriteTimeUtc)
        {
            return new HandleBoundDeleteResult(false, "TimestampMismatch",
                $"文件修改时间已变化，已拒绝永久删除: {Path.GetFileName(normFile)}",
                livePhysId);
        }

        // Confirm the final resolved path of THIS handle matches expected canonical path and stays within target drive
        string? finalPath = TryGetFinalPathName(handle);
        if (string.IsNullOrEmpty(finalPath))
        {
            return new HandleBoundDeleteResult(false, "FinalPathUnavailable",
                $"无法通过句柄确认最终文件路径，已拒绝永久删除: {Path.GetFileName(normFile)}",
                livePhysId);
        }

        string normFinalPath = ProtectedPathCatalog.CanonicalizePath(StripExtendedPrefix(finalPath));
        if (!ProtectedPathCatalog.IsEqualOrDescendant(normFinalPath, normDriveRoot) ||
            !string.Equals(normFinalPath, normFile, StringComparison.OrdinalIgnoreCase))
        {
            return new HandleBoundDeleteResult(false, "FinalPathMismatch",
                $"句柄最终路径 ('{normFinalPath}') 与核对路径 ('{normFile}') 不一致，已拒绝永久删除。",
                livePhysId);
        }

        // Full SHA-256 verification directly on THIS SAME exclusive kernel handle
        string? liveSha256 = ComputeSha256FromHandle(handle);
        if (liveSha256 == null)
        {
            return new HandleBoundDeleteResult(false, "ContentReadFailed",
                $"无法从句柄读取完整内容校验，已拒绝永久删除: {Path.GetFileName(normFile)}",
                livePhysId);
        }

        if (!string.Equals(liveSha256, expected.FullContentHash, StringComparison.OrdinalIgnoreCase))
        {
            return new HandleBoundDeleteResult(false, "ContentHashMismatch",
                $"文件完整内容哈希已变化，已拒绝永久删除: {Path.GetFileName(normFile)}",
                livePhysId);
        }

        // Re-verify retained duplicate copy (if any) immediately before setting delete disposition
        if (verifyRetainedCopy != null)
        {
            (bool retainedOk, string? retainedCode, string? retainedMsg) = verifyRetainedCopy(livePhysId);
            if (!retainedOk)
            {
                return new HandleBoundDeleteResult(false, retainedCode ?? "SkippedRetainedCopyChanged",
                    retainedMsg ?? "保留副本校验失败，已拒绝永久删除。",
                    livePhysId);
            }
        }

        // Clear ReadOnly attribute on THIS SAME handle without touching timestamps
        if ((info.dwFileAttributes & FileAttributeReadOnly) != 0)
        {
            uint clearedAttrs = info.dwFileAttributes & ~FileAttributeReadOnly;
            if (clearedAttrs == 0) clearedAttrs = FileAttributeNormal;

            var basicInfo = new FILE_BASIC_INFO
            {
                CreationTime = 0,
                LastAccessTime = 0,
                LastWriteTime = 0,
                ChangeTime = 0,
                FileAttributes = clearedAttrs
            };

            if (!SetFileInformationByHandleBasic(handle, FILE_INFO_BY_HANDLE_CLASS.FileBasicInfo, ref basicInfo, (uint)Marshal.SizeOf<FILE_BASIC_INFO>()))
            {
                int attrErr = Marshal.GetLastWin32Error();
                return new HandleBoundDeleteResult(false, "ClearReadOnlyFailed",
                    $"无法通过句柄解除只读属性 (Win32={attrErr})，已拒绝永久删除: {Path.GetFileName(normFile)}",
                    livePhysId);
            }
        }

        // Mark THIS SAME handle for deletion via POSIX semantics first, falling back to FileDispositionInfo if unsupported
        var dispEx = new FILE_DISPOSITION_INFO_EX { Flags = FileDispositionDelete | FileDispositionPosixSemantics };
        bool marked = SetFileInformationByHandleDispEx(
            handle, FILE_INFO_BY_HANDLE_CLASS.FileDispositionInfoEx, ref dispEx, (uint)Marshal.SizeOf<FILE_DISPOSITION_INFO_EX>());
        if (!marked)
        {
            int exErr = Marshal.GetLastWin32Error();
            if (exErr is ErrorInvalidParameter or ErrorNotSupported or ErrorInvalidFunction)
            {
                var disp = new FILE_DISPOSITION_INFO { DeleteFile = 1 };
                marked = SetFileInformationByHandleDisp(
                    handle, FILE_INFO_BY_HANDLE_CLASS.FileDispositionInfo, ref disp, (uint)Marshal.SizeOf<FILE_DISPOSITION_INFO>());
            }

            if (!marked)
            {
                int delErr = Marshal.GetLastWin32Error();
                return new HandleBoundDeleteResult(false, "HandleDispositionFailed",
                    $"句柄绑定删除处置失败 (Win32={delErr})，已拒绝退化为按路径删除: {Path.GetFileName(normFile)}",
                    livePhysId);
            }
        }

        // Closing the SafeFileHandle commits deletion atomically for THIS exact verified object.
        return new HandleBoundDeleteResult(true, string.Empty, "已通过句柄绑定校验并永久删除。", livePhysId);
    }

    private static string? ComputeSha256FromHandle(SafeFileHandle handle)
    {
        try
        {
            if (!SetFilePointerEx(handle, 0, out _, 0)) // FILE_BEGIN
            {
                return null;
            }

            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[64 * 1024];
            while (true)
            {
                if (!ReadFile(handle, buffer, (uint)buffer.Length, out uint bytesRead, IntPtr.Zero))
                {
                    return null;
                }

                if (bytesRead == 0)
                {
                    break;
                }

                hasher.AppendData(buffer, 0, (int)bytesRead);
            }

            return Convert.ToHexString(hasher.GetHashAndReset());
        }
        catch
        {
            return null;
        }
    }

    private static string? TryGetFinalPathName(SafeFileHandle handle)
    {
        const uint fileNameNormalized = 0x0;
        var sb = new StringBuilder(512);
        uint len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, fileNameNormalized);
        if (len == 0)
        {
            return null;
        }

        if (len >= sb.Capacity)
        {
            sb = new StringBuilder((int)len + 4);
            len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, fileNameNormalized);
            if (len == 0 || len >= sb.Capacity)
            {
                return null;
            }
        }

        return sb.ToString();
    }

    private static string StripExtendedPrefix(string path)
    {
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + path.Substring(@"\\?\UNC\".Length);
        }

        if (path.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
        {
            return path.Substring(@"\\?\".Length);
        }

        return path;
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

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_BASIC_INFO
    {
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public long ChangeTime;
        public uint FileAttributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_DISPOSITION_INFO
    {
        public byte DeleteFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_DISPOSITION_INFO_EX
    {
        public uint Flags;
    }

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

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        StringBuilder lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFilePointerEx(
        SafeFileHandle hFile,
        long liDistanceToMove,
        out long lpNewFilePointer,
        uint dwMoveMethod);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadFile(
        SafeFileHandle hFile,
        byte[] lpBuffer,
        uint nNumberOfBytesToRead,
        out uint lpNumberOfBytesRead,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandleBasic(
        SafeFileHandle hFile,
        FILE_INFO_BY_HANDLE_CLASS fileInformationClass,
        ref FILE_BASIC_INFO lpFileInformation,
        uint dwBufferSize);

    [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandleDisp(
        SafeFileHandle hFile,
        FILE_INFO_BY_HANDLE_CLASS fileInformationClass,
        ref FILE_DISPOSITION_INFO lpFileInformation,
        uint dwBufferSize);

    [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandleDispEx(
        SafeFileHandle hFile,
        FILE_INFO_BY_HANDLE_CLASS fileInformationClass,
        ref FILE_DISPOSITION_INFO_EX lpFileInformation,
        uint dwBufferSize);
}
