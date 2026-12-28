using System.Runtime.InteropServices;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Execution;

public sealed class RecycleBinService : IRecycleBinService
{
    public const int ShellMaxPath = 259;

    private const uint FOF_SILENT = 0x0004;
    private const uint FOF_NOCONFIRMATION = 0x0010;
    private const uint FOF_NOERRORUI = 0x0400;
    private const uint FOFX_RECYCLEONDELETE = 0x00080000;
    private const uint RecycleFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOFX_RECYCLEONDELETE;

    private const int BatchSize = 50;

    private static readonly Guid ClsidFileOperation = new("3ad05575-8857-4850-9277-11b85bdb8e09");
    private static readonly Guid IidIShellItem = new("43826d1e-e718-42ee-bc55-a1e261c37bfe");

    public RecycleOperationResult MoveFilesToRecycleBin(
        IReadOnlyList<string> filePaths,
        CancellationToken cancellationToken = default)
    {
        if (ProductBuildPolicy.IsReadOnlyDiagnosticBuild)
        {
            string[] blocked = filePaths?.ToArray() ?? [];
            return new RecycleOperationResult(
                Succeeded: false,
                HResult: unchecked((int)0x80070005),
                MovedCount: 0,
                FailedCount: blocked.Length,
                FailedPaths: blocked,
                Message: "BlockedReadOnlyDiagnosticBuild: 只读诊断候选版禁止移入回收站。");
        }

        if (filePaths == null || filePaths.Count == 0)
        {
            return new RecycleOperationResult(true, 0, 0, 0, [], "No files supplied for Recycle Bin.");
        }

        var validPaths = new List<string>();
        var failedPaths = new List<string>();

        foreach (string rawPath in filePaths)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string canonical = ProtectedPathCatalog.CanonicalizePath(rawPath);
            if (string.IsNullOrEmpty(canonical))
            {
                failedPaths.Add(rawPath ?? string.Empty);
                continue;
            }

            if (canonical.Length > ShellMaxPath)
            {
                failedPaths.Add(canonical);
                continue;
            }

            validPaths.Add(canonical);
        }

        if (validPaths.Count == 0)
        {
            return new RecycleOperationResult(
                Succeeded: false,
                HResult: unchecked((int)0x800700CE), // ERROR_FILENAME_EXCED_RANGE
                MovedCount: 0,
                FailedCount: failedPaths.Count,
                FailedPaths: failedPaths,
                Message: "All paths exceed MAX_PATH (259) or are invalid for Shell Recycle Bin.");
        }

        if (Thread.CurrentThread.GetApartmentState() == ApartmentState.STA)
        {
            return ExecuteOnStaThread(validPaths, failedPaths, cancellationToken);
        }

        RecycleOperationResult? result = null;
        Exception? capturedEx = null;

        var staThread = new Thread(() =>
        {
            try
            {
                result = ExecuteOnStaThread(validPaths, failedPaths, cancellationToken);
            }
            catch (Exception ex)
            {
                capturedEx = ex;
            }
        });
        staThread.SetApartmentState(ApartmentState.STA);
        staThread.IsBackground = true;
        staThread.Start();
        staThread.Join();

        if (capturedEx != null)
        {
            if (capturedEx is OperationCanceledException)
            {
                throw capturedEx;
            }

            return new RecycleOperationResult(
                Succeeded: false,
                HResult: capturedEx.HResult,
                MovedCount: 0,
                FailedCount: filePaths.Count,
                FailedPaths: filePaths.ToArray(),
                Message: $"Recycle Bin COM invocation failed: {capturedEx.Message}");
        }

        return result!;
    }

    private static RecycleOperationResult ExecuteOnStaThread(
        List<string> validPaths,
        List<string> failedPaths,
        CancellationToken cancellationToken)
    {
        int totalMoved = 0;
        int lastHr = 0;

        for (int offset = 0; offset < validPaths.Count; offset += BatchSize)
        {
            cancellationToken.ThrowIfCancellationRequested();

            int count = Math.Min(BatchSize, validPaths.Count - offset);
            List<string> batch = validPaths.GetRange(offset, count);

            (bool batchOk, int batchHr, bool aborted) = TryRecycleBatch(batch);
            if (batchOk && !aborted)
            {
                totalMoved += batch.Count;
                continue;
            }

            lastHr = batchHr;

            // Fall back to item-by-item inside the failed batch so individual failures are isolated and logged accurately
            foreach (string singlePath in batch)
            {
                cancellationToken.ThrowIfCancellationRequested();
                (bool singleOk, int singleHr, bool singleAborted) = TryRecycleBatch([singlePath]);
                if (singleOk && !singleAborted)
                {
                    totalMoved++;
                }
                else
                {
                    if (singleHr != 0)
                    {
                        lastHr = singleHr;
                    }

                    failedPaths.Add(singlePath);
                }
            }
        }

        bool succeeded = failedPaths.Count == 0;
        string message = succeeded
            ? $"Moved {totalMoved} item(s) to Recycle Bin."
            : $"Moved {totalMoved} item(s) to Recycle Bin; {failedPaths.Count} item(s) failed (HR=0x{lastHr:X8}).";

        return new RecycleOperationResult(
            Succeeded: succeeded,
            HResult: lastHr,
            MovedCount: totalMoved,
            FailedCount: failedPaths.Count,
            FailedPaths: failedPaths,
            Message: message);
    }

    private static (bool Succeeded, int HResult, bool Aborted) TryRecycleBatch(IReadOnlyList<string> paths)
    {
        Type? comType = Type.GetTypeFromCLSID(ClsidFileOperation);
        if (comType == null)
        {
            return (false, unchecked((int)0x80040154), false); // REGDB_E_CLASSNOTREG
        }

        object? rawObj = null;
        IFileOperation? fileOp = null;
        var shellItems = new List<IShellItem>(paths.Count);

        try
        {
            rawObj = Activator.CreateInstance(comType);
            fileOp = rawObj as IFileOperation;
            if (fileOp == null)
            {
                return (false, unchecked((int)0x80004002), false); // E_NOINTERFACE
            }

            int hr = fileOp.SetOperationFlags(RecycleFlags);
            if (hr < 0)
            {
                return (false, hr, false);
            }

            foreach (string path in paths)
            {
                hr = SHCreateItemFromParsingName(path, IntPtr.Zero, IidIShellItem, out IShellItem? item);
                if (hr < 0 || item == null)
                {
                    return (false, hr, false);
                }

                shellItems.Add(item);
                hr = fileOp.DeleteItem(item, IntPtr.Zero);
                if (hr < 0)
                {
                    return (false, hr, false);
                }
            }

            hr = fileOp.PerformOperations();
            int abortHr = fileOp.GetAnyOperationsAborted(out bool aborted);
            if (abortHr < 0)
            {
                aborted = false;
            }

            return (hr >= 0 && !aborted, hr, aborted);
        }
        catch (COMException comEx)
        {
            return (false, comEx.HResult, false);
        }
        catch (Exception ex)
        {
            return (false, ex.HResult, false);
        }
        finally
        {
            foreach (IShellItem item in shellItems)
            {
                try
                {
                    Marshal.FinalReleaseComObject(item);
                }
                catch
                {
                    // Ignore COM release errors
                }
            }

            if (fileOp != null)
            {
                try
                {
                    Marshal.FinalReleaseComObject(fileOp);
                }
                catch
                {
                    // Ignore COM release errors
                }
            }
            else if (rawObj != null && Marshal.IsComObject(rawObj))
            {
                try
                {
                    Marshal.FinalReleaseComObject(rawObj);
                }
                catch
                {
                    // Ignore COM release errors
                }
            }
        }
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    private static extern int SHCreateItemFromParsingName(
        [MarshalAs(UnmanagedType.LPWStr)] string pszPath,
        IntPtr pbc,
        [MarshalAs(UnmanagedType.LPStruct)] Guid riid,
        out IShellItem? ppv);

    [ComImport]
    [Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem
    {
        [PreserveSig]
        int BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);

        [PreserveSig]
        int GetParent(out IShellItem ppsi);

        [PreserveSig]
        int GetDisplayName(uint sigdnName, [MarshalAs(UnmanagedType.LPWStr)] out string ppszName);

        [PreserveSig]
        int GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);

        [PreserveSig]
        int Compare(IShellItem psi, uint hint, out int piOrder);
    }

    [ComImport]
    [Guid("947aab5f-0a5c-4c13-b4d6-4bf7836fc9f8")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IFileOperation
    {
        [PreserveSig]
        int Advise(IntPtr pfops, out uint pdwCookie);

        [PreserveSig]
        int Unadvise(uint dwCookie);

        [PreserveSig]
        int SetOperationFlags(uint dwOperationFlags);

        [PreserveSig]
        int SetProgressMessage([MarshalAs(UnmanagedType.LPWStr)] string pszMessage);

        [PreserveSig]
        int SetProgressDialog(IntPtr popd);

        [PreserveSig]
        int SetProperties(IntPtr pproparray);

        [PreserveSig]
        int SetOwnerWindow(IntPtr hwndOwner);

        [PreserveSig]
        int ApplyPropertiesToItem(IShellItem psiItem);

        [PreserveSig]
        int ApplyPropertiesToItems(IntPtr punkItems);

        [PreserveSig]
        int RenameItem(IShellItem psiItem, [MarshalAs(UnmanagedType.LPWStr)] string pszNewName, IntPtr pfopsItem);

        [PreserveSig]
        int RenameItems(IntPtr pUnkItems, [MarshalAs(UnmanagedType.LPWStr)] string pszNewName);

        [PreserveSig]
        int MoveItem(IShellItem psiItem, IShellItem psiDestinationFolder, [MarshalAs(UnmanagedType.LPWStr)] string pszNewName, IntPtr pfopsItem);

        [PreserveSig]
        int MoveItems(IntPtr punkItems, IShellItem psiDestinationFolder);

        [PreserveSig]
        int CopyItem(IShellItem psiItem, IShellItem psiDestinationFolder, [MarshalAs(UnmanagedType.LPWStr)] string pszCopyName, IntPtr pfopsItem);

        [PreserveSig]
        int CopyItems(IntPtr punkItems, IShellItem psiDestinationFolder);

        [PreserveSig]
        int DeleteItem(IShellItem psiItem, IntPtr pfopsItem);

        [PreserveSig]
        int DeleteItems(IntPtr punkItems);

        [PreserveSig]
        int NewItem(IShellItem psiDestinationFolder, uint dwFileAttributes, [MarshalAs(UnmanagedType.LPWStr)] string pszName, [MarshalAs(UnmanagedType.LPWStr)] string pszTemplateName, IntPtr pfopsItem);

        [PreserveSig]
        int PerformOperations();

        [PreserveSig]
        int GetAnyOperationsAborted([MarshalAs(UnmanagedType.Bool)] out bool pfAnyOperationsAborted);
    }
}
