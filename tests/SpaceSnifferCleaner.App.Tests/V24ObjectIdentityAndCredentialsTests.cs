using System.IO;
using System.Runtime.InteropServices;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V24ObjectIdentityAndCredentialsTests
{
    private const int MiB = 1024 * 1024;
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string lpFileName, string lpExistingFileName, IntPtr lpSecurityAttributes);

    private static string Cache(SyntheticWorkspaceFixture fx) =>
        Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");

    private static MockRecycleBinService RecordOnly() => new((paths, _) =>
        new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));

    private static CleanupExecutor Executor(MockRecycleBinService bin) =>
        new(new PathGuard(), bin, new MockCommandRunner());

    private static ScanCandidateItem CacheItem(string dir, long bytes) => new(
        "cache", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
        RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", dir, null, bytes,
        true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");

    [Theory]
    [InlineData("diff-size")]
    [InlineData("same-size-restored-mtime")]
    [InlineData("mid-rewrite-restored-mtime")]
    [InlineData("exclusive-lock")]
    [InlineData("added-hardlink")]
    [InlineData("readonly-control")]
    public async Task HandleBoundPermanentDelete_EnforcesStrictObjectIdentity(string scenario)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string dir = Cache(fx);
        string recycleFile = fx.CreateFile(Path.Combine(dir, "notes.txt"), 1024);
        string target = fx.CreateFile(Path.Combine(dir, "f_000001"), 4096);
        DateTime origStamp = File.GetLastWriteTimeUtc(target);
        if (scenario == "readonly-control")
        {
            File.SetAttributes(target, FileAttributes.ReadOnly);
        }

        string hardlinkPath = Path.Combine(fx.SystemDriveRoot, "extra_link.bin");
        FileStream? heldLock = null;
        var bin = new MockRecycleBinService((paths, _) =>
        {
            Assert.Equal(recycleFile, Assert.Single(paths));
            if (scenario == "diff-size")
            {
                File.Move(target, Path.Combine(dir, "orig.saved"));
                fx.CreateFile(target, 8192);
            }
            else if (scenario == "same-size-restored-mtime")
            {
                File.Move(target, Path.Combine(dir, "orig.saved"));
                byte[] replacement = new byte[4096];
                Array.Fill(replacement, (byte)0x5A);
                File.WriteAllBytes(target, replacement);
                File.SetLastWriteTimeUtc(target, origStamp);
            }
            else if (scenario == "mid-rewrite-restored-mtime")
            {
                using (var fs = File.Open(target, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    fs.Position = 2048;
                    int b = fs.ReadByte();
                    fs.Position = 2048;
                    fs.WriteByte((byte)(b ^ 0xFF));
                }
                File.SetLastWriteTimeUtc(target, origStamp);
            }
            else if (scenario == "exclusive-lock")
            {
                heldLock = File.Open(target, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            }
            else if (scenario == "added-hardlink")
            {
                Assert.True(CreateHardLinkW(hardlinkPath, target, IntPtr.Zero));
            }
            return new RecycleOperationResult(true, 0, 1, 0, [], "record only");
        });

        try
        {
            ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
            var item = CacheItem(dir, 5120);
            var builder = new CleanupPlanBuilder();
            CleanupPlan plan = builder.BuildPlan(env, [item], [], Recycle, Recycle, false);
            CleanupPlan finalPlan = builder.ApplyConfirmedPolicyToFrozenPlan(plan, env, [item], [], DeletionMode.PermanentDelete, Recycle, false, true);

            CleanupAuditReport audit = await Executor(bin).ExecuteAsync(new CleanupExecutionRequest(
                env, [item], [], DeletionMode.PermanentDelete, Recycle, false, false, false,
                Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: finalPlan, PermanentDeleteVerifiedRebuildableOnly: true));

            Assert.Equal(1024L, audit.ActualRecycledBytes);
            if (scenario == "readonly-control")
            {
                Assert.False(File.Exists(target));
                Assert.Equal(4096L, audit.ActualPermanentDeletedBytes);
            }
            else
            {
                Assert.True(File.Exists(target), $"Scenario {scenario} must protect target file.");
                Assert.Equal(0L, audit.ActualPermanentDeletedBytes);
            }
        }
        finally
        {
            heldLock?.Dispose();
            if (File.Exists(target))
            {
                try { File.SetAttributes(target, FileAttributes.Normal); } catch { }
            }
        }
    }

    [Fact]
    public async Task RecyclePartialFailure_ExcludesFailedFileBytesFromRecycledTotal()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string dir = Cache(fx);
        string okFile = fx.CreateFile(Path.Combine(dir, "ok.txt"), 1024);
        string failFile = fx.CreateFile(Path.Combine(dir, "fail.txt"), 2048);

        var bin = new MockRecycleBinService((paths, _) =>
        {
            string p = Assert.Single(paths);
            if (p.Equals(failFile, StringComparison.OrdinalIgnoreCase))
            {
                return new RecycleOperationResult(false, unchecked((int)0x80070020), 0, 1, [failFile], "sharing violation");
            }
            return new RecycleOperationResult(true, 0, 1, 0, [], "ok");
        });

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
        var item = CacheItem(dir, 3072);
        var builder = new CleanupPlanBuilder();
        var preview = builder.BuildPlan(env, [item], [], Recycle, Recycle, false);
        var approved = builder.ApplyConfirmedPolicyToFrozenPlan(preview, env, [item], [], Recycle, Recycle, false, false);
        CleanupAuditReport audit = await Executor(bin).ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Recycle, Recycle, false, false, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: approved));

        Assert.Equal(1024L, audit.ActualRecycledBytes);
        Assert.Equal(1, audit.TotalDeletedFiles);
        Assert.True(audit.TotalSkippedItems >= 1);
        Assert.Contains(okFile, bin.Requests.SelectMany(r => r));
    }

    [Theory]
    [InlineData(4 * MiB - 1)]
    [InlineData(4 * MiB)]
    [InlineData(4 * MiB + 1)]
    public async Task FullHashCredential_Covers4MiBBoundaryAndPolicyRoundTrip(int sizeBytes)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string dir = Cache(fx);
        string file = fx.CreateFile(Path.Combine(dir, "f_000002"), sizeBytes);

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
        var item = CacheItem(dir, sizeBytes);
        var builder = new CleanupPlanBuilder();
        CleanupPlan plan = builder.BuildPlan(env, [item], [], Recycle, Recycle, false);

        PlannedFileEntry entry0 = Assert.Single(plan.Items.SelectMany(i => i.ExpandedFiles));
        Assert.False(string.IsNullOrEmpty(entry0.FullContentHash));

        // Round-trip: Recycle -> Permanent -> Recycle -> Permanent
        CleanupPlan p1 = builder.ApplyConfirmedPolicyToFrozenPlan(plan, env, [item], [], DeletionMode.PermanentDelete, Recycle, false, true);
        Assert.Equal(DeletionMode.PermanentDelete, p1.Items.SelectMany(i => i.ExpandedFiles).Single().EffectiveMode);
        CleanupPlan p2 = builder.ApplyConfirmedPolicyToFrozenPlan(p1, env, [item], [], Recycle, Recycle, false, false);
        Assert.Equal(DeletionMode.MoveToRecycleBin, p2.Items.SelectMany(i => i.ExpandedFiles).Single().EffectiveMode);
        CleanupPlan p3 = builder.ApplyConfirmedPolicyToFrozenPlan(p2, env, [item], [], DeletionMode.PermanentDelete, Recycle, false, true);
        PlannedFileEntry entry3 = p3.Items.SelectMany(i => i.ExpandedFiles).Single();
        Assert.Equal(DeletionMode.PermanentDelete, entry3.EffectiveMode);
        Assert.Equal(entry0.FullContentHash, entry3.FullContentHash);

        // Mutate 1 byte in the middle and restore timestamp -> must NOT delete
        DateTime stamp = File.GetLastWriteTimeUtc(file);
        using (var fs = File.Open(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            fs.Position = sizeBytes / 2;
            int old = fs.ReadByte();
            fs.Position = sizeBytes / 2;
            fs.WriteByte((byte)(old ^ 1));
        }
        File.SetLastWriteTimeUtc(file, stamp);

        CleanupAuditReport audit = await Executor(RecordOnly()).ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], DeletionMode.PermanentDelete, Recycle, false, false, false,
            Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: p3, PermanentDeleteVerifiedRebuildableOnly: true));

        Assert.True(File.Exists(file));
        Assert.Equal(0L, audit.ActualPermanentDeletedBytes);
    }

    [Fact]
    public void ReviewTimeExclusiveLock_FailsClosedAndSkipsFile()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string dir = Cache(fx);
        string locked = fx.CreateFile(Path.Combine(dir, "locked.bin"), 5 * MiB);

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
        var item = CacheItem(dir, 5 * MiB);
        using (fx.LockFile(locked))
        {
            CleanupPlan plan = new CleanupPlanBuilder().BuildPlan(env, [item], [], Recycle, Recycle, false);
            Assert.Empty(plan.Items.SelectMany(i => i.ExpandedFiles));
            Assert.True(plan.TotalSkippedInaccessibleFiles >= 1);
        }
    }

    [Fact]
    public void HandleBoundDeleter_RejectsEntryWithoutFullContentHash()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string dir = Cache(fx);
        string target = fx.CreateFile(Path.Combine(dir, "nocred.bin"), 4096);
        var fi = new FileInfo(target);
        var entry = new PlannedFileEntry(
            target, fi.Length, fi.Length, fi.LastWriteTimeUtc, "00000001:0000000000000001", 1,
            "browser-chrome-cache", "cache", DeletionMode.PermanentDelete,
            PartialContentHash: "ABCD", IsVerifiedRebuildableCache: true, FullContentHash: null);

        HandleBoundDeleteResult res = HandleBoundFileDeleter.VerifyAndDeletePermanentlyByHandle(
            entry, fx.SystemDriveRoot, new HashSet<string>(StringComparer.OrdinalIgnoreCase));

        Assert.False(res.Deleted);
        Assert.Equal("MissingFullContentCredential", res.FailureCode);
        Assert.True(File.Exists(target));
    }
}
