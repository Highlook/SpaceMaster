using SpaceSnifferCleaner.Cli;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

public sealed class SnapshotAndCliTests : IDisposable
{
    private readonly string _tempDir;

    public SnapshotAndCliTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"SSC_SnapCliTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true);
        }
        catch { }
    }

    [Fact]
    public void T09_SnapshotDiff_Reports360MiBGrowth_AndRejectsVolumeSwapOrElevationDrop()
    {
        const long mib = 1024L * 1024L;
        var service = new SnapshotDiffService();
        string logDir = @"D:\App\Logs";

        var baseSnap = new VolumeSnapshot(
            SnapshotVersion: "2.0",
            TimestampUtc: DateTime.UtcNow.AddDays(-7),
            VolumeId: "VOL-1234",
            CanonicalRoot: @"D:\",
            ProfileName: "Deep",
            RulesVersion: "2.0",
            IsElevated: true,
            SkippedRegionCount: 0,
            DirectoryBytesByPath: new Dictionary<string, long> { [logDir] = 100 * mib },
            AppBytesByName: new Dictionary<string, long> { ["App"] = 100 * mib });

        var currSnap = baseSnap with
        {
            TimestampUtc = DateTime.UtcNow,
            DirectoryBytesByPath = new Dictionary<string, long> { [logDir] = 460 * mib },
            AppBytesByName = new Dictionary<string, long> { ["App"] = 460 * mib }
        };

        SnapshotDiffReport diff = service.Compare(baseSnap, currSnap);
        Assert.True(diff.IsComparable);
        Assert.Single(diff.Entries);
        Assert.Equal("Grown", diff.Entries[0].ChangeKind);
        Assert.Equal(360 * mib, diff.Entries[0].DeltaBytes);
        Assert.Equal(360 * mib, diff.TotalDeltaBytes);

        // Same drive letter, swapped volume serial/GUID -> MUST be incomparable
        SnapshotDiffReport volMismatch = service.Compare(baseSnap, currSnap with { VolumeId = "VOL-USB-9999" });
        Assert.False(volMismatch.IsComparable);
        Assert.NotNull(volMismatch.IncomparableReason);

        // Elevation downgrade (admin -> standard user) -> MUST be incomparable
        SnapshotDiffReport elevDrop = service.Compare(baseSnap, currSnap with { IsElevated = false });
        Assert.False(elevDrop.IsComparable);
        Assert.NotNull(elevDrop.IncomparableReason);

        // Customer + volume isolation & persistence roundtrip
        string saved = service.SaveSnapshot(baseSnap, _tempDir, "CustomerA");
        Assert.True(File.Exists(saved));
        Assert.NotNull(service.LoadLatestSnapshot(_tempDir, "CustomerA", "VOL-1234"));
        Assert.Null(service.LoadLatestSnapshot(_tempDir, "CustomerB", "VOL-1234"));
    }

    [Fact]
    public void TechnicianConfigStore_IsolatesExclusionsByCustomerAndVolume()
    {
        var store = new TechnicianConfigStore(_tempDir);
        var cfg = TechnicianProfileConfig.CreateDefault() with { LargeFileThresholdMiB = 64, DuplicateMinKiB = 512 };
        store.SaveProfile(cfg);
        Assert.Equal(64, store.LoadProfile().LargeFileThresholdMiB);
        Assert.Equal(512, store.LoadProfile().DuplicateMinKiB);

        store.SaveExclusions("CustA", "VOL1", [@"D:\KeepA"]);
        store.SaveExclusions("CustB", "VOL1", [@"D:\KeepB"]);

        Assert.Equal([@"D:\KeepA"], store.LoadExclusions("CustA", "VOL1"));
        Assert.Equal([@"D:\KeepB"], store.LoadExclusions("CustB", "VOL1"));
        Assert.Empty(store.LoadExclusions("CustA", "VOL2"));
    }

    [Fact]
    public void DiagnosticReportExporter_RedactsUserNameAndPersonalFilenames()
    {
        string rawUserPath = @"C:\Users\ZhangSan\Documents\SecretTaxReturn2026.pdf";
        string redacted = DiagnosticReportExporter.RedactSensitiveText(rawUserPath, redactPersonalInfo: true);
        Assert.DoesNotContain("ZhangSan", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("SecretTaxReturn2026.pdf", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("<已脱敏用户>", redacted);

        var report = new ScanReport(DateTime.UtcNow, @"C:\", 100_000, 40_000, false, false, [], null, [], [], [], [], [], null, [], [], [], [],
            AppBreakdowns: [new AppSpaceBreakdown(@"C:\Users\ZhangSan\App", 5000, 5000, 3, "App", [], false)]);
        string md = DiagnosticReportExporter.ExportClientMarkdown(report, redactPersonalInfo: true);
        Assert.DoesNotContain("ZhangSan", md, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("隐私保护", md);
    }

    [Fact]
    public void CliArgs_SupportsProfilesAndOverrides_PreservesNoFlags_AndHasNoLiveDeleteFlag()
    {
        Assert.True(Program.TryParseArgs(
            ["--scan", "--drive", "D", "--profile", "exhaustive", "--no-duplicates", "--large-file-mib", "16", "--duplicate-min-kib", "128", "--age-days", "30", "--client-report", "out.md"],
            out Program.CliOptions? opts,
            out string? err));
        Assert.Null(err);
        Assert.NotNull(opts);
        Assert.Equal("exhaustive", opts!.ProfileName);
        Assert.True(opts.NoDuplicates);
        Assert.Equal(16, opts.LargeFileMiB);
        Assert.Equal(128, opts.DuplicateMinKiB);
        Assert.Equal(30, opts.AgeDays);
        Assert.Equal("out.md", opts.ClientReportPath);

        // Reject invalid profile
        Assert.False(Program.TryParseArgs(["--scan", "--profile", "nuclear"], out _, out string? profErr));
        Assert.NotNull(profErr);

        // Reject any unattended live-delete flag
        Assert.False(Program.TryParseArgs(["--scan", "--delete"], out _, out string? delErr));
        Assert.NotNull(delErr);
        Assert.False(Program.TryParseArgs(["--scan", "--force-clean"], out _, out _));
    }
}
