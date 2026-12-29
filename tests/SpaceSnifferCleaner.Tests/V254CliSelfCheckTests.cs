using System.IO;
using System.IO.Compression;
using System.Text.Json;
using SpaceSnifferCleaner.Cli;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

public sealed class V254CliSelfCheckTests
{
    [Fact]
    public async Task CliSelfCheck_MissingDrive_ReturnsNonZeroExitCode_AndDoesNotBorrowVolumeCapacity()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var present = DriveInfo.GetDrives().Select(d => char.ToUpperInvariant(d.Name[0])).ToHashSet();
        char missingLetter = "ZYXWVUTSRQPONMLKJIHGFED".First(c => !present.Contains(c));
        string exportDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "cli_missing_export"));

        int exitCode = await Program.Main(
            ["--self-check", "--self-check-profile", "basic", "--drive", $"{missingLetter}:\\", "--export-acceptance", exportDir]);

        Assert.NotEqual(0, exitCode);
        string zipPath = Assert.Single(Directory.GetFiles(exportDir, "*.zip"));
        using ZipArchive zip = ZipFile.OpenRead(zipPath);
        using var envSr = new StreamReader(zip.GetEntry("environment.json")!.Open());
        using JsonDocument envDoc = JsonDocument.Parse(envSr.ReadToEnd());
        Assert.Equal("Unavailable", envDoc.RootElement.GetProperty("driveRole").GetString());
        Assert.Equal(JsonValueKind.Null, envDoc.RootElement.GetProperty("driveTotalBytes").ValueKind);

        using var resSr = new StreamReader(zip.GetEntry("acceptance-results.json")!.Open());
        using JsonDocument resDoc = JsonDocument.Parse(resSr.ReadToEnd());
        JsonElement a05 = resDoc.RootElement.EnumerateArray().Single(e => e.GetProperty("testId").GetString() == "A05");
        Assert.Equal("FAIL", a05.GetProperty("status").GetString());
    }

    [Fact]
    public async Task CliSelfCheck_MissingDriveDeep_CountsBlockedInSummaryAndPrintsPostExportReceipt()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var present = DriveInfo.GetDrives().Select(d => char.ToUpperInvariant(d.Name[0])).ToHashSet();
        char missingLetter = "ZYXWVUTSRQPONMLKJIHGFED".First(c => !present.Contains(c));
        string exportDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "cli_missing_deep"));

        TextWriter origOut = Console.Out;
        var capturedOut = new StringWriter();
        int exitCode;
        try
        {
            Console.SetOut(capturedOut);
            exitCode = await Program.Main(
                ["--self-check", "--self-check-profile", "deep", "--drive", $"{missingLetter}:\\", "--export-acceptance", exportDir]);
        }
        finally
        {
            Console.SetOut(origOut);
        }

        Assert.NotEqual(0, exitCode);
        string stdout = capturedOut.ToString();
        Assert.Contains("BLOCKED=2", stdout, StringComparison.Ordinal);
        Assert.Contains("SHA256=", stdout, StringComparison.Ordinal);
        Assert.Contains("post-export summary", stdout, StringComparison.Ordinal);

        string zipPath = Assert.Single(Directory.GetFiles(exportDir, "*.zip"));
        using ZipArchive zip = ZipFile.OpenRead(zipPath);
        using var sumSr = new StreamReader(zip.GetEntry("summary.md")!.Open());
        string summaryMd = sumSr.ReadToEnd();
        Assert.Contains("BLOCKED `2`", summaryMd, StringComparison.Ordinal);
        Assert.Contains("共 `23` 项", summaryMd, StringComparison.Ordinal);
    }
}
