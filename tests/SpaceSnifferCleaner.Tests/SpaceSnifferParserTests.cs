using System.Text;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.SpaceSniffer;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

public sealed class SpaceSnifferParserTests : IDisposable
{
    private readonly SyntheticWorkspaceFixture _fx = new();

    public void Dispose() => _fx.Dispose();

    [Theory]
    [InlineData("0b", 0L)]
    [InlineData("512b", 512L)]
    [InlineData("1024 bytes", 1024L)]
    [InlineData("4KB", 4L * 1024)]
    [InlineData("1,024 KB", 1024L * 1024)]
    [InlineData("1.5 MB", 1572864L)]
    [InlineData("2 GB", 2L * 1024 * 1024 * 1024)]
    [InlineData("1 TB", 1024L * 1024 * 1024 * 1024)]
    [InlineData("", 0L)]
    [InlineData("invalid", 0L)]
    public void ParseSizeBytes_ParsesAllUnitsAndFormats(string input, long expected)
    {
        Assert.Equal(expected, SpaceSnifferExportParser.ParseSizeBytes(input));
    }

    [Fact]
    public void ParseGroupedByFolder_ParsesFoldersChildrenAndChinesePaths()
    {
        const string sample = """
            C:\target\缓存目录 [8KB]
              [     4KB] test1.txt
              [    512b] empty_note.log

            C:\target\缓存目录\sub [4KB]
              [     0b] zero.tmp
              [   3.5KB] 中文文件.dat
            """;

        IReadOnlyList<SpaceSnifferEntry> entries = SpaceSnifferExportParser.ParseGroupedByFolder(sample);

        Assert.Equal(6, entries.Count);
        Assert.Equal(@"C:\target\缓存目录", entries[0].Path);
        Assert.True(entries[0].IsDirectory);
        Assert.Equal(8 * 1024L, entries[0].DiskSizeBytes);
        Assert.Equal(@"C:\target", entries[0].ParentPath);

        Assert.Equal(@"C:\target\缓存目录\test1.txt", entries[1].Path);
        Assert.False(entries[1].IsDirectory);
        Assert.Equal(4 * 1024L, entries[1].DiskSizeBytes);
        Assert.Equal(@"C:\target\缓存目录", entries[1].ParentPath);

        Assert.Equal(512L, entries[2].DiskSizeBytes);
        Assert.Equal(0L, entries[4].DiskSizeBytes);
        Assert.Equal(@"C:\target\缓存目录\sub\中文文件.dat", entries[5].Path);
    }

    [Fact]
    public void ParseFirstLevelFolders_ParsesFoldersAndSizes()
    {
        const string sample = """
            D:\Logs [1.5 MB]
            D:\测试数据\Cache [2 GB]
            """;

        IReadOnlyList<SpaceSnifferEntry> entries = SpaceSnifferExportParser.ParseFirstLevelFolders(sample);

        Assert.Equal(2, entries.Count);
        Assert.All(entries, e => Assert.True(e.IsDirectory));
        Assert.Equal(@"D:\Logs", entries[0].Path);
        Assert.Equal(1572864L, entries[0].DiskSizeBytes);
        Assert.Equal(@"D:\测试数据\Cache", entries[1].Path);
        Assert.Equal(2L * 1024 * 1024 * 1024, entries[1].DiskSizeBytes);
    }

    [Fact]
    public void ParseSimpleFileList_ParsesAllNonEmptyFilePaths()
    {
        const string sample = """
            C:\Temp\a.log

            C:\Temp\中文\b.tmp
            """;

        IReadOnlyList<SpaceSnifferEntry> entries = SpaceSnifferExportParser.ParseSimpleFileList(sample);

        Assert.Equal(2, entries.Count);
        Assert.All(entries, e => Assert.False(e.IsDirectory));
        Assert.Equal(@"C:\Temp\a.log", entries[0].Path);
        Assert.Equal(@"C:\Temp", entries[0].ParentPath);
        Assert.Equal(@"C:\Temp\中文\b.tmp", entries[1].Path);
    }

    [Fact]
    public void ParseSummary_ParsesTotalSizeFoldersAndFiles()
    {
        const string sample = """
            Total size: 1.50 GB
            Folders   : 1,234
            Files     : 56,789
            """;

        SpaceSnifferSummary? summary = SpaceSnifferExportParser.ParseSummary(sample);

        Assert.NotNull(summary);
        Assert.Equal((long)Math.Round(1.5 * 1024 * 1024 * 1024), summary!.TotalSizeBytes);
        Assert.Equal(1234, summary.FolderCount);
        Assert.Equal(56789, summary.FileCount);
    }

    [Fact]
    public void DecodeBytesWithUtf8Fallback_HandlesUtf8BomNoBomAndGb18030()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        const string text = @"C:\微信缓存\日志.txt";

        byte[] utf8NoBom = new UTF8Encoding(false).GetBytes(text);
        byte[] utf8Bom = Encoding.UTF8.GetPreamble().Concat(utf8NoBom).ToArray();
        byte[] gb18030 = Encoding.GetEncoding(54936).GetBytes(text);

        Assert.Equal(text, SpaceSnifferExportParser.DecodeBytesWithUtf8Fallback(utf8NoBom));
        Assert.Equal(text, SpaceSnifferExportParser.DecodeBytesWithUtf8Fallback(utf8Bom));
        Assert.Equal(text, SpaceSnifferExportParser.DecodeBytesWithUtf8Fallback(gb18030));
    }

    [Fact]
    public async Task LocalScanCoordinator_FallsBackCleanly_WhenSpaceSnifferMissingOrTimedOut()
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment(
            includeSpaceSniffer: true,
            includeDuplicates: false,
            includeDeadFiles: false,
            includeDism: false);

        var mockRunner = new MockSpaceSnifferRunner
        {
            ExecutablePath = null,
            NextResult = new SpaceSnifferRunResult(
                Succeeded: false,
                TimedOut: true,
                ErrorMessage: "SpaceSniffer scan timed out after 5.0s.",
                Entries: [],
                Summary: null)
        };

        var coordinator = new LocalScanCoordinator(
            spaceSnifferRunner: mockRunner,
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));

        ScanReport report = await coordinator.ScanAsync(env);

        Assert.True(report.SpaceSnifferFallbackUsed);
        Assert.Empty(report.SpaceSnifferEntries);
        Assert.Contains(report.Warnings, w => w.Contains("timed out", StringComparison.OrdinalIgnoreCase));
        Assert.Single(mockRunner.ExportCalls);
        // Verify export path is isolated under Path.GetTempPath(), never in tools\
        Assert.StartsWith(
            Path.GetFullPath(Path.GetTempPath()).TrimEnd('\\'),
            Path.GetFullPath(mockRunner.ExportCalls[0].OutputFilePath),
            StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task SpaceSnifferRunner_KillsProcessTreeOnTimeout_WhenExecutableAvailable()
    {
        string? exe = SpaceSnifferLocator.Resolve();
        if (string.IsNullOrEmpty(exe))
        {
            // Skip process timeout check only if SpaceSniffer.exe is absent in host environment
            return;
        }

        var runner = new SpaceSnifferRunner(exe);
        string tempOut = Path.Combine(_fx.RootTempDir, "ss_timeout_test.txt");

        SpaceSnifferRunResult result = await runner.RunExportAsync(
            targetPath: Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            filterExpression: null,
            exportConfigName: SpaceSnifferExportParser.ConfigGroupedByFolder,
            outputFilePath: tempOut,
            timeout: TimeSpan.FromMilliseconds(50));

        Assert.False(result.Succeeded);
        Assert.True(result.TimedOut);
        Assert.Contains("timed out", result.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SpaceSnifferLocator_PrefersExplicitPreferredPath_AndHandlesMissingEmbeddedCleanly()
    {
        string fakeExe = Path.Combine(_fx.RootTempDir, "custom_spacesniffer.exe");
        File.WriteAllText(fakeExe, "stub");

        string? resolved = SpaceSnifferLocator.Resolve(fakeExe);
        Assert.Equal(Path.GetFullPath(fakeExe), resolved);

        // In standard test assemblies without EmbeddedResource, TryExtractEmbedded returns null cleanly
        string extractRoot = Path.Combine(_fx.RootTempDir, "embedded_extract_test");
        Assert.Null(SpaceSnifferLocator.TryExtractEmbedded(extractRoot));
    }
}
