using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

public sealed class DismAnalyzerTests : IDisposable
{
    private readonly SyntheticWorkspaceFixture _fx = new();

    public void Dispose() => _fx.Dispose();

    [Fact]
    public void ParseAnalyzeOutput_ParsesEnglishWindowsOutput()
    {
        const string englishOutput = """
            Deployment Image Servicing and Management tool
            Version: 10.0.26100.1

            Component Store (WinSxS) information:

            Windows Explorer Reported Size of Component Store : 14.50 GB

            Actual Size of Component Store : 11.25 GB

                Shared with Windows : 8.50 GB
                Backups and Disabled Features : 2.25 GB
                Cache and Temporary Data : 512.00 MB

            Date of Last Cleanup : 2026-11-15

            Number of Reclaimable Packages : 4
            Component Store Cleanup Recommended : Yes

            The operation completed successfully.
            """;

        DismComponentStoreStatus status = DismComponentStoreAnalyzer.ParseAnalyzeOutput(englishOutput, exitCode: 0);

        Assert.True(status.SupportedOnTargetDrive);
        Assert.False(status.ElevationRequired);
        Assert.True(status.Succeeded);
        Assert.Equal((long)Math.Round(14.50 * 1024 * 1024 * 1024), status.ExplorerReportedSizeBytes);
        Assert.Equal((long)Math.Round(11.25 * 1024 * 1024 * 1024), status.ActualSizeBytes);
        Assert.Equal((long)Math.Round(8.50 * 1024 * 1024 * 1024), status.SharedWithWindowsBytes);
        Assert.Equal((long)Math.Round(2.25 * 1024 * 1024 * 1024), status.BackupsAndDisabledFeaturesBytes);
        Assert.Equal(512L * 1024 * 1024, status.CacheAndTempBytes);
        Assert.Equal(4, status.ReclaimablePackages);
        Assert.True(status.CleanupRecommended);
        Assert.Equal("2026-11-15", status.LastCleanupDate);
    }

    [Fact]
    public void ParseAnalyzeOutput_ParsesChineseWindows11Output_BothRecommendedVariants()
    {
        const string zhRecommendedYes = """
            部署映像服务和管理工具
            版本: 10.0.26100.1

            组件存储(WinSxS)信息:

            Windows 资源管理器报告的组件存储大小 : 16.00 GB

            组件存储的实际大小 : 12.50 GB

                已与 Windows 共享 : 9.50 GB
                备份和已禁用的功能 : 2.00 GB
                缓存和临时数据 : 1.00 GB

            上次清理的日期 : 2026-12-01

            可回收的程序包数 : 3
            推荐使用组件存储清理 : 是

            操作成功完成。
            """;

        DismComponentStoreStatus yesStatus = DismComponentStoreAnalyzer.ParseAnalyzeOutput(zhRecommendedYes, exitCode: 0);
        Assert.True(yesStatus.Succeeded);
        Assert.Equal(16L * 1024 * 1024 * 1024, yesStatus.ExplorerReportedSizeBytes);
        Assert.Equal((long)Math.Round(12.50 * 1024 * 1024 * 1024), yesStatus.ActualSizeBytes);
        Assert.Equal(2L * 1024 * 1024 * 1024, yesStatus.BackupsAndDisabledFeaturesBytes);
        Assert.Equal(1L * 1024 * 1024 * 1024, yesStatus.CacheAndTempBytes);
        Assert.Equal(3, yesStatus.ReclaimablePackages);
        Assert.True(yesStatus.CleanupRecommended);
        Assert.Equal("2026-12-01", yesStatus.LastCleanupDate);

        const string zhRecommendedNo = """
            组件存储的实际大小 : 8.00 GB
            可回收的程序包数 : 0
            建议清理组件存储 : 否
            """;

        DismComponentStoreStatus noStatus = DismComponentStoreAnalyzer.ParseAnalyzeOutput(zhRecommendedNo, exitCode: 0);
        Assert.True(noStatus.Succeeded);
        Assert.Equal(8L * 1024 * 1024 * 1024, noStatus.ActualSizeBytes);
        Assert.Equal(0, noStatus.ReclaimablePackages);
        Assert.False(noStatus.CleanupRecommended);
    }

    [Fact]
    public void ParseAnalyzeOutput_DetectsError740ElevationRequired()
    {
        const string err740 = "错误: 740\n运行 DISM 需要提升的权限。";
        DismComponentStoreStatus status = DismComponentStoreAnalyzer.ParseAnalyzeOutput(err740, exitCode: 740);

        Assert.True(status.ElevationRequired);
        Assert.False(status.Succeeded);
    }

    [Fact]
    public async Task AnalyzeAndExecute_SkippedOnNonSystemDrive_AndNeverEmitsResetBase()
    {
        var runner = new MockCommandRunner((_, args, _, _) =>
            new CommandExecutionResult(0, "Component Store Cleanup Recommended : Yes\nActual Size of Component Store : 10 GB\n", string.Empty, false));
        var analyzer = new DismComponentStoreAnalyzer(runner);

        // Non-system drive must NEVER invoke DISM /Online
        ScanEnvironmentContext nonSysEnv = _fx.CreateEnvironment(targetDriveRoot: _fx.SecondaryDriveRoot, isElevated: true);
        DismComponentStoreStatus nonSysStatus = await analyzer.AnalyzeAsync(nonSysEnv);
        Assert.False(nonSysStatus.SupportedOnTargetDrive);
        Assert.Empty(runner.Invocations);

        CommandExecutionResult nonSysExec = await analyzer.ExecuteStartComponentCleanupAsync(nonSysEnv);
        Assert.NotEqual(0, nonSysExec.ExitCode);
        Assert.Empty(runner.Invocations);

        // Non-elevated on system drive must not invoke DISM
        ScanEnvironmentContext nonElevEnv = _fx.CreateEnvironment(targetDriveRoot: _fx.SystemDriveRoot, isElevated: false);
        DismComponentStoreStatus nonElevStatus = await analyzer.AnalyzeAsync(nonElevEnv);
        Assert.True(nonElevStatus.SupportedOnTargetDrive);
        Assert.True(nonElevStatus.ElevationRequired);
        Assert.Empty(runner.Invocations);

        // Elevated on system drive invokes AnalyzeComponentStore and StartComponentCleanup WITHOUT /ResetBase
        ScanEnvironmentContext sysEnv = _fx.CreateEnvironment(targetDriveRoot: _fx.SystemDriveRoot, isElevated: true);
        DismComponentStoreStatus sysStatus = await analyzer.AnalyzeAsync(sysEnv);
        Assert.True(sysStatus.Succeeded);

        CommandExecutionResult cleanupRes = await analyzer.ExecuteStartComponentCleanupAsync(sysEnv);
        Assert.Equal(0, cleanupRes.ExitCode);

        Assert.Equal(2, runner.Invocations.Count);
        Assert.Contains("/AnalyzeComponentStore", runner.Invocations[0].Arguments, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("/StartComponentCleanup", runner.Invocations[1].Arguments, StringComparison.OrdinalIgnoreCase);
        Assert.All(runner.Invocations, inv =>
            Assert.DoesNotContain("/ResetBase", inv.Arguments, StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("Used Shadow Copy Storage space: 4.50 GB (4831838208 bytes)", 4831838208L)]
    [InlineData("已使用的卷影副本存储空间: 2.25 GB", 2415919104L)]
    [InlineData("No shadow copy storage found.", null)]
    public void ParseVssShadowStorageUsedBytes_ParsesEnglishAndChineseOutputs(string output, long? expectedBytes)
    {
        long? parsed = LocalScanCoordinator.ParseVssShadowStorageUsedBytes(output);
        if (expectedBytes == null)
        {
            Assert.Null(parsed);
        }
        else
        {
            Assert.NotNull(parsed);
            // Allow small rounding tolerance for GB decimal conversion vs byte string
            Assert.InRange(parsed!.Value, expectedBytes.Value - 1024, expectedBytes.Value + 1024);
        }
    }
}
