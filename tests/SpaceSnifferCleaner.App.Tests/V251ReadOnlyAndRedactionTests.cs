using System.IO;
using System.Text.Json;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V251ReadOnlyAndRedactionTests
{
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;

    [Theory]
    [InlineData(SpecialHandlerKind.WindowsUpdateDownload)]
    [InlineData(SpecialHandlerKind.DeliveryOptimization)]
    [InlineData(SpecialHandlerKind.VssShadowStorage)]
    [InlineData(SpecialHandlerKind.WindowsOld)]
    [InlineData(SpecialHandlerKind.RecycleBin)]
    [InlineData(SpecialHandlerKind.DismComponentStore)]
    public async Task SpecialCleanupHandlers_ReadOnlyMode_BlocksAllSixHandlersWithZeroSideEffects(SpecialHandlerKind kind)
    {
        using var fx = new SyntheticWorkspaceFixture();
        var env = fx.CreateEnvironment(isElevated: true, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        var cmd = new MockCommandRunner();
        bool shellLaunched = false;
        bool manifestCalled = false;
        var handler = new SpecialCleanupHandlers(cmd, (_, _) => { shellLaunched = true; return true; }, TimeSpan.Zero, enforceReadOnlyDiagnosticMode: true);
        Assert.True(handler.IsReadOnlyDiagnosticMode);

        var item = new ScanCandidateItem(
            $"ro-{kind}", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, kind,
            RiskTier.L2_SystemOrConfirm, kind.ToString(), kind.ToString(), fx.SystemDriveRoot, null,
            4096, false, true, true, true, false, "Rule", "Confirm", "rule-ro");
        var req = new CleanupExecutionRequest(env, [item], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit"));

        CleanupExecutionItemResult res = await handler.ExecuteAsync(item, req, 4096, CancellationToken.None, _ =>
        {
            manifestCalled = true;
            return Task.FromResult(res_placeholder(item));
        });

        Assert.Equal("BlockedReadOnlyDiagnosticBuild", res.Status);
        Assert.Empty(cmd.Invocations);
        Assert.False(shellLaunched);
        Assert.False(manifestCalled);

        static CleanupExecutionItemResult res_placeholder(ScanCandidateItem i) =>
            new(i.Id, i.Category, i.TargetPath, i.Tier, DeletionMode.PermanentDelete, 4096, 0, 4096, 1, 0, "Cleaned", "ok");
    }

    [Fact]
    public async Task SpecialCleanupHandlers_InternalMode_AllowsDeliveryOptimizationPositiveControl()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var env = fx.CreateEnvironment(isElevated: true, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        var cmd = new MockCommandRunner((_, _, _, _) => new CommandExecutionResult(0, "ok", "", false));
        var handler = new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero, enforceReadOnlyDiagnosticMode: false);
        Assert.False(handler.IsReadOnlyDiagnosticMode);

        var item = new ScanCandidateItem(
            "do-ok", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.DeliveryOptimization,
            RiskTier.L2_SystemOrConfirm, "DeliveryOptimization", "DO", fx.SystemDriveRoot, null,
            4096, false, true, true, true, false, "Rule", "Confirm", "admin-do-cache");
        var req = new CleanupExecutionRequest(env, [item], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit"));

        CleanupExecutionItemResult res = await handler.ExecuteAsync(item, req, 4096, CancellationToken.None);
        Assert.Equal("Cleaned", res.Status);
        Assert.Single(cmd.Invocations);
    }

    [Fact]
    public void DiagnosticReportExporter_StructuredRedaction_HidesCjkCustomPersonalAndSystemPathsProperly()
    {
        var entries = new[]
        {
            new IndexedVolumeEntry(
                CanonicalPath: @"C:\Users\张三\Desktop\机密合同_2026.docx",
                Name: "机密合同_2026.docx",
                ParentPath: @"C:\Users\张三\Desktop",
                IsDirectory: false,
                LogicalBytes: 4096, AllocatedBytes: 4096, IsAllocatedKnown: true, FileCount: 1,
                LastWriteTimeUtc: DateTime.UtcNow, PhysicalFileId: null, LinkCount: 1,
                IsSparse: false, IsCompressed: false, IsCloudPlaceholder: false,
                OwnerApp: null, OwnerEvidence: "personal", DataSource: "BuiltInInventory",
                IsProtected: true, ProtectionReason: "个人目录受保护", Tags: []),
            new IndexedVolumeEntry(
                CanonicalPath: @"D:\CustomerDocs\税务清单.xlsx",
                Name: "税务清单.xlsx",
                ParentPath: @"D:\CustomerDocs",
                IsDirectory: false,
                LogicalBytes: 8192, AllocatedBytes: 8192, IsAllocatedKnown: true, FileCount: 1,
                LastWriteTimeUtc: DateTime.UtcNow, PhysicalFileId: null, LinkCount: 1,
                IsSparse: false, IsCompressed: false, IsCloudPlaceholder: false,
                OwnerApp: null, OwnerEvidence: "personal", DataSource: "BuiltInInventory",
                IsProtected: true, ProtectionReason: "personal", Tags: []),
            new IndexedVolumeEntry(
                CanonicalPath: @"C:\Windows\System32\kernel32.dll",
                Name: "kernel32.dll",
                ParentPath: @"C:\Windows\System32",
                IsDirectory: false,
                LogicalBytes: 1024, AllocatedBytes: 1024, IsAllocatedKnown: true, FileCount: 1,
                LastWriteTimeUtc: DateTime.UtcNow, PhysicalFileId: null, LinkCount: 1,
                IsSparse: false, IsCompressed: false, IsCloudPlaceholder: false,
                OwnerApp: "Windows", OwnerEvidence: "os", DataSource: "BuiltInInventory",
                IsProtected: true, ProtectionReason: "系统目录受保护", Tags: [])
        };

        var report = new ScanReport(DateTime.UtcNow, @"C:\", 1000, 500, false, false, [], null, [], [], [], [], [], null, [], [], [], [],
            IndexedEntries: entries);

        // Redacted technical JSON hides personal username and both personal filenames while preserving system DLL name
        string redactedJson = DiagnosticReportExporter.ExportTechnicalJson(report, redactPersonalInfo: true);
        Assert.DoesNotContain("张三", redactedJson);
        Assert.DoesNotContain("机密合同_2026.docx", redactedJson);
        Assert.DoesNotContain("税务清单.xlsx", redactedJson);
        Assert.Contains("kernel32.dll", redactedJson);
        using (JsonDocument doc = JsonDocument.Parse(redactedJson))
        {
            Assert.True(doc.RootElement.GetProperty("RedactedPersonalInfo").GetBoolean());
        }

        // Local unredacted technical JSON retains full names
        string localJson = DiagnosticReportExporter.ExportTechnicalJson(report, redactPersonalInfo: false);
        Assert.Contains("张三", localJson);
        Assert.Contains("机密合同_2026.docx", localJson);
        Assert.Contains("税务清单.xlsx", localJson);

        // Direct JSON passed to RedactSensitiveText (like CLI envelope serialization) also strips protected basenames
        string rawSerialized = JsonSerializer.Serialize(new { ScanReport = report });
        string cliRedacted = DiagnosticReportExporter.RedactSensitiveText(rawSerialized, redactPersonalInfo: true);
        Assert.DoesNotContain("张三", cliRedacted);
        Assert.DoesNotContain("机密合同_2026.docx", cliRedacted);
        Assert.DoesNotContain("税务清单.xlsx", cliRedacted);
        Assert.Contains("kernel32.dll", cliRedacted);
    }
}
