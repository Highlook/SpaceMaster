using Microsoft.Win32;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Rules;

public sealed record ResolvedCleanupTarget(
    CleanupRule Rule,
    string TargetPath,
    string? VersionEvidence = null
);

public sealed record VersionAssertionResult(
    bool Passed,
    string Reason,
    string? ActiveVersion = null
);

public static class CleanupRuleCatalog
{
    public const string UserTempRuleId = "doubao-user-temp";
    public const string ActiveEnvTempRuleId = "doubao-relocated-env-temp";
    public const string WindowsTempRuleId = "doubao-windows-temp";
    public const string WindowsSystemTempRuleId = "admin-windows-system-temp";
    public const string WindowsUpdateDownloadRuleId = "doubao-windows-update-download";
    public const string DeliveryOptimizationRuleId = "admin-delivery-optimization";
    public const string BoostInterprocessRuleId = "admin-boost-interprocess";
    public const string LiveKernelReportsRuleId = "admin-live-kernel-reports";
    public const string RecycleBinRuleId = "doubao-recycle-bin";
    public const string WindowsOldRuleId = "doubao-windows-old";
    public const string VssShadowStorageRuleId = "doubao-vss-shadow-storage";
    public const string DismComponentStoreRuleId = "doubao-dism-component-store";

    public const string OldWpsRuleId = "deep-b-old-wps";
    public const string OldWeChat3RuleId = "deep-b-old-wechat3";
    public const string OldFinderLiveRuleId = "deep-b-old-finderlive";
    public const string OldXFilesOfficeReaderRuleId = "deep-b-old-xfiles";
    public const string OldT2gpRuleId = "deep-b-old-t2gp";

    private static readonly IReadOnlyList<CleanupRule> Rules = BuildAllRules();
    private static readonly Dictionary<string, CleanupRule> RulesById =
        Rules.ToDictionary(r => r.RuleId, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<CleanupRule> AllRules => Rules;

    public static IReadOnlyList<RuleInventoryRow> ExportRuleInventory() =>
        Rules.Select(r => new RuleInventoryRow(
            RuleId: r.RuleId,
            RuleVersion: r.RuleVersion,
            OwnerApp: string.IsNullOrWhiteSpace(r.OwnerApp) ? r.Category : r.OwnerApp,
            Category: r.Category,
            DisplayName: r.DisplayName,
            PathTemplate: r.PathTemplate,
            Tier: r.Tier,
            Kind: r.Kind,
            SpecialHandler: r.SpecialHandler,
            MinRetentionDays: r.MinRetentionDays,
            IsRebuildable: r.IsRebuildable,
            CanRecycle: r.CanRecycle,
            IsSelectedByDefault: r.IsSelectedByDefault,
            RequiresExplicitSelection: r.RequiresExplicitSelection,
            DiscoverySource: r.DiscoverySource)).ToArray();

    public static bool TryGetRule(string ruleId, out CleanupRule rule)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            rule = null!;
            return false;
        }

        return RulesById.TryGetValue(ruleId, out rule!);
    }

    private static IReadOnlyList<CleanupRule> BuildAllRules()
    {
        var list = new List<CleanupRule>
        {
            // === doubao-pc-optimizer L1 ===
            new(UserTempRuleId, "Temp", "用户临时文件 (%TEMP%)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Temp", OwnerApp: "Windows", MinRetentionDays: 7, ImpactNote: "仅处理超过 7 天的临时文件，避免影响运行中的程序"),
            new(ActiveEnvTempRuleId, "Temp", "当前环境变量临时目录 (%TEMP%/%TMP%)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{ActiveEnvTemp}", IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Windows", DiscoverySource: "EnvironmentTemp", MinRetentionDays: 7, ImpactNote: "自定义环境变量 TEMP 位置，需人工核实且保留近 7 天文件"),
            new(WindowsTempRuleId, "Temp", "系统临时文件 (Windows\\Temp)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{WindowsRoot}\Temp", RequiresElevation: true, OwnerApp: "Windows", MinRetentionDays: 7, ImpactNote: "仅处理超过 7 天的系统临时文件"),
            new("doubao-thumbcache", "ExplorerCache", "缩略图缓存 (thumbcache_*)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryFilePattern, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Microsoft\Windows\Explorer", FilePattern: "thumbcache_*", IsRebuildable: true),
            new("doubao-d3dscache", "GPUCache", "DirectX 着色器缓存 (D3DSCache)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\D3DSCache", IsRebuildable: true),
            new("doubao-nv-dxcache", "GPUCache", "NVIDIA DirectX 着色器缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\NVIDIA\DXCache", IsRebuildable: true),
            new("doubao-nv-glcache", "GPUCache", "NVIDIA OpenGL 着色器缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\NVIDIA\GLCache", IsRebuildable: true),
            new("doubao-nv-locallow-dxcache", "GPUCache", "NVIDIA LocalLow 着色器缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\LocalLow\NVIDIA\DXCache", IsRebuildable: true),
            new("doubao-windows-logs", "SystemLog", "Windows 系统日志 (Windows\\Logs)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{WindowsRoot}\Logs", RequiresElevation: true, IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Windows", MinRetentionDays: 30, ImpactNote: "保留近 30 天与最新 2 份轮转日志以便故障诊断"),
            new("doubao-windows-wer", "SystemLog", "Windows 错误报告 (WER)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{ProgramDataRoot}\Microsoft\Windows\WER", RequiresElevation: true, IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Windows", MinRetentionDays: 30, ImpactNote: "保留近 30 天崩溃报告以便维修举证"),
            new("doubao-windows-minidump", "CrashDump", "蓝屏小转储 (Minidump)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{WindowsRoot}\Minidump", RequiresElevation: true, IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Windows", MinRetentionDays: 30, ImpactNote: "蓝屏转储用于维修排查，默认不勾选"),
            new("doubao-windows-memory-dmp", "CrashDump", "系统内存转储 (MEMORY.DMP)", RiskTier.L1_SafeCleanup, TargetKind.SingleFile, SpecialHandlerKind.None,
                @"{WindowsRoot}\MEMORY.DMP", RequiresElevation: true, IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Windows", MinRetentionDays: 30, ImpactNote: "完整内核转储用于维修排查，默认不勾选"),

            // Browser caches (Chrome / Edge / Doubao / Quark — all profiles, strictly cache-only)
            new("browser-chrome-cache", "BrowserCache", "Chrome 页面缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Google\Chrome\User Data\{Profile}\Cache", IsRebuildable: true),
            new("browser-chrome-codecache", "BrowserCache", "Chrome 代码缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Google\Chrome\User Data\{Profile}\Code Cache", IsRebuildable: true),
            new("browser-chrome-gpucache", "BrowserCache", "Chrome GPU 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Google\Chrome\User Data\{Profile}\GPUCache", IsRebuildable: true),
            new("browser-chrome-crx", "CrxCache", "Chrome 组件下载缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Google\Chrome\User Data\component_crx_cache", IsRebuildable: true),
            new("browser-chrome-extcrx", "CrxCache", "Chrome 扩展下载缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Google\Chrome\User Data\extensions_crx_cache", IsRebuildable: true),

            new("browser-edge-cache", "BrowserCache", "Edge 页面缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Microsoft\Edge\User Data\{Profile}\Cache", IsRebuildable: true),
            new("browser-edge-codecache", "BrowserCache", "Edge 代码缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Microsoft\Edge\User Data\{Profile}\Code Cache", IsRebuildable: true),
            new("browser-edge-gpucache", "BrowserCache", "Edge GPU 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Microsoft\Edge\User Data\{Profile}\GPUCache", IsRebuildable: true),
            new("browser-edge-crx", "CrxCache", "Edge 组件下载缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Microsoft\Edge\User Data\component_crx_cache", IsRebuildable: true),
            new("browser-edge-extcrx", "CrxCache", "Edge 扩展下载缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Microsoft\Edge\User Data\extensions_crx_cache", IsRebuildable: true),

            new("browser-doubao-cache", "BrowserCache", "豆包内置浏览器缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Doubao\User Data\{Profile}\Cache", IsRebuildable: true),
            new("browser-doubao-codecache", "BrowserCache", "豆包内置浏览器代码缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Doubao\User Data\{Profile}\Code Cache", IsRebuildable: true),
            new("browser-doubao-gpucache", "BrowserCache", "豆包内置浏览器 GPU 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Doubao\User Data\{Profile}\GPUCache", IsRebuildable: true),
            new("browser-doubao-gecko", "BrowserCache", "豆包 Gecko 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Doubao\User Data\gecko_cache", IsRebuildable: true),

            new("browser-quark-cache", "BrowserCache", "夸克浏览器页面缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Quark\User Data\{Profile}\Cache", IsRebuildable: true),
            new("browser-quark-codecache", "BrowserCache", "夸克浏览器代码缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Quark\User Data\{Profile}\Code Cache", IsRebuildable: true),
            new("browser-quark-gpucache", "BrowserCache", "夸克浏览器 GPU 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Quark\User Data\{Profile}\GPUCache", IsRebuildable: true),
            new("browser-quark-crx", "CrxCache", "夸克组件下载缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Quark\User Data\component_crx_cache", IsRebuildable: true),
            new("browser-quark-extcrx", "CrxCache", "夸克扩展下载缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Quark\User Data\extensions_crx_cache", IsRebuildable: true),

            new("browser-dsh-kept-edge-crx", "CrxCache", "kept-edge 组件下载缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\dsh-computer-use-win\agent-browser\kept-edge\component_crx_cache", IsRebuildable: true),

            // === safe_clean.ps1 Tier 1-3 ===
            new("safe-tier1-updaters", "Updater", "应用自动更新安装包残留 (*-updater)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\*-updater"),
            new("safe-tier1-doubao-update", "Updater", "豆包更新安装包缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Doubao\User Data\update"),
            new("safe-tier2-steam-htmlcache", "BrowserCache", "Steam 内置浏览器缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Steam\htmlcache", IsRebuildable: true),
            new("safe-tier2-npm-cache", "DevCache", "npm 包缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\npm-cache", IsRebuildable: true),
            new("safe-tier2-pip-cache", "DevCache", "pip 包缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\pip\cache", IsRebuildable: true),
            new("safe-tier2-gradle-tmp", "DevCache", "Gradle 临时目录 (.gradle\\.tmp)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\.gradle\.tmp", IsRebuildable: true),

            new("safe-tier3-soda-luna", "AppCache", "汽水音乐 LunaCacheV2", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\SodaMusic\LunaCacheV2", IsRebuildable: true),
            new("safe-tier3-soda-cache", "AppCache", "汽水音乐 Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\SodaMusic\Cache", IsRebuildable: true),
            new("safe-tier3-soda-gpu", "AppCache", "汽水音乐 GPUCache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\SodaMusic\GPUCache", IsRebuildable: true),
            new("safe-tier3-jianying-cache", "AppCache", "剪映缓存 (Cache)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\JianyingPro\User Data\Cache", IsRebuildable: true),
            new("safe-tier3-jianying-log", "AppLog", "剪映日志 (Log)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\JianyingPro\User Data\Log"),
            new("safe-tier3-jianying-velog", "AppLog", "剪映渲染日志 (VELog)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\JianyingPro\User Data\VELog"),
            new("safe-tier3-cloudmusic-cache", "AppCache", "网易云音乐缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\NetEase\CloudMusic\Cache", IsRebuildable: true),
            new("safe-tier3-webcast-gecko", "AppCache", "直播伴侣 Gecko 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\webcast_mate\gecko_cache", IsRebuildable: true),
            new("safe-tier3-webcast-mediasdk-log", "AppLog", "直播伴侣 MediaSDK 日志", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\webcast_mate\mediasdk_log"),
            new("safe-tier3-webcast-logs", "AppLog", "直播伴侣运行日志", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\webcast_mate\logs"),
            new("safe-tier3-xwechat-log", "AppLog", "微信 4.x 运行日志 (xwechat\\log)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Tencent\xwechat\log", OwnerApp: "WeChat", MinRetentionDays: 30, ImpactNote: "保留近 30 天与最新 2 份日志"),
            new("safe-tier3-xwechat-crash", "AppLog", "微信 4.x 崩溃转储 (xwechat\\crashinfo)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Tencent\xwechat\crashinfo", IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "WeChat", MinRetentionDays: 30, ImpactNote: "崩溃诊断数据，默认不勾选"),
            new("safe-tier3-5e-cache", "AppCache", "5E 对战平台缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\5E对战平台\Cache", IsRebuildable: true),
            new("safe-tier3-wxdev-cache", "AppCache", "微信开发者工具缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\微信开发者工具\Cache", IsRebuildable: true),
            new("safe-tier3-wmpvp-log", "AppLog", "完美世界竞技平台日志", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Wmpvp\Log"),
            new("safe-tier3-wmpvp-cache", "AppCache", "完美世界竞技平台缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Wmpvp\cache", IsRebuildable: true),

            // === deep_clean_user.ps1 Group A ===
            new("deep-a-xmind-updater", "Updater", "Xmind 自动更新缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Xmind\Electron v3\vana\auto-updater"),
            new("deep-a-wemeet-updater", "Updater", "腾讯会议更新安装包", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Tencent\WeMeet\Global\UpdatePackages"),
            new("deep-a-clash-updater", "Updater", "Clash Verge 更新缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\io.github.clash-verge-rev.clash-verge-rev\update_cache"),
            new("deep-a-fevergames", "Updater", "FeverGames 安装包残留", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\FeverGames\FeverGamesInstaller"),
            new("deep-a-xwechat-web-cache", "WeChatWebCache", "微信 4.x 内置浏览器 Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Tencent\xwechat\radium\web\profiles\*\Cache", IsRebuildable: true),
            new("deep-a-xwechat-web-codecache", "WeChatWebCache", "微信 4.x 内置浏览器 Code Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Tencent\xwechat\radium\web\profiles\*\Code Cache", IsRebuildable: true),
            new("deep-a-wxdev-part-cache", "WeChatDevCache", "微信开发者工具分区 Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\微信开发者工具\Partitions\*\Cache", IsRebuildable: true),
            new("deep-a-wxdev-part-codecache", "WeChatDevCache", "微信开发者工具分区 Code Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\微信开发者工具\Partitions\*\Code Cache", IsRebuildable: true),
            new("deep-a-wxdev-weappcache", "WeChatDevCache", "微信开发者工具小程序缓存 (WeappCache)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\微信开发者工具\User Data\*\WeappCache", IsRebuildable: true),
            new("deep-a-doubao-sandbox-downloads", "AppCache", "豆包沙箱下载缓存 (sandbox_runtime\\downloads)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Doubao\User Data\sandbox_runtime\downloads", IsExplicitSubException: true, IsRebuildable: true),
            new("deep-a-doubao-sandbox-dotcache", "AppCache", "豆包沙箱缓存 (sandbox_runtime\\.cache)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Doubao\User Data\sandbox_runtime\.cache", IsExplicitSubException: true, IsRebuildable: true),
            new("deep-a-doubao-sdk-log", "AppLog", "豆包 SDK 日志 (sdk_storage\\log)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Doubao\User Data\sdk_storage\log"),
            new("deep-a-pnpm-cache", "DevCache", "pnpm 下载缓存 (pnpm-cache)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\pnpm-cache", IsRebuildable: true),
            new("deep-a-pnpm-store-tmp", "DevCache", "pnpm store 临时目录 (pnpm\\store\\*\\tmp)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\pnpm\store\*\tmp", IsExplicitSubException: true, IsRebuildable: true),
            new("deep-a-node-gyp-cache", "DevCache", "node-gyp 编译缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\node-gyp\Cache", IsRebuildable: true),
            new("deep-a-codex-tmp", "DevCache", "Codex 临时目录 (.codex\\.tmp)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\.codex\.tmp", IsRebuildable: true),
            new("deep-a-codex-cache", "DevCache", "Codex 缓存 (.codex\\cache)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\.codex\cache", IsRebuildable: true),

            new("deep-a-pwa-cache", "AppCache", "完美平台桌面版缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\perfectworldarena\Cache", IsRebuildable: true),
            new("deep-a-pwa-part-cache", "AppCache", "完美平台分区缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\perfectworldarena\Partitions\*\Cache", IsRebuildable: true),
            new("deep-a-baidupan-cache", "AppCache", "百度网盘 Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\baidunetdisk\Cache", IsRebuildable: true),
            new("deep-a-baidupan-codecache", "AppCache", "百度网盘 Code Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\baidunetdisk\Code Cache", IsRebuildable: true),
            new("deep-a-aclos-cache", "AppCache", "ACLOS 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\ACLOS\Cache", IsRebuildable: true),
            new("deep-a-aclos-logs", "AppLog", "ACLOS 日志", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\ACLOS\logs"),
            new("deep-a-webcast-part-cache", "AppCache", "直播伴侣分区缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\webcast_mate\Partitions\*\Cache", IsRebuildable: true),
            new("deep-a-webcast-bytertc", "AppLog", "直播伴侣 ByteRTC 日志", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\webcast_mate\BytertcLogs"),
            new("deep-a-hanako-cache", "AppCache", "Hanako Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\hanako\Cache", IsRebuildable: true),
            new("deep-a-hanako-part-cache", "AppCache", "Hanako 分区缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\hanako\Partitions\*\Cache", IsRebuildable: true),
            new("deep-a-hanako-dotcache", "AppCache", "Hanako .cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\.hanako\.cache", IsRebuildable: true),
            new("deep-a-dsh-desktop-cache", "AppCache", "DSH Desktop Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\@deepseek-ai\dsh-desktop\Cache", IsRebuildable: true),
            new("deep-a-dsh-desktop-codecache", "AppCache", "DSH Desktop Code Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\@deepseek-ai\dsh-desktop\Code Cache", IsRebuildable: true),
            new("deep-a-dsh-dotcache", "AppCache", "DSH .cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\.dsh\cache", IsRebuildable: true),
            new("deep-a-ichat-codecache", "AppCache", "iChat CefLocalStorage Code Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\ichat\CefLocalStorage\Code Cache", IsRebuildable: true),
            new("deep-a-ichat-cache", "AppCache", "iChat CefLocalStorage Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\ichat\CefLocalStorage\Cache", IsRebuildable: true),
            new("deep-a-uu-webview", "AppCache", "网易 UU 加速器 WebView2 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Netease\UU\webview2cache", IsRebuildable: true),
            new("deep-a-wps-office6-cache", "AppCache", "WPS Office 缓存 (office6\\cache)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\kingsoft\office6\cache", IsRebuildable: false, ImpactNote: "办公软件缓存可能包含文档工作副本或恢复数据，默认仅允许移入回收站，不可自动永久删除"),
            new("deep-a-wps-office6-log", "AppLog", "WPS Office 日志 (office6\\log)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\kingsoft\office6\log"),
            new("deep-a-nv-overlay-cef", "AppCache", "NVIDIA Overlay CefCache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\NVIDIA Corporation\NVIDIA Overlay\CefCache", IsRebuildable: true),
            new("deep-a-nv-app-cef", "AppCache", "NVIDIA App CefCache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\NVIDIA Corporation\NVIDIA App\CefCache", IsRebuildable: true),
            new("deep-a-gameviewer-webview", "AppCache", "GameViewer WebView 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\GameViewer\webviewcache", IsRebuildable: true),
            new("deep-a-resdownloader-cache", "AppCache", "res-downloader WebView 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\res-downloader.exe\EBWebView\Default\Cache", IsRebuildable: true),
            new("deep-a-civ6-cache", "GameCache", "文明6 (Civilization VI) 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Firaxis Games\Sid Meier's Civilization VI\Cache", IsRebuildable: true),
            new("deep-a-5e-part-cache", "AppCache", "5E 对战平台分区 Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\5E对战平台\Partitions\*\Cache", IsRebuildable: true),
            new("deep-a-5e-part-codecache", "AppCache", "5E 对战平台分区 Code Cache", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\5E对战平台\Partitions\*\Code Cache", IsRebuildable: true),
            new("deep-a-vscode-crashpad", "AppLog", "VS Code Crashpad 转储", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Code\Crashpad", IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "VS Code", MinRetentionDays: 30, ImpactNote: "崩溃诊断转储，默认不勾选"),
            new("deep-a-vscode-cacheddata", "AppCache", "VS Code CachedData", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Code\CachedData", IsRebuildable: true),
            new("deep-a-adobe-bridge", "AppCache", "Adobe Bridge 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Adobe\Bridge\Cache", IsRebuildable: false, ImpactNote: "创意工具缓存，默认仅允许移入回收站，不可自动永久删除"),
            new("deep-a-apexsense-cache", "AppCache", "ApexSenseBridge 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\ApexSenseBridge\cache", IsRebuildable: true),
            new("deep-a-kook-cache", "AppCache", "KOOK 缓存", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\KOOK\Cache", IsRebuildable: true),
            new("deep-a-leidian14-cache", "AppCache", "雷电模拟器界面缓存 (leidian14\\cache)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\leidian14\cache", IsRebuildable: true),

            // === deep_clean_user.ps1 Group B ===
            new("deep-b-fh4-graphicscache", "GameCache", "极限竞速:地平线4 图形缓存 (GraphicsCache)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\ForzaHorizon4\scratch\GraphicsCache", IsRebuildable: true),
            new("deep-b-doubao-pip-cache", "AppCache", "豆包 Python 运行时 pip 缓存 (pip_runtime\\cache)", RiskTier.L1_SafeCleanup, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Doubao\User Data\pip_runtime\cache", IsExplicitSubException: true, IsRebuildable: true),
            new(OldWpsRuleId, "SupersededVersion", "WPS Office 已取代的旧版本目录", RiskTier.L2_SystemOrConfirm, TargetKind.SupersededDirectory, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\Kingsoft\WPS Office\{OldVersion}", RequiresVersionAssertion: true, RemoveContainerIfEmpty: true, IsSelectedByDefault: false, RequiresExplicitSelection: true),
            new(OldWeChat3RuleId, "SupersededPlugin", "微信 3.x 遗留 XPlugin 插件缓存 (已安装微信 4.x)", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Tencent\WeChat\XPlugin\Plugins", RequiresVersionAssertion: true, RemoveContainerIfEmpty: false, IsSelectedByDefault: false, RequiresExplicitSelection: true),
            new(OldFinderLiveRuleId, "SupersededPlugin", "微信 4.x 直播插件旧版本 (FinderLive)", RiskTier.L2_SystemOrConfirm, TargetKind.SupersededDirectory, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Tencent\xwechat\xplugin\Plugins\FinderLive\{OldNumericVersion}", RequiresVersionAssertion: true, RemoveContainerIfEmpty: true, IsSelectedByDefault: false, RequiresExplicitSelection: true),
            new(OldXFilesOfficeReaderRuleId, "SupersededPlugin", "微信 4.x 文档阅读插件旧版本 (XFilesOfficeReader)", RiskTier.L2_SystemOrConfirm, TargetKind.SupersededDirectory, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Roaming\Tencent\xwechat\xplugin\Plugins\XFilesOfficeReader\{OldNumericVersion}", RequiresVersionAssertion: true, RemoveContainerIfEmpty: true, IsSelectedByDefault: false, RequiresExplicitSelection: true),
            new(OldT2gpRuleId, "SupersededLauncher", "旧版 T2GP Launcher 残留目录", RiskTier.L2_SystemOrConfirm, TargetKind.SupersededDirectory, SpecialHandlerKind.None,
                @"{UserProfile}\AppData\Local\T2GP Launcher", RequiresVersionAssertion: true, RemoveContainerIfEmpty: true, IsSelectedByDefault: false, RequiresExplicitSelection: true),

            // === admin_clean.ps1 & System Special Handlers (L2) ===
            new(WindowsSystemTempRuleId, "SystemTemp", "系统临时目录 (Windows\\SystemTemp)", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{WindowsRoot}\SystemTemp", RequiresElevation: true, IsSelectedByDefault: true, RequiresExplicitSelection: false, OwnerApp: "Windows", MinRetentionDays: 7, ImpactNote: "仅处理超过 7 天的系统临时文件"),
            new(LiveKernelReportsRuleId, "CrashDump", "内核实时报告转储 (LiveKernelReports\\*.dmp)", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryFilePattern, SpecialHandlerKind.None,
                @"{WindowsRoot}\LiveKernelReports", FilePattern: "*.dmp", RequiresElevation: true, IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Windows", MinRetentionDays: 30, ImpactNote: "内核故障转储用于排查硬件/驱动异常，默认不勾选"),
            new(DeliveryOptimizationRuleId, "WindowsUpdate", "传递优化缓存 (DeliveryOptimization)", RiskTier.L2_SystemOrConfirm, TargetKind.SpecialHandler, SpecialHandlerKind.DeliveryOptimization,
                @"{WindowsRoot}\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization", RequiresElevation: true, IsSelectedByDefault: false, RequiresExplicitSelection: true, IsRebuildable: false, CanRecycle: false, ImpactNote: "调用系统 Delete-DeliveryOptimizationCache -Force，不可恢复"),
            new(WindowsUpdateDownloadRuleId, "WindowsUpdate", "Windows 更新下载缓存 (SoftwareDistribution\\Download)", RiskTier.L2_SystemOrConfirm, TargetKind.SpecialHandler, SpecialHandlerKind.WindowsUpdateDownload,
                @"{WindowsRoot}\SoftwareDistribution\Download", RequiresElevation: true, IsSelectedByDefault: false, RequiresExplicitSelection: true, IsRebuildable: false, CanRecycle: false, ImpactNote: "需确认 wuauserv 已停止后按冻结清单永久清理，不可恢复"),
            new(BoostInterprocessRuleId, "SystemCache", "Boost 跨进程共享内存历史残留 (早于本次开机)", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{ProgramDataRoot}\boost_interprocess", RequiresElevation: true, IsSelectedByDefault: true, RequiresExplicitSelection: false),
            new("admin-nvidia-ota", "DriverUpdateCache", "NVIDIA App OTA 更新安装包", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{ProgramDataRoot}\NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts", RequiresElevation: true, IsSelectedByDefault: true, RequiresExplicitSelection: false),
            new("admin-mysql-product-cache", "InstallerCache", "MySQL Installer 产品安装包缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{ProgramDataRoot}\MySQL\MySQL Installer for Windows\Product Cache", RequiresElevation: true, IsSelectedByDefault: true, RequiresExplicitSelection: false),
            new("admin-lghub-cache", "AppCache", "Logitech G HUB 缓存 (保留 depots)", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                @"{ProgramDataRoot}\LGHUB\cache", RequiresElevation: true, IsSelectedByDefault: true, RequiresExplicitSelection: false),

            // === Irreversible / Manual-Selection Special Handlers ===
            new(RecycleBinRuleId, "RecycleBin", "目标盘回收站 ($RECYCLE.BIN — 清空不可恢复)", RiskTier.L2_SystemOrConfirm, TargetKind.SpecialHandler, SpecialHandlerKind.RecycleBin,
                @"{TargetDriveRoot}\$RECYCLE.BIN", IsSelectedByDefault: false, RequiresExplicitSelection: true, IsRebuildable: false, CanRecycle: false),
            new(WindowsOldRuleId, "WindowsOld", "旧版 Windows 安装 (Windows.old — 删除后无法回退系统)", RiskTier.L2_SystemOrConfirm, TargetKind.SpecialHandler, SpecialHandlerKind.WindowsOld,
                @"{TargetDriveRoot}\Windows.old", RequiresElevation: true, IsSelectedByDefault: false, RequiresExplicitSelection: true, IsRebuildable: false, CanRecycle: false),
            new(VssShadowStorageRuleId, "SystemRestore", "系统还原点 / 卷影副本 (仅删最旧一个，不可恢复)", RiskTier.L2_SystemOrConfirm, TargetKind.SpecialHandler, SpecialHandlerKind.VssShadowStorage,
                @"{TargetDriveRoot}", RequiresElevation: true, IsSelectedByDefault: false, RequiresExplicitSelection: true, IsRebuildable: false, CanRecycle: false),
            new(DismComponentStoreRuleId, "ComponentStore", "DISM WinSxS 组件存储安全清理 (/StartComponentCleanup，绝不使用 /ResetBase)", RiskTier.L2_SystemOrConfirm, TargetKind.SpecialHandler, SpecialHandlerKind.DismComponentStore,
                @"{WindowsRoot}\WinSxS", RequiresElevation: true, IsSelectedByDefault: false, RequiresExplicitSelection: true, IsRebuildable: false, CanRecycle: false)
        };

        list.AddRange(ExtendedRulePacks.GetAdditionalRules());
        return list;
    }

    public static IReadOnlyList<ResolvedCleanupTarget> ResolveApplicableTargets(
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        IRegistryReader? registryReader = null)
    {
        var results = new List<ResolvedCleanupTarget>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        string targetDrive = ProtectedPathCatalog.CanonicalizePath(env.TargetDriveRoot);
        string systemDrive = ProtectedPathCatalog.CanonicalizePath(env.SystemDriveRoot);
        bool isSystemDriveTarget = string.Equals(targetDrive, systemDrive, StringComparison.OrdinalIgnoreCase) ||
                                   ProtectedPathCatalog.IsEqualOrDescendant(env.WindowsRoot, targetDrive);

        foreach (CleanupRule rule in Rules)
        {
            if (rule.SpecialHandler == SpecialHandlerKind.DismComponentStore && !isSystemDriveTarget)
            {
                continue;
            }

            foreach (ResolvedCleanupTarget candidate in ExpandRuleCandidates(rule, env))
            {
                string normPath = ProtectedPathCatalog.CanonicalizePath(candidate.TargetPath);
                if (string.IsNullOrEmpty(normPath))
                {
                    continue;
                }

                // Multi-drive filter: skip paths outside TargetDriveRoot
                if (!ProtectedPathCatalog.IsEqualOrDescendant(normPath, targetDrive))
                {
                    continue;
                }

                if (rule.RequiresVersionAssertion)
                {
                    VersionAssertionResult assertion = EvaluateVersionAssertion(rule, normPath, env, installedApps, registryReader);
                    if (!assertion.Passed)
                    {
                        continue;
                    }

                    string key = $"{rule.RuleId}|{normPath}";
                    if (seen.Add(key))
                    {
                        results.Add(candidate with { TargetPath = normPath, VersionEvidence = assertion.Reason });
                    }
                }
                else
                {
                    string key = $"{rule.RuleId}|{normPath}";
                    if (seen.Add(key))
                    {
                        results.Add(candidate with { TargetPath = normPath });
                    }
                }
            }
        }

        return results;
    }

    private static IEnumerable<ResolvedCleanupTarget> ExpandRuleCandidates(CleanupRule rule, ScanEnvironmentContext env)
    {
        string template = rule.PathTemplate;

        if (template.Contains("{ActiveEnvTemp}", StringComparison.Ordinal))
        {
            if (!ScanEnvironmentContextFactory.IsRealHostEnvironment(env))
            {
                yield break;
            }

            var envTempSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string varName in new[] { "TEMP", "TMP" })
            {
                string? val = Environment.GetEnvironmentVariable(varName);
                string norm = ProtectedPathCatalog.CanonicalizePath(val);
                if (!string.IsNullOrEmpty(norm))
                {
                    envTempSet.Add(norm);
                }
            }

            foreach (string envTemp in envTempSet)
            {
                // Avoid duplicating {UserProfile}\AppData\Local\Temp or {WindowsRoot}\Temp
                bool alreadyCovered = false;
                if (string.Equals(envTemp, ProtectedPathCatalog.CanonicalizePath(Path.Combine(env.WindowsRoot, "Temp")), StringComparison.OrdinalIgnoreCase))
                {
                    alreadyCovered = true;
                }
                else
                {
                    foreach (string profile in env.UserProfileRoots)
                    {
                        string stdTemp = ProtectedPathCatalog.CanonicalizePath(Path.Combine(profile, "AppData", "Local", "Temp"));
                        if (string.Equals(envTemp, stdTemp, StringComparison.OrdinalIgnoreCase))
                        {
                            alreadyCovered = true;
                            break;
                        }
                    }
                }

                if (!alreadyCovered && Directory.Exists(ProtectedPathCatalog.ToLongIoPath(envTemp)))
                {
                    yield return new ResolvedCleanupTarget(rule, envTemp);
                }
            }

            yield break;
        }

        string targetDrive = ProtectedPathCatalog.CanonicalizePath(env.TargetDriveRoot).TrimEnd('\\');
        string systemDrive = ProtectedPathCatalog.CanonicalizePath(env.SystemDriveRoot).TrimEnd('\\');
        string windowsRoot = ProtectedPathCatalog.CanonicalizePath(env.WindowsRoot).TrimEnd('\\');
        string programData = ProtectedPathCatalog.CanonicalizePath(env.ProgramDataRoot).TrimEnd('\\');

        var basePaths = new List<string>();
        if (template.Contains("{UserProfile}", StringComparison.Ordinal))
        {
            foreach (string profile in env.UserProfileRoots)
            {
                string normProfile = ProtectedPathCatalog.CanonicalizePath(profile).TrimEnd('\\');
                if (string.IsNullOrEmpty(normProfile))
                {
                    continue;
                }

                basePaths.Add(template
                    .Replace("{UserProfile}", normProfile, StringComparison.Ordinal)
                    .Replace("{WindowsRoot}", windowsRoot, StringComparison.Ordinal)
                    .Replace("{ProgramDataRoot}", programData, StringComparison.Ordinal)
                    .Replace("{TargetDriveRoot}", targetDrive, StringComparison.Ordinal)
                    .Replace("{SystemDriveRoot}", systemDrive, StringComparison.Ordinal));
            }
        }
        else
        {
            basePaths.Add(template
                .Replace("{WindowsRoot}", windowsRoot, StringComparison.Ordinal)
                .Replace("{ProgramDataRoot}", programData, StringComparison.Ordinal)
                .Replace("{TargetDriveRoot}", targetDrive, StringComparison.Ordinal)
                .Replace("{SystemDriveRoot}", systemDrive, StringComparison.Ordinal));
        }

        foreach (string expanded in basePaths)
        {
            if (expanded.Contains("{Profile}", StringComparison.Ordinal))
            {
                string[] parts = expanded.Split(["{Profile}"], 2, StringSplitOptions.None);
                string parent = ProtectedPathCatalog.CanonicalizePath(parts[0]);
                string suffix = parts[1].TrimStart('\\');
                string longParent = ProtectedPathCatalog.ToLongIoPath(parent);
                if (!Directory.Exists(longParent))
                {
                    continue;
                }

                IEnumerable<string> dirs;
                try
                {
                    dirs = Directory.EnumerateDirectories(longParent);
                }
                catch
                {
                    continue;
                }

                foreach (string dir in dirs)
                {
                    string name = Path.GetFileName(dir.TrimEnd('\\'));
                    if (string.Equals(name, "Default", StringComparison.OrdinalIgnoreCase) ||
                        name.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase))
                    {
                        string candidate = Path.Combine(parent, name, suffix);
                        if (Directory.Exists(ProtectedPathCatalog.ToLongIoPath(candidate)))
                        {
                            yield return new ResolvedCleanupTarget(rule, candidate);
                        }
                    }
                }
            }
            else if (expanded.Contains("*-updater", StringComparison.Ordinal))
            {
                string[] parts = expanded.Split(["*-updater"], 2, StringSplitOptions.None);
                string parent = ProtectedPathCatalog.CanonicalizePath(parts[0]);
                string longParent = ProtectedPathCatalog.ToLongIoPath(parent);
                if (!Directory.Exists(longParent))
                {
                    continue;
                }

                IEnumerable<string> dirs;
                try
                {
                    dirs = Directory.EnumerateDirectories(longParent, "*-updater");
                }
                catch
                {
                    continue;
                }

                foreach (string dir in dirs)
                {
                    string name = Path.GetFileName(dir.TrimEnd('\\'));
                    if (name.Length > "-updater".Length &&
                        !ProtectedPathCatalog.IsSecurityOrCoreSoftware(name, null, dir))
                    {
                        yield return new ResolvedCleanupTarget(rule, ProtectedPathCatalog.CanonicalizePath(dir));
                    }
                }
            }
            else if (expanded.Contains("{OldVersion}", StringComparison.Ordinal) ||
                     expanded.Contains("{OldNumericVersion}", StringComparison.Ordinal))
            {
                string token = expanded.Contains("{OldVersion}", StringComparison.Ordinal) ? "{OldVersion}" : "{OldNumericVersion}";
                string[] parts = expanded.Split([token], 2, StringSplitOptions.None);
                string parent = ProtectedPathCatalog.CanonicalizePath(parts[0]);
                string longParent = ProtectedPathCatalog.ToLongIoPath(parent);
                if (!Directory.Exists(longParent))
                {
                    continue;
                }

                IEnumerable<string> dirs;
                try
                {
                    dirs = Directory.EnumerateDirectories(longParent);
                }
                catch
                {
                    continue;
                }

                foreach (string dir in dirs)
                {
                    string name = Path.GetFileName(dir.TrimEnd('\\'));
                    if (ParseNumericVersion(name) != null)
                    {
                        yield return new ResolvedCleanupTarget(rule, ProtectedPathCatalog.CanonicalizePath(dir));
                    }
                }
            }
            else if (expanded.Contains(@"\*\", StringComparison.Ordinal) || expanded.EndsWith(@"\*", StringComparison.Ordinal))
            {
                string[] parts = expanded.Split([@"\*"], 2, StringSplitOptions.None);
                string parent = ProtectedPathCatalog.CanonicalizePath(parts[0]);
                string suffix = parts.Length > 1 ? parts[1].TrimStart('\\') : string.Empty;
                string longParent = ProtectedPathCatalog.ToLongIoPath(parent);
                if (!Directory.Exists(longParent))
                {
                    continue;
                }

                IEnumerable<string> dirs;
                try
                {
                    dirs = Directory.EnumerateDirectories(longParent);
                }
                catch
                {
                    continue;
                }

                foreach (string dir in dirs)
                {
                    string name = Path.GetFileName(dir.TrimEnd('\\'));
                    string candidate = string.IsNullOrEmpty(suffix)
                        ? Path.Combine(parent, name)
                        : Path.Combine(parent, name, suffix);
                    if (Directory.Exists(ProtectedPathCatalog.ToLongIoPath(candidate)))
                    {
                        yield return new ResolvedCleanupTarget(rule, ProtectedPathCatalog.CanonicalizePath(candidate));
                    }
                }
            }
            else
            {
                // Non-wildcard concrete path
                string norm = ProtectedPathCatalog.CanonicalizePath(expanded);
                yield return new ResolvedCleanupTarget(rule, norm);
            }
        }
    }

    public static CleanupRule? FindMatchingRule(string normalizedPath, ScanEnvironmentContext env)
    {
        foreach (CleanupRule rule in Rules)
        {
            if (MatchesCatalogRule(rule, normalizedPath, env))
            {
                return rule;
            }
        }

        return null;
    }

    public static bool MatchesCatalogRule(CleanupRule rule, string normalizedPath, ScanEnvironmentContext env)
    {
        if (rule.Tier == RiskTier.L3_Forbidden || string.IsNullOrEmpty(normalizedPath))
        {
            return false;
        }

        string template = rule.PathTemplate;
        if (template.Contains("{ActiveEnvTemp}", StringComparison.Ordinal))
        {
            if (!ScanEnvironmentContextFactory.IsRealHostEnvironment(env))
            {
                return false;
            }

            foreach (string varName in new[] { "TEMP", "TMP" })
            {
                string envTemp = ProtectedPathCatalog.CanonicalizePath(Environment.GetEnvironmentVariable(varName));
                if (!string.IsNullOrEmpty(envTemp) && string.Equals(normalizedPath, envTemp, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        string targetDrive = ProtectedPathCatalog.CanonicalizePath(env.TargetDriveRoot).TrimEnd('\\');
        string systemDrive = ProtectedPathCatalog.CanonicalizePath(env.SystemDriveRoot).TrimEnd('\\');
        string windowsRoot = ProtectedPathCatalog.CanonicalizePath(env.WindowsRoot).TrimEnd('\\');
        string programData = ProtectedPathCatalog.CanonicalizePath(env.ProgramDataRoot).TrimEnd('\\');

        var expandedTemplates = new List<string>();
        if (template.Contains("{UserProfile}", StringComparison.Ordinal))
        {
            foreach (string profile in env.UserProfileRoots)
            {
                string normProfile = ProtectedPathCatalog.CanonicalizePath(profile).TrimEnd('\\');
                if (string.IsNullOrEmpty(normProfile))
                {
                    continue;
                }

                expandedTemplates.Add(template
                    .Replace("{UserProfile}", normProfile, StringComparison.Ordinal)
                    .Replace("{WindowsRoot}", windowsRoot, StringComparison.Ordinal)
                    .Replace("{ProgramDataRoot}", programData, StringComparison.Ordinal)
                    .Replace("{TargetDriveRoot}", targetDrive, StringComparison.Ordinal)
                    .Replace("{SystemDriveRoot}", systemDrive, StringComparison.Ordinal));
            }
        }
        else
        {
            expandedTemplates.Add(template
                .Replace("{WindowsRoot}", windowsRoot, StringComparison.Ordinal)
                .Replace("{ProgramDataRoot}", programData, StringComparison.Ordinal)
                .Replace("{TargetDriveRoot}", targetDrive, StringComparison.Ordinal)
                .Replace("{SystemDriveRoot}", systemDrive, StringComparison.Ordinal));
        }

        string[] candidateSegments = normalizedPath.TrimEnd('\\').Split('\\', StringSplitOptions.RemoveEmptyEntries);
        foreach (string expanded in expandedTemplates)
        {
            string[] patternSegments = expanded.TrimEnd('\\').Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (SegmentsMatch(patternSegments, candidateSegments))
            {
                return true;
            }
        }

        return false;
    }

    private static bool SegmentsMatch(string[] patternSegments, string[] candidateSegments)
    {
        if (patternSegments.Length != candidateSegments.Length)
        {
            return false;
        }

        for (int i = 0; i < patternSegments.Length; i++)
        {
            string pat = patternSegments[i];
            string cand = candidateSegments[i];

            if (string.Equals(pat, "*", StringComparison.Ordinal))
            {
                if (string.IsNullOrWhiteSpace(cand)) return false;
                continue;
            }

            if (string.Equals(pat, "*-updater", StringComparison.Ordinal))
            {
                if (cand.Length <= "-updater".Length ||
                    !cand.EndsWith("-updater", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
                continue;
            }

            if (string.Equals(pat, "{Profile}", StringComparison.Ordinal))
            {
                if (!string.Equals(cand, "Default", StringComparison.OrdinalIgnoreCase) &&
                    !cand.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
                continue;
            }

            if (string.Equals(pat, "{OldVersion}", StringComparison.Ordinal) ||
                string.Equals(pat, "{OldNumericVersion}", StringComparison.Ordinal))
            {
                if (ParseNumericVersion(cand) == null)
                {
                    return false;
                }
                continue;
            }

            if (!string.Equals(pat, cand, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    public static VersionAssertionResult EvaluateVersionAssertion(
        CleanupRule rule,
        string normalizedPath,
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        IRegistryReader? registryReader = null)
    {
        if (!rule.RequiresVersionAssertion)
        {
            return new VersionAssertionResult(true, "No version assertion required.");
        }

        if (string.Equals(rule.RuleId, OldWpsRuleId, StringComparison.OrdinalIgnoreCase))
        {
            return EvaluateWpsVersionAssertion(normalizedPath, installedApps, registryReader);
        }

        if (string.Equals(rule.RuleId, OldFinderLiveRuleId, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(rule.RuleId, OldXFilesOfficeReaderRuleId, StringComparison.OrdinalIgnoreCase) ||
            rule.PathTemplate.Contains("{OldVersion}", StringComparison.Ordinal) ||
            rule.PathTemplate.Contains("{OldNumericVersion}", StringComparison.Ordinal))
        {
            return EvaluateNumericSiblingVersionAssertion(normalizedPath);
        }

        if (string.Equals(rule.RuleId, OldWeChat3RuleId, StringComparison.OrdinalIgnoreCase))
        {
            return EvaluateWeChat3Assertion(normalizedPath, installedApps);
        }

        if (string.Equals(rule.RuleId, OldT2gpRuleId, StringComparison.OrdinalIgnoreCase))
        {
            return EvaluateT2gpAssertion(normalizedPath, installedApps);
        }

        return new VersionAssertionResult(false, $"Unknown version-asserted rule '{rule.RuleId}'.");
    }

    private static VersionAssertionResult EvaluateWpsVersionAssertion(
        string normalizedPath,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        IRegistryReader? registryReader)
    {
        string folderName = Path.GetFileName(normalizedPath.TrimEnd('\\'));
        int[]? candidateVer = ParseNumericVersion(folderName);
        if (candidateVer == null)
        {
            return new VersionAssertionResult(false, $"Directory '{folderName}' is not a numeric WPS version.");
        }

        string? parentDir = Path.GetDirectoryName(normalizedPath);
        if (string.IsNullOrEmpty(parentDir) || !Directory.Exists(ProtectedPathCatalog.ToLongIoPath(parentDir)))
        {
            return new VersionAssertionResult(false, "WPS Office parent directory does not exist.");
        }

        // Check active version from InstalledSoftwareEntry and optional IRegistryReader
        string? regActiveVer = null;
        if (registryReader != null)
        {
            regActiveVer = registryReader.ReadStringValue(@"HKCU\Software\Kingsoft\Office\6.0\Common", "Version");
        }

        string? installedActiveVer = installedApps
            .Where(a => a.DisplayName.Contains("WPS", StringComparison.OrdinalIgnoreCase) ||
                        a.Publisher.Contains("Kingsoft", StringComparison.OrdinalIgnoreCase))
            .Select(a => a.DisplayVersion)
            .FirstOrDefault(v => ParseNumericVersion(v) != null);

        string? activeVer = !string.IsNullOrWhiteSpace(regActiveVer) ? regActiveVer : installedActiveVer;
        if (!string.IsNullOrWhiteSpace(activeVer))
        {
            int[]? activeParsed = ParseNumericVersion(activeVer);
            if (activeParsed != null && CompareNumericVersions(candidateVer, activeParsed) >= 0)
            {
                return new VersionAssertionResult(false, $"Candidate version '{folderName}' is not older than active version '{activeVer}'.", activeVer);
            }
        }

        // Must verify at least one strictly newer non-reparse sibling version directory exists on disk
        string? newestSibling = null;
        int[]? newestParsed = null;

        try
        {
            foreach (string sibling in Directory.EnumerateDirectories(ProtectedPathCatalog.ToLongIoPath(parentDir)))
            {
                string sibName = Path.GetFileName(sibling.TrimEnd('\\'));
                int[]? sibParsed = ParseNumericVersion(sibName);
                if (sibParsed == null)
                {
                    continue;
                }

                try
                {
                    if ((File.GetAttributes(sibling) & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }
                }
                catch
                {
                    continue;
                }

                if (newestParsed == null || CompareNumericVersions(sibParsed, newestParsed) > 0)
                {
                    newestParsed = sibParsed;
                    newestSibling = sibName;
                }
            }
        }
        catch (Exception ex)
        {
            return new VersionAssertionResult(false, $"Failed enumerating WPS siblings: {ex.Message}");
        }

        if (newestParsed == null || CompareNumericVersions(newestParsed, candidateVer) <= 0)
        {
            return new VersionAssertionResult(false, $"No strictly newer WPS Office sibling exists beyond '{folderName}'.", newestSibling);
        }

        // If an active registry version is known, also require its folder to exist if it matches a sibling or is newer
        if (!string.IsNullOrWhiteSpace(activeVer))
        {
            string expectedActiveDir = ProtectedPathCatalog.ToLongIoPath(Path.Combine(parentDir, activeVer));
            if (!Directory.Exists(expectedActiveDir) &&
                string.IsNullOrWhiteSpace(installedActiveVer))
            {
                return new VersionAssertionResult(false, $"Active WPS registry version '{activeVer}' directory not found on disk.", activeVer);
            }
        }

        return new VersionAssertionResult(true, $"Verified newer sibling '{newestSibling}' exists on disk" + (activeVer != null ? $" (active={activeVer})" : string.Empty) + ".", newestSibling);
    }

    public static VersionAssertionResult EvaluateNumericSiblingVersionAssertion(string normalizedPath)
    {
        string folderName = Path.GetFileName(normalizedPath.TrimEnd('\\'));
        int[]? candidateVer = ParseNumericVersion(folderName);
        if (candidateVer == null)
        {
            return new VersionAssertionResult(false, $"Directory '{folderName}' is not a numeric version.");
        }

        string? parentDir = Path.GetDirectoryName(normalizedPath);
        if (string.IsNullOrEmpty(parentDir) || !Directory.Exists(ProtectedPathCatalog.ToLongIoPath(parentDir)))
        {
            return new VersionAssertionResult(false, "Parent version directory does not exist.");
        }

        string? newestSibling = null;
        int[]? newestParsed = null;

        try
        {
            foreach (string sibling in Directory.EnumerateDirectories(ProtectedPathCatalog.ToLongIoPath(parentDir)))
            {
                string sibName = Path.GetFileName(sibling.TrimEnd('\\'));
                int[]? sibParsed = ParseNumericVersion(sibName);
                if (sibParsed == null)
                {
                    continue;
                }

                try
                {
                    if ((File.GetAttributes(sibling) & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }
                }
                catch
                {
                    continue;
                }

                if (newestParsed == null || CompareNumericVersions(sibParsed, newestParsed) > 0)
                {
                    newestParsed = sibParsed;
                    newestSibling = sibName;
                }
            }
        }
        catch (Exception ex)
        {
            return new VersionAssertionResult(false, $"Failed enumerating version siblings: {ex.Message}");
        }

        if (newestParsed == null || CompareNumericVersions(newestParsed, candidateVer) <= 0)
        {
            return new VersionAssertionResult(false, $"No strictly newer sibling version exists beyond '{folderName}'.", newestSibling);
        }

        return new VersionAssertionResult(true, $"Verified newer sibling '{newestSibling}' exists.", newestSibling);
    }

    private static VersionAssertionResult EvaluateWeChat3Assertion(string normalizedPath, IReadOnlyList<InstalledSoftwareEntry> installedApps)
    {
        // Expect normalizedPath = ...\Tencent\WeChat\XPlugin\Plugins
        string[] parts = normalizedPath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        int wechatIdx = -1;
        for (int i = parts.Length - 1; i >= 0; i--)
        {
            if (string.Equals(parts[i], "WeChat", StringComparison.OrdinalIgnoreCase))
            {
                wechatIdx = i;
                break;
            }
        }

        if (wechatIdx <= 0)
        {
            return new VersionAssertionResult(false, "Unable to locate Tencent\\WeChat root.");
        }

        string tencentDir = string.Join('\\', parts.Take(wechatIdx));
        if (tencentDir.Length == 2 && tencentDir[1] == ':')
        {
            tencentDir += "\\";
        }

        string xwechatDir = ProtectedPathCatalog.CanonicalizePath(Path.Combine(tencentDir, "xwechat"));
        if (!Directory.Exists(ProtectedPathCatalog.ToLongIoPath(xwechatDir)))
        {
            return new VersionAssertionResult(false, "WeChat 4.x (xwechat) directory not found; keeping legacy WeChat XPlugin.");
        }

        foreach (InstalledSoftwareEntry app in installedApps)
        {
            if (app.DisplayName.Contains("WeChat", StringComparison.OrdinalIgnoreCase) ||
                app.DisplayName.Contains("微信", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(app.DisplayVersion) &&
                    app.DisplayVersion.StartsWith("3.", StringComparison.Ordinal) &&
                    !string.IsNullOrWhiteSpace(app.InstallLocation))
                {
                    // Legacy WeChat 3.x still actively installed
                    return new VersionAssertionResult(false, $"Active WeChat 3.x installation detected ({app.DisplayVersion}).");
                }
            }
        }

        return new VersionAssertionResult(true, "Verified WeChat 4.x (xwechat) directory exists.", "4.x");
    }

    private static VersionAssertionResult EvaluateT2gpAssertion(string normalizedPath, IReadOnlyList<InstalledSoftwareEntry> installedApps)
    {
        foreach (InstalledSoftwareEntry app in installedApps)
        {
            if (app.DisplayName.Contains("T2GP", StringComparison.OrdinalIgnoreCase))
            {
                return new VersionAssertionResult(false, $"Active installed software '{app.DisplayName}' references T2GP.");
            }
        }

        if (!Directory.Exists(ProtectedPathCatalog.ToLongIoPath(normalizedPath)))
        {
            return new VersionAssertionResult(false, "T2GP Launcher directory does not exist.");
        }

        return new VersionAssertionResult(true, "Verified T2GP Launcher is not registered in InstalledSoftware.");
    }

    public static int[]? ParseNumericVersion(string? versionText)
    {
        if (string.IsNullOrWhiteSpace(versionText))
        {
            return null;
        }

        string trimmed = versionText.Trim().TrimStart('v', 'V');
        string[] parts = trimmed.Split('.', StringSplitOptions.None);
        if (parts.Length == 0)
        {
            return null;
        }

        var result = new int[parts.Length];
        for (int i = 0; i < parts.Length; i++)
        {
            if (string.IsNullOrEmpty(parts[i]) || !parts[i].All(char.IsDigit))
            {
                return null;
            }

            if (!int.TryParse(parts[i], out int val) || val < 0)
            {
                return null;
            }

            result[i] = val;
        }

        return result;
    }

    public static int CompareNumericVersions(int[] left, int[] right)
    {
        int maxLen = Math.Max(left.Length, right.Length);
        for (int i = 0; i < maxLen; i++)
        {
            int l = i < left.Length ? left[i] : 0;
            int r = i < right.Length ? right[i] : 0;
            int cmp = l.CompareTo(r);
            if (cmp != 0)
            {
                return cmp;
            }
        }

        return 0;
    }
}

public static class ScanEnvironmentContextFactory
{
    private static readonly string[] BuiltInSystemProfileNames =
    [
        "Public",
        "Default",
        "Default User",
        "All Users"
    ];

    private static readonly string[] UserShellFolderKeys =
    [
        "Desktop",
        "Personal",
        "My Pictures",
        "My Video",
        "My Music",
        "Favorites",
        "{374DE290-123F-4565-9164-39C4925E467B}" // Downloads GUID
    ];

    public static bool IsRealHostEnvironment(ScanEnvironmentContext env)
    {
        string realWin = ProtectedPathCatalog.CanonicalizePath(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        string realProgData = ProtectedPathCatalog.CanonicalizePath(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));

        return string.Equals(ProtectedPathCatalog.CanonicalizePath(env.WindowsRoot), realWin, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(ProtectedPathCatalog.CanonicalizePath(env.ProgramDataRoot), realProgData, StringComparison.OrdinalIgnoreCase);
    }

    public static ScanEnvironmentContext CreateForDrive(
        string targetDriveRoot,
        bool isElevated,
        IRegistryReader? registryReader = null,
        DateTime? lastBootUpTimeUtc = null,
        bool includeSpaceSniffer = true,
        bool includeDuplicates = true,
        bool includeDeadFiles = true,
        bool includeDism = true,
        long duplicateMinBytes = 10L * 1024 * 1024,
        int deadFileMinAgeDays = 180,
        string? spaceSnifferFilter = null)
    {
        string normTarget = ProtectedPathCatalog.CanonicalizePath(targetDriveRoot);
        string windowsRoot = ProtectedPathCatalog.CanonicalizePath(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        string systemDriveRoot = ProtectedPathCatalog.GetDriveRoot(windowsRoot);
        if (string.IsNullOrEmpty(systemDriveRoot))
        {
            systemDriveRoot = @"C:\";
        }

        string programDataRoot = ProtectedPathCatalog.CanonicalizePath(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        if (string.IsNullOrEmpty(programDataRoot))
        {
            programDataRoot = Path.Combine(systemDriveRoot, "ProgramData");
        }

        IReadOnlyList<string> userProfiles = EnumerateRealUserProfiles(systemDriveRoot);
        IReadOnlyList<string> personalRoots = ResolveRealPersonalProtectedRoots(normTarget, systemDriveRoot, userProfiles, registryReader);

        DateTime bootUtc = lastBootUpTimeUtc ?? DateTime.UtcNow.AddMilliseconds(-Environment.TickCount64);

        return new ScanEnvironmentContext(
            TargetDriveRoot: normTarget,
            SystemDriveRoot: systemDriveRoot,
            WindowsRoot: windowsRoot,
            ProgramDataRoot: programDataRoot,
            UserProfileRoots: userProfiles,
            PersonalProtectedRoots: personalRoots,
            LastBootUpTimeUtc: bootUtc,
            IsElevated: isElevated,
            IncludeSpaceSniffer: includeSpaceSniffer,
            IncludeDuplicates: includeDuplicates,
            IncludeDeadFiles: includeDeadFiles,
            IncludeDism: includeDism,
            DuplicateMinBytes: duplicateMinBytes,
            DeadFileMinAgeDays: deadFileMinAgeDays,
            SpaceSnifferFilter: spaceSnifferFilter);
    }

    public static IReadOnlyList<string> EnumerateRealUserProfiles(string systemDriveRoot)
    {
        var profiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        string currentProfile = ProtectedPathCatalog.CanonicalizePath(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        if (!string.IsNullOrEmpty(currentProfile) &&
            !IsBuiltInSystemProfileName(Path.GetFileName(currentProfile)))
        {
            profiles.Add(currentProfile);
        }

        string usersDir = ProtectedPathCatalog.CanonicalizePath(Path.Combine(systemDriveRoot, "Users"));
        if (Directory.Exists(usersDir))
        {
            try
            {
                foreach (string dir in Directory.EnumerateDirectories(usersDir))
                {
                    string norm = ProtectedPathCatalog.CanonicalizePath(dir);
                    string name = Path.GetFileName(norm);
                    if (IsBuiltInSystemProfileName(name))
                    {
                        continue;
                    }

                    try
                    {
                        if ((File.GetAttributes(norm) & FileAttributes.ReparsePoint) != 0)
                        {
                            continue;
                        }
                    }
                    catch
                    {
                        continue;
                    }

                    profiles.Add(norm);
                }
            }
            catch
            {
                // Non-admin or locked directory enumeration fallback
            }
        }

        return profiles.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    public static IReadOnlyList<string> ResolveRealPersonalProtectedRoots(
        string targetDriveRoot,
        string systemDriveRoot,
        IReadOnlyList<string> userProfileRoots,
        IRegistryReader? registryReader = null)
    {
        var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddIfValid(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                return;
            }

            string expanded = Environment.ExpandEnvironmentVariables(raw);
            if (expanded.Contains('%'))
            {
                return;
            }

            string norm = ProtectedPathCatalog.CanonicalizePath(expanded);
            if (!string.IsNullOrEmpty(norm) && !norm.Equals(ProtectedPathCatalog.GetDriveRoot(norm), StringComparison.OrdinalIgnoreCase))
            {
                roots.Add(norm);
            }
        }

        // 1. Environment.SpecialFolder Known Folders
        foreach (Environment.SpecialFolder sf in new[]
                 {
                     Environment.SpecialFolder.DesktopDirectory,
                     Environment.SpecialFolder.MyDocuments,
                     Environment.SpecialFolder.MyPictures,
                     Environment.SpecialFolder.MyVideos,
                     Environment.SpecialFolder.MyMusic,
                     Environment.SpecialFolder.Favorites
                 })
        {
            AddIfValid(Environment.GetFolderPath(sf));
        }

        // 2. HKCU User Shell Folders (captures relocated Known Folders on D:\, E:\, etc.)
        const string shellFoldersKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
        foreach (string valueName in UserShellFolderKeys)
        {
            string? val = registryReader != null
                ? registryReader.ReadStringValue($@"HKCU\{shellFoldersKey}", valueName)
                : ReadHkcuUserShellFolderDirect(shellFoldersKey, valueName);
            AddIfValid(val);
        }

        // OneDrive commercial/consumer environment variables
        foreach (string envVar in new[] { "OneDrive", "OneDriveConsumer", "OneDriveCommercial" })
        {
            AddIfValid(Environment.GetEnvironmentVariable(envVar));
        }

        // 3. Standard subfolders per profile
        foreach (string profile in userProfileRoots)
        {
            string normProfile = ProtectedPathCatalog.CanonicalizePath(profile);
            if (string.IsNullOrEmpty(normProfile))
            {
                continue;
            }

            foreach (string folder in new[] { "Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music", "Favorites", "OneDrive" })
            {
                AddIfValid(Path.Combine(normProfile, folder));
            }

            foreach (string chatFolder in new[] { "WeChat Files", "xwechat_files", "Tencent Files" })
            {
                AddIfValid(Path.Combine(normProfile, chatFolder));
                AddIfValid(Path.Combine(normProfile, "Documents", chatFolder));
            }
        }

        // 4. Relocated WeChat / QQ chat directories on target drive and system drive
        foreach (string drive in new[] { targetDriveRoot, systemDriveRoot }.Where(d => !string.IsNullOrWhiteSpace(d)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            string normDrive = ProtectedPathCatalog.CanonicalizePath(drive);
            if (string.IsNullOrEmpty(normDrive))
            {
                continue;
            }

            foreach (string chatFolder in new[] { "WeChat Files", "xwechat_files", "Tencent Files" })
            {
                AddIfValid(Path.Combine(normDrive, chatFolder));
            }
        }

        return roots.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static string? ReadHkcuUserShellFolderDirect(string subKey, string valueName)
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(subKey, writable: false);
            return key?.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string
                   ?? key?.GetValue(valueName) as string;
        }
        catch
        {
            return null;
        }
    }

    private static bool IsBuiltInSystemProfileName(string name)
    {
        foreach (string builtIn in BuiltInSystemProfileNames)
        {
            if (string.Equals(name, builtIn, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
