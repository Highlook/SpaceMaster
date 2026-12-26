using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.Core.Rules;

/// <summary>
/// Extended domain rule packs covering gaps across browsers, messaging/office,
/// creative media, games/GPU, dev tools, cloud/archives, and diagnostics.
/// All new rules default to unselected and require explicit technician confirmation.
/// </summary>
public static class ExtendedRulePacks
{
    public static IReadOnlyList<CleanupRule> GetAdditionalRules() =>
    [
        // === Browser / WebView2 / Electron ===
        new("ext-chrome-dawn", "BrowserCache", "Chrome Dawn/WebGPU 着色器缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Local\Google\Chrome\User Data\{Profile}\DawnCache",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Chrome", DiscoverySource: "ExtendedPackV2", ImpactNote: "首次打开 WebGPU 页面会重建着色器缓存"),
        new("ext-chrome-grshader", "BrowserCache", "Chrome GrShader 着色器缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Local\Google\Chrome\User Data\GrShaderCache",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Chrome", DiscoverySource: "ExtendedPackV2", ImpactNote: "渲染着色器缓存，清理后可重建"),
        new("ext-edge-grshader", "BrowserCache", "Edge GrShader 着色器缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Local\Microsoft\Edge\User Data\GrShaderCache",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Edge", DiscoverySource: "ExtendedPackV2", ImpactNote: "渲染着色器缓存，清理后可重建"),
        new("ext-edge-crashpad", "CrashDump", "Edge 崩溃报告暂存 (Crashpad\\reports)", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Local\Microsoft\Edge\User Data\Crashpad\reports",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Edge", DiscoverySource: "ExtendedPackV2", MinRetentionDays: 30, ImpactNote: "保留近 30 天崩溃转储用于排错"),
        new("ext-brave-cache", "BrowserCache", "Brave 浏览器页面缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Local\BraveSoftware\Brave-Browser\User Data\{Profile}\Cache",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Brave", DiscoverySource: "ExtendedPackV2", ImpactNote: "不影响书签、历史、Cookie 与扩展"),
        new("ext-firefox-cache2", "BrowserCache", "Firefox 页面缓存 (cache2)", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Local\Mozilla\Firefox\Profiles\*\cache2",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Firefox", DiscoverySource: "ExtendedPackV2", ImpactNote: "仅清理页面缓存，不影响配置与书签"),

        // === Messaging / Meeting / Office ===
        new("ext-qqnt-log", "AppLog", "QQNT 运行日志", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Roaming\Tencent\QQ\log",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "QQ", DiscoverySource: "ExtendedPackV2", MinRetentionDays: 30, ImpactNote: "仅日志，绝不触碰聊天记录与 Tencent Files"),
        new("ext-dingtalk-log", "AppLog", "钉钉运行日志", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Roaming\DingTalk\log",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "DingTalk", DiscoverySource: "ExtendedPackV2", MinRetentionDays: 30, ImpactNote: "仅日志，保留近 30 天"),
        new("ext-feishu-cache", "AppCache", "飞书 WebView 缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Roaming\LarkShell\aha\cache",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Feishu/Lark", DiscoverySource: "ExtendedPackV2", ImpactNote: "仅缓存，不影响会话数据"),
        new("ext-wps-installer-cache", "InstallerCache", "WPS 更新安装包缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Local\Kingsoft\WPS Office\download",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "WPS Office", DiscoverySource: "ExtendedPackV2", ImpactNote: "不影响文档与 office6\\backup 自动备份"),

        // === Creative Media (Adobe / OBS / Jianying) ===
        new("ext-adobe-media-cache-files", "AppCache", "Adobe Media Cache Files 媒体缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Roaming\Adobe\Common\Media Cache Files",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Adobe", DiscoverySource: "ExtendedPackV2", ImpactNote: "重新打开工程时需重建媒体缓存与波形；不含源素材"),
        new("ext-adobe-peak-files", "AppCache", "Adobe Peak Files 音频波形缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Roaming\Adobe\Common\Peak Files",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Adobe", DiscoverySource: "ExtendedPackV2", ImpactNote: "重新打开工程会重新生成音频波形"),
        new("ext-obs-logs", "AppLog", "OBS Studio 日志", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Roaming\obs-studio\logs",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "OBS Studio", DiscoverySource: "ExtendedPackV2", MinRetentionDays: 30, ImpactNote: "不含录制视频与场景配置"),
        new("ext-obs-crashes", "CrashDump", "OBS Studio 崩溃报告", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Roaming\obs-studio\crashes",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "OBS Studio", DiscoverySource: "ExtendedPackV2", MinRetentionDays: 30, ImpactNote: "保留近 30 天崩溃报告"),

        // === Games & GPU ===
        new("ext-amd-dxcache", "GPUCache", "AMD DirectX 着色器缓存 (DxCache)", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Local\AMD\DxCache",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "AMD GPU", DiscoverySource: "ExtendedPackV2", ImpactNote: "清理后游戏首次启动可能因重建着色器产生短暂卡顿"),
        new("ext-amd-glcache", "GPUCache", "AMD OpenGL 着色器缓存 (GLCache)", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Local\AMD\GLCache",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "AMD GPU", DiscoverySource: "ExtendedPackV2", ImpactNote: "清理后首次启动相关应用需重新编译着色器"),
        new("ext-intel-shadercache", "GPUCache", "Intel 显卡着色器缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\LocalLow\Intel\ShaderCache",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Intel GPU", DiscoverySource: "ExtendedPackV2", ImpactNote: "可重建，首启可能略慢"),
        new("ext-epic-webcache", "GameCache", "Epic Games 网页缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Local\EpicGamesLauncher\Saved\webcache_4430",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Epic Games", DiscoverySource: "ExtendedPackV2", ImpactNote: "不影响已安装游戏与存档"),
        new("ext-battlenet-cache", "GameCache", "Battle.net 网页缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{ProgramDataRoot}\Battle.net\Agent\data\cache",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Battle.net", DiscoverySource: "ExtendedPackV2", ImpactNote: "不影响游戏本体与更新数据"),

        // === Dev Tools & Package Managers (cache only; never node_modules/.git/pnpm store) ===
        new("ext-nuget-v3-cache", "DevCache", "NuGet v3 HTTP 缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Local\NuGet\v3-cache",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "NuGet / .NET", DiscoverySource: "ExtendedPackV2", ImpactNote: "优先使用官方命令 dotnet nuget locals http-cache --clear"),
        new("ext-cargo-cache", "DevCache", "Rust Cargo 包下载缓存 (.cargo\\registry\\cache)", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\.cargo\registry\cache",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Rust Cargo", DiscoverySource: "ExtendedPackV2", ImpactNote: "离线构建可能需重新下载 crate；不含源码"),
        new("ext-go-build-cache", "DevCache", "Go 编译构建缓存", RiskTier.L2_SystemOrConfirm, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            @"{UserProfile}\AppData\Local\go-build",
            IsSelectedByDefault: false, RequiresExplicitSelection: true, OwnerApp: "Go", DiscoverySource: "ExtendedPackV2", ImpactNote: "优先使用官方命令 go clean -cache")
    ];
}
