using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.Core.Safety;

public sealed record ReadOnlyAssetClassification(
    bool IsReadOnly,
    string Category,
    string OwnerApp,
    string ManagementHint
);

/// <summary>
/// Centralized fail-closed read-only policy applied consistently across ALL discovery
/// and cleanup entry points (large items, duplicates, dead files, parent-dir expansion).
/// Virtual disks, local AI model weights, partial downloads, sparse files, cloud placeholders,
/// and unclassified directories may NEVER be downgraded to deletable.
/// </summary>
public static class ReadOnlyAssetPolicy
{
    private static readonly HashSet<string> VirtualDiskExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".vhdx", ".vhd", ".vmdk", ".vdi", ".qcow2"
    };

    private static readonly HashSet<string> LocalAiModelExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".safetensors", ".gguf", ".ckpt", ".pt", ".pth", ".onnx"
    };

    private static readonly HashSet<string> PartialDownloadExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".crdownload", ".part", ".download", ".!ut", ".aria2"
    };

    public static ReadOnlyAssetClassification Classify(
        string? canonicalPath,
        long logicalBytes = 0L,
        bool isDirectory = false,
        bool isSparse = false,
        bool isCloudPlaceholder = false)
    {
        if (string.IsNullOrWhiteSpace(canonicalPath))
        {
            return new ReadOnlyAssetClassification(false, string.Empty, string.Empty, string.Empty);
        }

        if (isCloudPlaceholder)
        {
            return new ReadOnlyAssetClassification(
                true,
                "CloudPlaceholder",
                "云盘占位文件",
                "云端占位文件仅只读定位，不触发下载，不作为本地释放。");
        }

        if (isDirectory)
        {
            return new ReadOnlyAssetClassification(
                true,
                "LargeDirectory",
                "未归类目录",
                "未归类大目录仅只读定位/下钻查看，禁止直接整目录清理。");
        }

        string ext = Path.GetExtension(canonicalPath);
        string lower = canonicalPath.ToLowerInvariant();
        string fileName = Path.GetFileName(canonicalPath);

        if (VirtualDiskExtensions.Contains(ext))
        {
            string owner = lower.Contains("docker", StringComparison.Ordinal)
                ? "Docker Desktop"
                : lower.Contains("wsl", StringComparison.Ordinal) || fileName.Equals("ext4.vhdx", StringComparison.OrdinalIgnoreCase)
                    ? "WSL 2"
                    : lower.Contains("leidian", StringComparison.Ordinal) || lower.Contains("ldplayer", StringComparison.Ordinal) ||
                      lower.Contains("bluestacks", StringComparison.Ordinal) || lower.Contains("mumu", StringComparison.Ordinal)
                        ? "安卓模拟器"
                        : "虚拟机磁盘";
            string hint = owner switch
            {
                "Docker Desktop" => "虚拟磁盘仅定位展示，请通过 Docker Desktop 或官方 CLI (docker system df) 管理，切勿直接删除。",
                "WSL 2" => "WSL 2 虚拟磁盘仅定位展示，请通过 wsl --list / wsl --unregister 管理，切勿直接删除。",
                "安卓模拟器" => "模拟器虚拟磁盘仅定位展示，请通过模拟器自带工具管理。",
                _ => "虚拟磁盘仅定位展示逻辑与分配大小，请通过 Hyper-V/VMware/VirtualBox 管理。"
            };
            return new ReadOnlyAssetClassification(true, "VirtualDisk", owner, hint);
        }

        bool isAiFolder = lower.Contains(@"\ollama\", StringComparison.Ordinal) ||
                          lower.Contains(@"\huggingface\", StringComparison.Ordinal) ||
                          lower.Contains(@"\lmstudio\", StringComparison.Ordinal) ||
                          lower.Contains(@"\comfyui\", StringComparison.Ordinal) ||
                          lower.Contains(@"\.cache\huggingface\", StringComparison.Ordinal);

        if (LocalAiModelExtensions.Contains(ext) ||
            (isAiFolder && logicalBytes >= 100L * 1024 * 1024))
        {
            string owner = lower.Contains("ollama", StringComparison.Ordinal) ? "Ollama"
                : lower.Contains("huggingface", StringComparison.Ordinal) ? "HuggingFace"
                : lower.Contains("lmstudio", StringComparison.Ordinal) ? "LM Studio"
                : lower.Contains("comfyui", StringComparison.Ordinal) ? "ComfyUI"
                : "本地 AI 模型";
            string hint = owner == "Ollama"
                ? "本地模型权重仅只读定位，请使用 ollama list / ollama rm <model> 管理。"
                : "本地 AI 模型权重仅只读定位，请使用对应应用或官方命令管理（含硬链接去重）。";
            return new ReadOnlyAssetClassification(true, "LocalAiModel", owner, hint);
        }

        if (PartialDownloadExtensions.Contains(ext))
        {
            return new ReadOnlyAssetClassification(
                true,
                "PartialDownload",
                "未完成下载分片",
                "未完成下载分片仅只读定位，请先在浏览器或下载器中核实是否仍在传输或可续传。");
        }

        if (isSparse)
        {
            return new ReadOnlyAssetClassification(
                true,
                "SparseFile",
                "稀疏文件",
                "稀疏文件的逻辑大小大于实际磁盘分配量，仅只读定位。");
        }

        return new ReadOnlyAssetClassification(false, string.Empty, string.Empty, string.Empty);
    }

    public static bool IsProtectedReadOnlyAssetFile(string? canonicalPath, long logicalBytes = 0L) =>
        Classify(canonicalPath, logicalBytes, isDirectory: false).IsReadOnly;
}
