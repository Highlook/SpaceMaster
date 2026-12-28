using System.Text.RegularExpressions;

namespace SpaceSnifferCleaner.Core.Safety;

public sealed record SanitizedAuditError(
    string ErrorCode,
    string ErrorCategory,
    string Stage,
    string OperationType,
    string ImpactScope,
    string CurrentOutcome,
    bool Recoverable,
    string RecommendedAction,
    string SafeCurrentMessage,
    string SafeHistoricalMessage,
    string SafeGuidanceLine
);

public static class DiagnosticPrivacySanitizer
{
    public const string RedactedUserPlaceholder = "<已脱敏用户>";
    public const string RedactedHostPlaceholder = "<已脱敏主机>";
    public const string RedactedPathPlaceholder = "<已脱敏路径>";
    public const string RedactedPersonalPathPlaceholder = "<已脱敏个人路径>";
    public const string RedactedNetworkPathPlaceholder = "<已脱敏网络路径>";
    public const string RedactedAuditDirPlaceholder = "<已脱敏审计目录>";

    private static readonly string[] PersonalFolderNames =
    [
        "Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music",
        "OneDrive", "WeChat Files", "xwechat_files", "Tencent Files",
        "桌面", "文档", "下载", "图片", "视频", "音乐"
    ];

    private static readonly HashSet<string> GenericSystemTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "SYSTEM", "Users", "User", "Admin", "Administrator", "Local", "Temp",
        "Windows", "Default", "Public", "Program", "Files", "Data", "Root", "Host", "App"
    };

    // UNC paths (handles both single backslash \\server\share\... and JSON-escaped \\\\server\\share\\...)
    private static readonly Regex UncEscapedRegex = new(
        @"(?<!\\)\\\\\\\\[^\\/\s""'<>|）)]+\\\\[^""'\r\n|`<>）)]*",
        RegexOptions.Compiled);

    private static readonly Regex UncPlainRegex = new(
        @"(?<!\\)\\\\[^\\/\s""'<>|）)]+\\[^""'\r\n|`<>）)]*",
        RegexOptions.Compiled);

    // C:\Users\<user> (single or JSON-escaped)
    private static readonly Regex UsersPathRegex = new(
        @"(?<prefix>[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/))(?<user>[^\\/\r\n""'<>|）)]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Any remaining drive-letter path with a subpath (excluding bare drive root like C:\)
    private static readonly Regex DriveSubPathRegex = new(
        @"(?<![A-Za-z0-9_])(?<path>[A-Za-z]:(?:\\\\|\\|/)[^\r\n""'`<>|）),;]+)",
        RegexOptions.Compiled);

    private static readonly Regex SystemRootPathRegex = new(
        @"^[A-Za-z]:\\(?:Windows|Program Files|Program Files \(x86\)|ProgramData)(?:\\|$)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static SanitizedAuditError ClassifyAuditPersistenceError(string? rawError, bool isPreflight = false)
    {
        string lower = (rawError ?? string.Empty).ToLowerInvariant();
        string stage = isPreflight ? "AuditPreflight" : "AuditPersistence";
        string opType = isPreflight ? "审计输出目录可写性预检" : "审计报告文件落盘";
        string impact = isPreflight
            ? "未改动任何被扫描文件，整批清理已在执行前安全阻断。"
            : "本次已执行结果已保留在内存中，未丢失处理记录；切勿重复执行清理。";
        string outcome = isPreflight ? "已阻断（零文件变更）" : "已执行但审计文件尚未落盘";

        string code;
        string category;
        string recommendation;

        if (lower.Contains("普通文件占用", StringComparison.Ordinal) ||
            lower.Contains("file already exists", StringComparison.Ordinal) ||
            lower.Contains("cannot create a file when that file already exists", StringComparison.Ordinal) ||
            lower.Contains("already exists", StringComparison.Ordinal))
        {
            code = "AUDIT_PATH_OCCUPIED_BY_FILE";
            category = "路径冲突";
            recommendation = "目标审计位置已被现有文件占用或无法作为目录创建，请更换其他可写目录后重新保存审计报告。";
        }
        else if (lower.Contains("denied", StringComparison.Ordinal) ||
                 lower.Contains("拒绝访问", StringComparison.Ordinal) ||
                 lower.Contains("unauthorized", StringComparison.Ordinal) ||
                 lower.Contains("permission", StringComparison.Ordinal) ||
                 lower.Contains("只读", StringComparison.Ordinal) ||
                 lower.Contains("read-only", StringComparison.Ordinal))
        {
            code = "AUDIT_ACCESS_DENIED";
            category = "权限不足或只读介质";
            recommendation = "目标位置没有写入权限或处于只读状态，请检查目录权限或更换可写目录后重试。";
        }
        else if (lower.Contains("space", StringComparison.Ordinal) ||
                 lower.Contains("空间不足", StringComparison.Ordinal) ||
                 lower.Contains("disk full", StringComparison.Ordinal) ||
                 lower.Contains("0x80070070", StringComparison.Ordinal))
        {
            code = "AUDIT_DISK_FULL";
            category = "磁盘空间不足";
            recommendation = "目标磁盘可用空间不足，无法写入审计报告，请更换有足够空间的可写目录后重新保存。";
        }
        else if (lower.Contains("多次碰撞", StringComparison.Ordinal) ||
                 lower.Contains("唯一文件名", StringComparison.Ordinal))
        {
            code = "AUDIT_FILENAME_COLLISION";
            category = "文件名唯一性冲突";
            recommendation = "目标目录存在过多同名审计报告冲突，请指定新的空目录后重新保存。";
        }
        else if (lower.Contains("无效", StringComparison.Ordinal) ||
                 lower.Contains("invalid", StringComparison.Ordinal) ||
                 lower.Contains("illegal characters", StringComparison.Ordinal) ||
                 lower.Contains("path too long", StringComparison.Ordinal) ||
                 lower.Contains("过长", StringComparison.Ordinal))
        {
            code = "AUDIT_PATH_INVALID";
            category = "路径格式无效";
            recommendation = "目标审计输出路径格式无效或过长，请选择有效的本地可写目录后重试。";
        }
        else if (lower.Contains("could not find a part of the path", StringComparison.Ordinal) ||
                 lower.Contains("找不到路径", StringComparison.Ordinal) ||
                 lower.Contains("not found", StringComparison.Ordinal) ||
                 lower.Contains("不存在", StringComparison.Ordinal))
        {
            code = "AUDIT_DIRECTORY_NOT_FOUND";
            category = "目标目录不存在或已移除";
            recommendation = "目标审计目录不可用或已被移除，请重新选择存在且可写的目录后补存报告。";
        }
        else
        {
            code = "AUDIT_IO_ERROR";
            category = "文件写入异常";
            recommendation = "写入审计报告时发生 I/O 异常，请更换其他可写本地目录后重试保存。";
        }

        string safeCurrent = isPreflight
            ? $"[{code}] {opType}失败（{category}）：目标位置不可写。{impact}{recommendation}"
            : $"[{code}] 审计报告保存失败（{category}）：目标位置不可写。{impact}{recommendation}";
        string safeHistorical = $"[{code}] 历史首次自动落盘曾失败（{category}）：原始错误细节已按默认隐私策略脱敏，仅本地显式完整诊断保留。";
        string safeGuidance = isPreflight
            ? $"[{code}] 审计目录不可写（{category}），已安全阻断执行（未改动任何文件）。{recommendation}"
            : $"[{code}] 警告：审计报告落盘失败（{category}），本次已执行结果已保留在内存中；请使用「补存审计报告」另存至其他可写目录，切勿重复清理。";

        return new SanitizedAuditError(
            ErrorCode: code,
            ErrorCategory: category,
            Stage: stage,
            OperationType: opType,
            ImpactScope: impact,
            CurrentOutcome: outcome,
            Recoverable: true,
            RecommendedAction: recommendation,
            SafeCurrentMessage: safeCurrent,
            SafeHistoricalMessage: safeHistorical,
            SafeGuidanceLine: safeGuidance);
    }

    public static string? SanitizeAuditReportPath(string? path, string? batchId, string extension)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        string safeBatch = string.IsNullOrWhiteSpace(batchId) ? "report" : batchId.Trim();
        string safeExt = extension.Trim().TrimStart('.');
        return $"{RedactedAuditDirPlaceholder}\\audit_{safeBatch}.{safeExt}";
    }

    public static string RedactFreeText(string? input, IReadOnlyList<string>? extraSensitiveRoots = null)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input ?? string.Empty;
        }

        string result = input;

        // 1. Explicit custom/relocated personal roots (longest first so child roots don't leave tails)
        if (extraSensitiveRoots is { Count: > 0 })
        {
            foreach (string rawRoot in extraSensitiveRoots
                .Where(r => !string.IsNullOrWhiteSpace(r))
                .Select(r => r.Trim().TrimEnd('\\', '/'))
                .Where(r => r.Length >= 4) // never swallow bare drive roots like "C:"
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(r => r.Length))
            {
                string unescaped = rawRoot.Replace("\\\\", "\\", StringComparison.Ordinal).Replace('/', '\\');
                string escaped = unescaped.Replace("\\", "\\\\", StringComparison.Ordinal);

                foreach (string variant in new[] { escaped, unescaped }.Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    if (variant.Length < 4) continue;
                    string pattern = Regex.Escape(variant) + @"(?:(?:\\\\|\\|/)[^""'\r\n|`<>）)]*)?";
                    result = Regex.Replace(result, pattern, RedactedPersonalPathPlaceholder, RegexOptions.IgnoreCase);
                }
            }
        }

        // 2. UNC network paths
        result = UncEscapedRegex.Replace(result, RedactedNetworkPathPlaceholder);
        result = UncPlainRegex.Replace(result, RedactedNetworkPathPlaceholder);

        // 3. C:\Users\<user>\<subpath> -> preserve Public/Default; redact username AND trailing subpath/filename
        result = UsersPathRegex.Replace(result, m =>
        {
            string user = m.Groups["user"].Value;
            if (user.Equals("Public", StringComparison.OrdinalIgnoreCase) ||
                user.Equals("Default", StringComparison.OrdinalIgnoreCase) ||
                user.Equals(RedactedUserPlaceholder, StringComparison.Ordinal))
            {
                return m.Value;
            }
            return $"{m.Groups["prefix"].Value}{RedactedUserPlaceholder}";
        });

        // 3b. Redact trailing subpath under an already-redacted user profile (e.g. C:\Users\<已脱敏用户>\...\secret.doc)
        //     so arbitrary filenames nested inside user profiles or Temp fixtures never leak in exception text.
        result = Regex.Replace(
            result,
            $@"({Regex.Escape(RedactedUserPlaceholder)}(?:\\\\|\\|/))([^""'\r\n|`<>）)]+)",
            $"$1{RedactedPersonalPathPlaceholder}",
            RegexOptions.IgnoreCase);

        // 4. Standard personal folders (English & Chinese)
        foreach (string folder in PersonalFolderNames)
        {
            result = Regex.Replace(
                result,
                $@"((?:\\\\|\\|/){Regex.Escape(folder)}(?:\\\\|\\|/))(?:[^|\r\n`""<>）)]+)",
                $"$1{RedactedPersonalPathPlaceholder}",
                RegexOptions.IgnoreCase);
        }

        // 5. Any remaining non-system drive subpath (e.g., D:\CustomFolder\secret.txt)
        result = DriveSubPathRegex.Replace(result, m =>
        {
            string rawPath = m.Groups["path"].Value;
            if (rawPath.Contains('<', StringComparison.Ordinal))
            {
                // Already contains a redaction placeholder
                return rawPath;
            }

            string normalized = rawPath.Replace("\\\\", "\\", StringComparison.Ordinal).Replace('/', '\\');
            if (normalized.Length <= 3)
            {
                // Bare drive root like C:\ or D:\
                return rawPath;
            }

            if (SystemRootPathRegex.IsMatch(normalized))
            {
                return rawPath;
            }

            if (normalized.StartsWith(m.Value[..2] + @"\Users\", StringComparison.OrdinalIgnoreCase))
            {
                // Already handled above (e.g. Public/Default/already redacted user)
                return rawPath;
            }

            return RedactedPathPlaceholder;
        });

        // 6. Current OS username & machine name (avoiding short or generic system tokens)
        string userName = Environment.UserName;
        if (ShouldRedactIdentityToken(userName))
        {
            result = Regex.Replace(result, $@"(?<![A-Za-z0-9_]){Regex.Escape(userName)}(?![A-Za-z0-9_])", RedactedUserPlaceholder, RegexOptions.IgnoreCase);
        }

        string machineName = Environment.MachineName;
        if (ShouldRedactIdentityToken(machineName))
        {
            result = Regex.Replace(result, $@"(?<![A-Za-z0-9_]){Regex.Escape(machineName)}(?![A-Za-z0-9_])", RedactedHostPlaceholder, RegexOptions.IgnoreCase);
        }

        return result;
    }

    public static bool IsSystemInstallOrOsPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string normalized = path.Replace("\\\\", "\\", StringComparison.Ordinal).Replace('/', '\\');
        return SystemRootPathRegex.IsMatch(normalized);
    }

    public static bool IsUnderAnyRoot(string? path, IReadOnlyList<string>? roots)
    {
        if (string.IsNullOrWhiteSpace(path) || roots == null || roots.Count == 0)
        {
            return false;
        }

        string norm = path.Replace("\\\\", "\\", StringComparison.Ordinal).Replace('/', '\\').TrimEnd('\\');
        foreach (string rawRoot in roots)
        {
            if (string.IsNullOrWhiteSpace(rawRoot)) continue;
            string rootNorm = rawRoot.Replace("\\\\", "\\", StringComparison.Ordinal).Replace('/', '\\').TrimEnd('\\');
            if (rootNorm.Length < 4) continue;
            if (norm.Equals(rootNorm, StringComparison.OrdinalIgnoreCase) ||
                norm.StartsWith(rootNorm + "\\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool ShouldRedactIdentityToken(string? token) =>
        !string.IsNullOrWhiteSpace(token) &&
        token.Trim().Length >= 3 &&
        !GenericSystemTokens.Contains(token.Trim());

    public static IReadOnlyList<string> FindPrivacyViolations(
        string text,
        IReadOnlyList<string>? extraForbiddenTokens = null)
    {
        var violations = new List<string>();
        if (string.IsNullOrEmpty(text))
        {
            return violations;
        }

        // Check unredacted C:\Users\<user> (except Public/Default/placeholder)
        foreach (Match m in UsersPathRegex.Matches(text))
        {
            string user = m.Groups["user"].Value;
            if (!user.Equals("Public", StringComparison.OrdinalIgnoreCase) &&
                !user.Equals("Default", StringComparison.OrdinalIgnoreCase) &&
                !user.Contains("已脱敏", StringComparison.Ordinal))
            {
                violations.Add($"UNREDACTED_USER_PATH:{user}");
                break;
            }
        }

        // Check unredacted UNC path
        if (UncPlainRegex.IsMatch(text) || UncEscapedRegex.IsMatch(text))
        {
            violations.Add("UNREDACTED_UNC_PATH");
        }

        // Check OS identity tokens
        string userName = Environment.UserName;
        if (ShouldRedactIdentityToken(userName) &&
            Regex.IsMatch(text, $@"(?<![A-Za-z0-9_]){Regex.Escape(userName)}(?![A-Za-z0-9_])", RegexOptions.IgnoreCase))
        {
            violations.Add("EXPOSED_OS_USERNAME");
        }

        string machineName = Environment.MachineName;
        if (ShouldRedactIdentityToken(machineName) &&
            Regex.IsMatch(text, $@"(?<![A-Za-z0-9_]){Regex.Escape(machineName)}(?![A-Za-z0-9_])", RegexOptions.IgnoreCase))
        {
            violations.Add("EXPOSED_MACHINE_NAME");
        }

        if (extraForbiddenTokens != null)
        {
            foreach (string token in extraForbiddenTokens)
            {
                if (string.IsNullOrWhiteSpace(token)) continue;
                if (text.Contains(token, StringComparison.OrdinalIgnoreCase))
                {
                    violations.Add("EXPOSED_FORBIDDEN_TOKEN");
                    break;
                }
            }
        }

        return violations;
    }
}
