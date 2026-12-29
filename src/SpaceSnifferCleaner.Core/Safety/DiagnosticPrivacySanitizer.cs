using System.Text.Json;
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
    public const string RedactedEmailPlaceholder = "<已脱敏邮箱>";
    public const string RedactedVolumeGuidPlaceholder = "<已脱敏卷标识>";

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

    // Volume GUID paths such as \\?\Volume{guid}\ or \\\\?\\Volume{guid}\\ or standalone Volume{guid}
    private static readonly Regex VolumeGuidRegex = new(
        @"(?:(?:\\\\|\\)[?.](?:\\\\|\\))?Volume\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}(?:\\\\|\\|/)?",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Email addresses (including reserved test domains such as .invalid, punycode IDN TLDs, and trailing punctuation/separators)
    private static readonly Regex EmailRegex = new(
        @"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:xn--[A-Za-z0-9-]{2,}|[A-Za-z]{2,})(?![A-Za-z0-9]|\.[A-Za-z0-9])",
        RegexOptions.Compiled);

    // Independent conservative secondary detectors (decoupled from primary scanner/regexes)
    private static readonly Regex IndependentEmailAuditRegex = new(
        @"[^\s@<>""'`|,;()\[\]{}，。；：！？]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:xn--[A-Za-z0-9-]{2,}|[A-Za-z]{2,})",
        RegexOptions.Compiled);

    private static readonly Regex IndependentVolumeOrDeviceAuditRegex = new(
        @"Volume\{[0-9a-fA-F-]{32,}\}|(?:\\\\|\\)(?:[?.]|\?\?)(?:\\\\|\\)|(?:\\\\|\\)Device(?:\\\\|\\)HarddiskVolume",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex IndependentRedactedPlaceholderTailRegex = new(
        @"(?:<已脱敏卷标识>)(?:[A-Za-z0-9_`\u4e00-\u9fff\\/])|(?:<已脱敏路径>|<已脱敏个人路径>|<已脱敏网络路径>)(?:`[A-Za-z0-9_\u4e00-\u9fff]|\\|/)",
        RegexOptions.Compiled);

    private static readonly Regex IndependentBackslashSegmentRegex = new(
        @"(?<left>[^\s""<>|\r\n]+)\\(?<right>[^\s""<>|\r\n]+)",
        RegexOptions.Compiled);

    private static readonly Regex IndependentPersonalDocumentFilenameRegex = new(
        @"(?<![A-Za-z0-9_])[^\s\\/:""<>|\r\n]{1,120}\.(?:pdf|docx?|xlsx?|pptx?|wps|et|dps|rtf|odt|ods|odp|csv|pst|ost|eml|msg|kdbx|key|pem|pfx|p12|jks|heic|jpg|jpeg|png|mp4|mov|avi|mkv|rar|7z|bak|sql|sqlite|db)(?![A-Za-z0-9_])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ExtendedDrivePrefixRegex = new(
        @"^(?:\\\\|\\)(?:[?.]|\?\?)(?:\\\\|\\)(?=[A-Za-z]:(?:\\\\|\\|/))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // C:\Users\<user> (single, forward-slash, or JSON-escaped, optionally preceded by \\?\ or \??\)
    private static readonly Regex UsersPathPrefixRegex = new(
        @"^(?:(?:\\\\|\\)(?:[?.]|\?\?)(?:\\\\|\\))?(?<prefix>[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/))(?<user>[^\\/\r\n""'<>|]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex SystemRootPathRegex = new(
        @"^(?:\\[?.]\\)?[A-Za-z]:\\(?:Windows|Program Files|Program Files \(x86\)|ProgramData)(?:\\|$)",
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

    private enum DetectedPathKind
    {
        DrivePath,
        UncPath,
        VolumeGuidPath,
        DevicePath
    }

    private readonly record struct DetectedPathSpan(int Start, int Length, DetectedPathKind Kind);

    // Note: backtick (`) is a legal NTFS filename character and is handled contextually in ScanPathEnd, not as an unconditional delimiter.
    private static bool IsHardPathDelimiter(char c) =>
        c is '\r' or '\n' or '"' or '<' or '>' or '|' or '\t' or '\0';

    private static bool TryConsumeRedactedPlaceholder(string text, int index, out int afterIndex)
    {
        afterIndex = index;
        if (index + 5 >= text.Length || text[index] != '<') return false;
        if (!text.AsSpan(index).StartsWith("<已脱敏", StringComparison.Ordinal)) return false;
        int close = text.IndexOf('>', index + 4);
        if (close < 0 || close - index > 24) return false;
        afterIndex = close + 1;
        return true;
    }

    private static bool IsWordChar(char c) =>
        (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';

    private static bool IsAsciiLetter(char c) =>
        (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');

    private static bool IsAsciiHex(char c) =>
        (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');

    private static bool IsValidUncHostChar(char c) =>
        !char.IsWhiteSpace(c) && !IsHardPathDelimiter(c) && c is not ('\\' or '/' or '?' or '\'' or ':' or '`' or '，' or '。' or '；' or '！' or '？');

    private static bool TryMatchGuidBraced(string text, int index, out int afterBrace)
    {
        // {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx} = 38 chars
        afterBrace = -1;
        if (index + 38 > text.Length || text[index] != '{' || text[index + 37] != '}') return false;
        for (int k = 1; k <= 36; k++)
        {
            char c = text[index + k];
            if (k is 9 or 14 or 19 or 24)
            {
                if (c != '-') return false;
            }
            else if (!IsAsciiHex(c))
            {
                return false;
            }
        }
        afterBrace = index + 38;
        return true;
    }

    private static bool TryMatchVolumeGuidStart(string text, int index, out int bodyStart, out bool hasTrailingSeparator)
    {
        bodyStart = -1;
        hasTrailingSeparator = false;
        int p = index;

        // Optional prefix: \\\\?\\, \\\\.\\, \\??\\, \\?\, \\.\, \??\, \?\
        if (p + 6 < text.Length &&
            text[p] == '\\' && text[p + 1] == '\\' && text[p + 2] == '\\' && text[p + 3] == '\\' &&
            (text[p + 4] == '?' || text[p + 4] == '.') &&
            text[p + 5] == '\\' && text[p + 6] == '\\' &&
            (index == 0 || text[index - 1] != '\\'))
        {
            p += 7;
        }
        else if (p + 5 < text.Length &&
                 text[p] == '\\' && text[p + 1] == '\\' &&
                 text[p + 2] == '?' && text[p + 3] == '?' &&
                 text[p + 4] == '\\' && text[p + 5] == '\\' &&
                 (index == 0 || text[index - 1] != '\\'))
        {
            p += 6;
        }
        else if (p + 3 < text.Length &&
                 text[p] == '\\' && text[p + 1] == '\\' &&
                 (text[p + 2] == '?' || text[p + 2] == '.') &&
                 text[p + 3] == '\\' &&
                 (index == 0 || text[index - 1] != '\\'))
        {
            p += 4;
        }
        else if (p + 3 < text.Length &&
                 text[p] == '\\' && text[p + 1] == '?' && text[p + 2] == '?' && text[p + 3] == '\\' &&
                 (index == 0 || text[index - 1] != '\\'))
        {
            p += 4;
        }
        else if (p + 2 < text.Length &&
                 text[p] == '\\' && (text[p + 1] == '?' || text[p + 1] == '.') && text[p + 2] == '\\' &&
                 (index == 0 || text[index - 1] != '\\'))
        {
            p += 3;
        }
        else if (index > 0 && IsWordChar(text[index - 1]))
        {
            return false;
        }

        if (p + 6 + 38 > text.Length) return false;
        if (!text.AsSpan(p, 6).Equals("Volume".AsSpan(), StringComparison.OrdinalIgnoreCase)) return false;
        if (!TryMatchGuidBraced(text, p + 6, out int afterBrace)) return false;

        if (afterBrace < text.Length)
        {
            if (text[afterBrace] == '\\')
            {
                hasTrailingSeparator = true;
                bodyStart = (afterBrace + 1 < text.Length && text[afterBrace + 1] == '\\') ? afterBrace + 2 : afterBrace + 1;
                return true;
            }
            if (text[afterBrace] == '/')
            {
                hasTrailingSeparator = true;
                bodyStart = afterBrace + 1;
                return true;
            }
        }

        bodyStart = afterBrace;
        hasTrailingSeparator = false;
        return true;
    }

    private static bool TryMatchDevicePathStart(string text, int index, out int bodyStart)
    {
        bodyStart = -1;
        if (index > 0 && text[index - 1] == '\\') return false;

        // \\\\?\\GLOBALROOT\\... or \\\\.\\GLOBALROOT\\...
        if (index + 19 < text.Length &&
            text[index] == '\\' && text[index + 1] == '\\' && text[index + 2] == '\\' && text[index + 3] == '\\' &&
            (text[index + 4] == '?' || text[index + 4] == '.') &&
            text[index + 5] == '\\' && text[index + 6] == '\\' &&
            text.AsSpan(index + 7).StartsWith("GLOBALROOT\\\\", StringComparison.OrdinalIgnoreCase))
        {
            bodyStart = index + 19;
            return true;
        }

        // \\?\GLOBALROOT\... or \\.\GLOBALROOT\...
        if (index + 15 < text.Length &&
            text[index] == '\\' && text[index + 1] == '\\' &&
            (text[index + 2] == '?' || text[index + 2] == '.') &&
            text[index + 3] == '\\' &&
            text.AsSpan(index + 4).StartsWith("GLOBALROOT\\", StringComparison.OrdinalIgnoreCase))
        {
            bodyStart = index + 15;
            return true;
        }

        // \\Device\\HarddiskVolume... or \Device\HarddiskVolume...
        if (index + 23 < text.Length &&
            text.AsSpan(index).StartsWith("\\\\Device\\\\HarddiskVolume", StringComparison.OrdinalIgnoreCase))
        {
            bodyStart = index + 24;
            return true;
        }
        if (index + 21 < text.Length &&
            text.AsSpan(index).StartsWith("\\Device\\HarddiskVolume", StringComparison.OrdinalIgnoreCase))
        {
            bodyStart = index + 22;
            return true;
        }

        // Generic NT/device namespace prefix (\\?\..., \\.\..., \??\..., \\??\\..., \\\\?\\..., \\\\.\\...)
        // Only reached when NOT Volume{...}, NOT UNC\..., and NOT extended drive (C:\...)
        if (index + 7 < text.Length &&
            text[index] == '\\' && text[index + 1] == '\\' && text[index + 2] == '\\' && text[index + 3] == '\\' &&
            (text[index + 4] == '?' || text[index + 4] == '.') &&
            text[index + 5] == '\\' && text[index + 6] == '\\' &&
            !text.AsSpan(index + 7).StartsWith("UNC\\\\", StringComparison.OrdinalIgnoreCase) &&
            !TryMatchDriveStart(text, index, out _) &&
            !TryMatchVolumeGuidStart(text, index, out _, out _) &&
            !char.IsWhiteSpace(text[index + 7]) && !IsHardPathDelimiter(text[index + 7]))
        {
            bodyStart = index + 7;
            return true;
        }
        if (index + 6 < text.Length &&
            text[index] == '\\' && text[index + 1] == '\\' &&
            text[index + 2] == '?' && text[index + 3] == '?' &&
            text[index + 4] == '\\' && text[index + 5] == '\\' &&
            !text.AsSpan(index + 6).StartsWith("UNC\\\\", StringComparison.OrdinalIgnoreCase) &&
            !TryMatchDriveStart(text, index, out _) &&
            !TryMatchVolumeGuidStart(text, index, out _, out _) &&
            !char.IsWhiteSpace(text[index + 6]) && !IsHardPathDelimiter(text[index + 6]))
        {
            bodyStart = index + 6;
            return true;
        }
        if (index + 4 < text.Length &&
            text[index] == '\\' && text[index + 1] == '\\' &&
            (text[index + 2] == '?' || text[index + 2] == '.') &&
            text[index + 3] == '\\' &&
            !text.AsSpan(index + 4).StartsWith("UNC\\", StringComparison.OrdinalIgnoreCase) &&
            !TryMatchDriveStart(text, index, out _) &&
            !TryMatchVolumeGuidStart(text, index, out _, out _) &&
            !char.IsWhiteSpace(text[index + 4]) && !IsHardPathDelimiter(text[index + 4]))
        {
            bodyStart = index + 4;
            return true;
        }
        if (index + 4 < text.Length &&
            text[index] == '\\' && text[index + 1] == '?' && text[index + 2] == '?' && text[index + 3] == '\\' &&
            !text.AsSpan(index + 4).StartsWith("UNC\\", StringComparison.OrdinalIgnoreCase) &&
            !TryMatchDriveStart(text, index, out _) &&
            !TryMatchVolumeGuidStart(text, index, out _, out _) &&
            !char.IsWhiteSpace(text[index + 4]) && !IsHardPathDelimiter(text[index + 4]))
        {
            bodyStart = index + 4;
            return true;
        }

        return false;
    }

    private static bool TryMatchDriveStart(string text, int index, out int sepEnd)
    {
        sepEnd = -1;
        int p = index;

        // Optional extended-length or NT prefix: \\\\?\\, \\\\.\\, \\??\\, \\?\, \\.\, \??\, \?\
        if (p + 9 < text.Length &&
            text[p] == '\\' && text[p + 1] == '\\' && text[p + 2] == '\\' && text[p + 3] == '\\' &&
            (text[p + 4] == '?' || text[p + 4] == '.') &&
            text[p + 5] == '\\' && text[p + 6] == '\\' &&
            (index == 0 || text[index - 1] != '\\'))
        {
            p += 7;
        }
        else if (p + 8 < text.Length &&
                 text[p] == '\\' && text[p + 1] == '\\' &&
                 text[p + 2] == '?' && text[p + 3] == '?' &&
                 text[p + 4] == '\\' && text[p + 5] == '\\' &&
                 (index == 0 || text[index - 1] != '\\'))
        {
            p += 6;
        }
        else if (p + 6 < text.Length &&
                 text[p] == '\\' && text[p + 1] == '\\' &&
                 (text[p + 2] == '?' || text[p + 2] == '.') &&
                 text[p + 3] == '\\' &&
                 (index == 0 || text[index - 1] != '\\'))
        {
            p += 4;
        }
        else if (p + 6 < text.Length &&
                 text[p] == '\\' && text[p + 1] == '?' && text[p + 2] == '?' && text[p + 3] == '\\' &&
                 (index == 0 || text[index - 1] != '\\'))
        {
            p += 4;
        }
        else if (p + 5 < text.Length &&
                 text[p] == '\\' && (text[p + 1] == '?' || text[p + 1] == '.') && text[p + 2] == '\\' &&
                 (index == 0 || text[index - 1] != '\\'))
        {
            p += 3;
        }
        else if (index > 0 && IsWordChar(text[index - 1]))
        {
            return false;
        }

        if (p + 2 >= text.Length) return false;
        if (!IsAsciiLetter(text[p]) || text[p + 1] != ':') return false;

        if (text[p + 2] == '\\')
        {
            sepEnd = (p + 3 < text.Length && text[p + 3] == '\\') ? p + 4 : p + 3;
            return true;
        }
        if (text[p + 2] == '/')
        {
            sepEnd = p + 3;
            return true;
        }
        return false;
    }

    private static bool TryMatchUncStart(string text, int index, out int shareStart)
    {
        shareStart = -1;

        // 0a. JSON-escaped extended-length UNC: \\\\?\\UNC\\host\\share or \\\\.\\UNC\\host\\share
        if (index + 12 < text.Length &&
            text[index] == '\\' && text[index + 1] == '\\' && text[index + 2] == '\\' && text[index + 3] == '\\' &&
            (text[index + 4] == '?' || text[index + 4] == '.') &&
            text[index + 5] == '\\' && text[index + 6] == '\\' &&
            text.AsSpan(index + 7).StartsWith("UNC\\\\", StringComparison.OrdinalIgnoreCase) &&
            (index == 0 || text[index - 1] != '\\'))
        {
            int p = index + 12;
            int hostStart = p;
            while (p < text.Length && IsValidUncHostChar(text[p])) p++;
            if (p > hostStart && p + 2 < text.Length && text[p] == '\\' && text[p + 1] == '\\' && IsValidUncHostChar(text[p + 2]))
            {
                shareStart = p + 2;
                return true;
            }
        }

        // 0b. Extended-length UNC: \\?\UNC\host\share, \\.\UNC\host\share, or NT \??\UNC\host\share
        if (index + 8 < text.Length &&
            ((text[index] == '\\' && text[index + 1] == '\\' && (text[index + 2] == '?' || text[index + 2] == '.') && text[index + 3] == '\\') ||
             (text[index] == '\\' && text[index + 1] == '?' && text[index + 2] == '?' && text[index + 3] == '\\')) &&
            text.AsSpan(index + 4).StartsWith("UNC\\", StringComparison.OrdinalIgnoreCase) &&
            (index == 0 || text[index - 1] != '\\'))
        {
            int p = index + 8;
            int hostStart = p;
            while (p < text.Length && IsValidUncHostChar(text[p])) p++;
            if (p > hostStart && p + 1 < text.Length && text[p] == '\\' && text[p + 1] != '\\' && IsValidUncHostChar(text[p + 1]))
            {
                shareStart = p + 1;
                return true;
            }
        }

        // 0b2. JSON-escaped NT UNC: \\??\\UNC\\host\\share
        if (index + 11 < text.Length &&
            text[index] == '\\' && text[index + 1] == '\\' &&
            text[index + 2] == '?' && text[index + 3] == '?' &&
            text[index + 4] == '\\' && text[index + 5] == '\\' &&
            text.AsSpan(index + 6).StartsWith("UNC\\\\", StringComparison.OrdinalIgnoreCase) &&
            (index == 0 || text[index - 1] != '\\'))
        {
            int p = index + 11;
            int hostStart = p;
            while (p < text.Length && IsValidUncHostChar(text[p])) p++;
            if (p > hostStart && p + 2 < text.Length && text[p] == '\\' && text[p + 1] == '\\' && IsValidUncHostChar(text[p + 2]))
            {
                shareStart = p + 2;
                return true;
            }
        }

        // 0c. file://host/share UNC URI (excluding file:///C:/... which is handled as a drive path)
        if (index + 9 < text.Length &&
            text.AsSpan(index).StartsWith("file://", StringComparison.OrdinalIgnoreCase) &&
            text[index + 7] != '/' &&
            (index == 0 || !IsWordChar(text[index - 1])))
        {
            int p = index + 7;
            int hostStart = p;
            while (p < text.Length && IsValidUncHostChar(text[p])) p++;
            if (p > hostStart && p + 1 < text.Length && text[p] == '/' && text[p + 1] != '/' && IsValidUncHostChar(text[p + 1]))
            {
                shareStart = p + 1;
                return true;
            }
        }

        // 1. JSON-escaped UNC: \\\\host\\share
        if (index + 6 < text.Length &&
            text[index] == '\\' && text[index + 1] == '\\' && text[index + 2] == '\\' && text[index + 3] == '\\' &&
            (index == 0 || text[index - 1] != '\\'))
        {
            int p = index + 4;
            int hostStart = p;
            while (p < text.Length && IsValidUncHostChar(text[p])) p++;
            if (p > hostStart && p + 2 < text.Length && text[p] == '\\' && text[p + 1] == '\\' && IsValidUncHostChar(text[p + 2]))
            {
                shareStart = p + 2;
                return true;
            }
        }

        // 2. Plain UNC: \\host\share (excluding \\?\Volume or \\\\...)
        if (index + 4 < text.Length &&
            text[index] == '\\' && text[index + 1] == '\\' &&
            text[index + 2] != '\\' && text[index + 2] != '?' &&
            (index == 0 || text[index - 1] != '\\'))
        {
            int p = index + 2;
            int hostStart = p;
            while (p < text.Length && IsValidUncHostChar(text[p])) p++;
            if (p > hostStart && p + 1 < text.Length && text[p] == '\\' && text[p + 1] != '\\' && IsValidUncHostChar(text[p + 1]))
            {
                shareStart = p + 1;
                return true;
            }
        }

        // 3. Forward-slash UNC: //host/share (excluding http://, https://, file://)
        if (index + 4 < text.Length &&
            text[index] == '/' && text[index + 1] == '/' &&
            text[index + 2] != '/' &&
            (index == 0 || (text[index - 1] != ':' && text[index - 1] != '/')))
        {
            int p = index + 2;
            int hostStart = p;
            while (p < text.Length && IsValidUncHostChar(text[p])) p++;
            if (p > hostStart && p + 1 < text.Length && text[p] == '/' && text[p + 1] != '/' && IsValidUncHostChar(text[p + 1]))
            {
                shareStart = p + 1;
                return true;
            }
        }

        return false;
    }

    private static bool StartsAnotherPath(string text, int index) =>
        TryMatchVolumeGuidStart(text, index, out _, out _) ||
        TryMatchDevicePathStart(text, index, out _) ||
        TryMatchUncStart(text, index, out _) ||
        TryMatchDriveStart(text, index, out _);

    private static bool HasLaterPathSeparatorBeforeHardStop(string text, int fromIndex)
    {
        for (int i = fromIndex; i < text.Length; i++)
        {
            char c = text[i];
            if (IsHardPathDelimiter(c)) return false;
            if (StartsAnotherPath(text, i)) return false;
            if (c is '\\' or '/') return true;
        }
        return false;
    }

    private static bool SegmentEndsWithFileExtension(string text, int start, int end)
    {
        int segStart = start;
        for (int k = end - 1; k >= start; k--)
        {
            if (text[k] is '\\' or '/')
            {
                segStart = k + 1;
                break;
            }
        }
        if (end - segStart < 3) return false;
        int dot = -1;
        for (int k = end - 1; k > segStart; k--)
        {
            char c = text[k];
            if (c == '.')
            {
                dot = k;
                break;
            }
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')))
            {
                return false;
            }
        }
        if (dot <= segStart) return false;
        int extLen = end - dot - 1;
        if (extLen is < 2 or > 12) return false;
        for (int k = dot + 1; k < end; k++)
        {
            if (IsAsciiLetter(text[k])) return true;
        }
        return false;
    }

    private static bool LooksLikeFilenameTailAfter(string text, int fromIndex, bool allowSpaces = true)
    {
        if (HasLaterPathSeparatorBeforeHardStop(text, fromIndex)) return true;
        // Detect filename extension (e.g. "，报价.xlsx", "，终稿 TOKEN.pdf", "：重要！客户 TOKEN.xlsx", "；终版 (2).docx")
        int limit = Math.Min(text.Length, fromIndex + 160);
        for (int i = fromIndex; i < limit; i++)
        {
            char c = text[i];
            if (IsHardPathDelimiter(c)) break;
            if (!allowSpaces && char.IsWhiteSpace(c)) break;
            if (StartsAnotherPath(text, i)) break;
            if (c == '@' && i > fromIndex) break;
            if (c == '.' && i > fromIndex && !char.IsWhiteSpace(text[i - 1]))
            {
                int extLen = 0;
                bool hasLetter = false;
                int k = i + 1;
                while (k < text.Length && extLen <= 12)
                {
                    char ec = text[k];
                    if ((ec >= 'A' && ec <= 'Z') || (ec >= 'a' && ec <= 'z'))
                    {
                        extLen++;
                        hasLetter = true;
                        k++;
                    }
                    else if (ec >= '0' && ec <= '9')
                    {
                        extLen++;
                        k++;
                    }
                    else
                    {
                        break;
                    }
                }
                if (hasLetter && extLen is >= 2 and <= 12)
                {
                    // Ensure extension terminates cleanly (not followed by another word char or @domain)
                    if (k >= text.Length || text[k] != '@')
                    {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static bool TryMatchStandaloneEmailAt(string text, int index)
    {
        if (index >= text.Length) return false;
        Match m = EmailRegex.Match(text, index);
        return m.Success && m.Index == index;
    }

    private static bool HasBacktickWrappedFilenameTail(string text, int fromIndex)
    {
        int limit = Math.Min(text.Length, fromIndex + 160);
        int closingTick = -1;
        for (int k = fromIndex; k < limit; k++)
        {
            char ch = text[k];
            if (IsHardPathDelimiter(ch) || StartsAnotherPath(text, k))
            {
                return false;
            }
            if (ch == '`')
            {
                closingTick = k;
                break;
            }
        }
        if (closingTick <= fromIndex) return false;
        // Check if there is a file extension between fromIndex and closingTick
        for (int i = fromIndex; i < closingTick; i++)
        {
            char c = text[i];
            if (c == '@' && i > fromIndex) return false;
            if (c == '.' && i > fromIndex && !char.IsWhiteSpace(text[i - 1]))
            {
                int extLen = 0;
                bool hasLetter = false;
                int k = i + 1;
                while (k < closingTick && extLen <= 12)
                {
                    char ec = text[k];
                    if ((ec >= 'A' && ec <= 'Z') || (ec >= 'a' && ec <= 'z'))
                    {
                        extLen++;
                        hasLetter = true;
                        k++;
                    }
                    else if (ec >= '0' && ec <= '9')
                    {
                        extLen++;
                        k++;
                    }
                    else
                    {
                        break;
                    }
                }
                if (hasLetter && extLen is >= 2 and <= 12 && (k >= closingTick || text[k] != '@'))
                {
                    return true;
                }
            }
        }
        return false;
    }

    private static int ScanPathEnd(string text, int start, int bodyStart)
    {
        bool precededByBacktick = start > 0 && text[start - 1] == '`';
        int i = bodyStart;
        while (i < text.Length)
        {
            char c = text[i];
            if (c == '<' && TryConsumeRedactedPlaceholder(text, i, out int afterPlaceholder))
            {
                // A redacted placeholder after whitespace (e.g. " <已脱敏网络路径>" or " <已脱敏邮箱>") is an independent token, not part of this path.
                if (i > bodyStart && char.IsWhiteSpace(text[i - 1]))
                {
                    break;
                }
                i = afterPlaceholder;
                continue;
            }
            if (IsHardPathDelimiter(c)) break;

            // Contextual backtick handling: legal NTFS character inside filenames/folders, closing delimiter only for Markdown `...`
            if (c == '`' && precededByBacktick && !HasLaterPathSeparatorBeforeHardStop(text, i + 1))
            {
                if (!HasBacktickWrappedFilenameTail(text, i + 1))
                {
                    break;
                }
            }

            // Stop before a second independent drive, UNC, Volume GUID, or device path on the same line
            if (i > bodyStart && StartsAnotherPath(text, i))
            {
                break;
            }

            // Stop before a standalone email address after whitespace when no later path separator follows
            if (i > bodyStart && char.IsWhiteSpace(text[i - 1]) && !HasLaterPathSeparatorBeforeHardStop(text, i) && TryMatchStandaloneEmailAt(text, i))
            {
                break;
            }

            // Stop at CJK sentence punctuation when no further path separator or filename extension follows
            if (c is '。' or '！' or '？' or '；' or '：' or '，')
            {
                bool hasLaterSep = HasLaterPathSeparatorBeforeHardStop(text, i + 1);
                if (!hasLaterSep && !LooksLikeFilenameTailAfter(text, i + 1, allowSpaces: true))
                {
                    break;
                }
            }

            // Stop at an unbalanced closing wrapper bracket/quote when no further path separator or filename extension follows
            if (c is ')' or '）' or ']' or '】' or '”' or '’' or '」' or '》')
            {
                bool hasLaterSep = HasLaterPathSeparatorBeforeHardStop(text, i + 1);
                if (!hasLaterSep && !LooksLikeFilenameTailAfter(text, i + 1, allowSpaces: true))
                {
                    char opener = c switch
                    {
                        ')' => '(',
                        '）' => '（',
                        ']' => '[',
                        '】' => '【',
                        '”' => '“',
                        '’' => '‘',
                        '」' => '「',
                        _ => '《'
                    };
                    int openCount = 0, closeCount = 0;
                    for (int k = start; k < i; k++)
                    {
                        if (text[k] == opener) openCount++;
                        else if (text[k] == c) closeCount++;
                    }
                    if (closeCount >= openCount)
                    {
                        break;
                    }
                }
            }

            i++;
        }

        return TrimTrailingWrapperPunctuation(text, start, i);
    }

    private static int TrimTrailingWrapperPunctuation(string text, int start, int end)
    {
        bool precededBySingleQuote = start > 0 && text[start - 1] == '\'';
        bool precededByBacktick = start > 0 && text[start - 1] == '`';
        while (end > start)
        {
            char last = text[end - 1];
            if (char.IsWhiteSpace(last) || last is '。' or '！' or '？' or '；' or '：' or '，')
            {
                end--;
                continue;
            }

            if (last is ')' or '）' or ']' or '】' or '”' or '’' or '」' or '》')
            {
                char opener = last switch
                {
                    ')' => '(',
                    '）' => '（',
                    ']' => '[',
                    '】' => '【',
                    '”' => '“',
                    '’' => '‘',
                    '」' => '「',
                    _ => '《'
                };
                int open = 0, close = 0;
                for (int k = start; k < end; k++) { if (text[k] == opener) open++; else if (text[k] == last) close++; }
                if (close > open) { end--; continue; }
            }
            else if (last == '\'')
            {
                int quotes = 0;
                for (int k = start; k < end; k++) { if (text[k] == '\'') quotes++; }
                if (precededBySingleQuote || (quotes % 2 == 1)) { end--; continue; }
            }
            else if (last == '`' && precededByBacktick)
            {
                end--;
                continue;
            }
            else if (last is '.' or ',' or ';')
            {
                end--;
                continue;
            }

            break;
        }
        return end;
    }

    private static List<DetectedPathSpan> FindPathSpans(string text)
    {
        var spans = new List<DetectedPathSpan>();
        int i = 0;
        while (i < text.Length)
        {
            if (TryMatchVolumeGuidStart(text, i, out int volBodyStart, out bool hasTrailingSep))
            {
                int end = hasTrailingSep ? ScanPathEnd(text, i, volBodyStart) : volBodyStart;
                if (end < volBodyStart) end = volBodyStart;
                spans.Add(new DetectedPathSpan(i, end - i, DetectedPathKind.VolumeGuidPath));
                i = end;
                continue;
            }
            if (TryMatchDevicePathStart(text, i, out int devBodyStart))
            {
                int end = ScanPathEnd(text, i, devBodyStart);
                if (end > i + 6)
                {
                    spans.Add(new DetectedPathSpan(i, end - i, DetectedPathKind.DevicePath));
                    i = end;
                    continue;
                }
            }
            if (TryMatchUncStart(text, i, out int shareStart))
            {
                int end = ScanPathEnd(text, i, shareStart);
                if (end > shareStart)
                {
                    spans.Add(new DetectedPathSpan(i, end - i, DetectedPathKind.UncPath));
                    i = end;
                    continue;
                }
            }
            else if (TryMatchDriveStart(text, i, out int sepEnd))
            {
                // Preserve bare drive root followed by normal diagnostic prose (e.g. "磁盘 C:\ 空间不足") when no path separator or filename tail follows
                bool bareDriveFollowedByProse = sepEnd < text.Length &&
                    char.IsWhiteSpace(text[sepEnd]) &&
                    !HasLaterPathSeparatorBeforeHardStop(text, sepEnd) &&
                    !LooksLikeFilenameTailAfter(text, sepEnd, allowSpaces: true);
                int end = bareDriveFollowedByProse ? sepEnd : ScanPathEnd(text, i, sepEnd);
                if (end > i + 2)
                {
                    spans.Add(new DetectedPathSpan(i, end - i, DetectedPathKind.DrivePath));
                    i = end;
                    continue;
                }
            }
            i++;
        }
        return spans;
    }

    private static readonly Regex RedactedUsersPathRegex = new(
        @"^[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)" + Regex.Escape(RedactedUserPlaceholder) + @"(?:(?:\\\\|\\|/)" + Regex.Escape(RedactedPersonalPathPlaceholder) + @")?$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static string RedactDetectedDrivePath(string rawPath)
    {
        string strippedExtended = ExtendedDrivePrefixRegex.Replace(rawPath, string.Empty);
        bool hadExtendedPrefix = !string.Equals(strippedExtended, rawPath, StringComparison.Ordinal);

        if (rawPath.Contains("<已脱敏", StringComparison.Ordinal))
        {
            // Already fully redacted C:\Users\<已脱敏用户>[\<已脱敏个人路径>] (idempotent)
            if (!hadExtendedPrefix && RedactedUsersPathRegex.IsMatch(rawPath))
            {
                return rawPath;
            }

            // If it starts with C:\Users\<已脱敏用户>\ followed by unredacted subpath, redact the subpath
            string withRedactedTail = Regex.Replace(
                strippedExtended,
                $@"^([A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/){Regex.Escape(RedactedUserPlaceholder)}(?:\\\\|\\|/))(.+)$",
                $"$1{RedactedPersonalPathPlaceholder}",
                RegexOptions.IgnoreCase);
            if (!string.Equals(withRedactedTail, strippedExtended, StringComparison.Ordinal))
            {
                return withRedactedTail;
            }

            // Public/Default personal folder already redacted or still containing unredacted subpath (never exempt traversal)
            Match publicMatch = UsersPathPrefixRegex.Match(strippedExtended);
            if (publicMatch.Success && !strippedExtended.Contains("..", StringComparison.Ordinal))
            {
                string pubUser = publicMatch.Groups["user"].Value;
                if (pubUser.Equals("Public", StringComparison.OrdinalIgnoreCase) ||
                    pubUser.Equals("Default", StringComparison.OrdinalIgnoreCase))
                {
                    return RedactPersonalFolderSubpaths(strippedExtended);
                }
            }

            string normPartial = strippedExtended.Replace("\\\\", "\\", StringComparison.Ordinal).Replace('/', '\\');
            if (!hadExtendedPrefix && IsSystemInstallOrOsPath(normPartial))
            {
                return rawPath;
            }

            return RedactedPathPlaceholder;
        }

        string normalized = strippedExtended.Replace("\\\\", "\\", StringComparison.Ordinal).Replace('/', '\\');
        if (normalized.Length <= 3)
        {
            // Bare drive root like C:\ or D:\ (strip \\?\ if extended)
            return hadExtendedPrefix ? RedactedPathPlaceholder : rawPath;
        }

        // Check C:\Users\<user>...
        Match userMatch = UsersPathPrefixRegex.Match(strippedExtended);
        if (userMatch.Success)
        {
            string user = userMatch.Groups["user"].Value;
            if ((user.Equals("Public", StringComparison.OrdinalIgnoreCase) ||
                 user.Equals("Default", StringComparison.OrdinalIgnoreCase) ||
                 user.Equals(RedactedUserPlaceholder, StringComparison.Ordinal)) &&
                !normalized.Contains("..", StringComparison.Ordinal))
            {
                // Still redact personal folder subpaths under Public/Default if any
                return RedactPersonalFolderSubpaths(strippedExtended);
            }

            string prefix = userMatch.Groups["prefix"].Value;
            bool hasTrailing = strippedExtended.Length > userMatch.Length;
            string sep = prefix.Contains("\\\\", StringComparison.Ordinal) ? "\\\\" : (prefix.Contains('/') ? "/" : "\\");
            return hasTrailing
                ? $"{prefix}{RedactedUserPlaceholder}{sep}{RedactedPersonalPathPlaceholder}"
                : $"{prefix}{RedactedUserPlaceholder}";
        }

        if (!hadExtendedPrefix && IsSystemInstallOrOsPath(normalized))
        {
            return rawPath;
        }

        return RedactedPathPlaceholder;
    }

    private readonly record struct PersonalSubpathSpan(int TailStart, int TailEnd);

    private static bool IsCjkFolderName(string folder) =>
        folder.Length > 0 && folder[0] > 127;

    private static List<PersonalSubpathSpan> FindUnredactedPersonalFolderSubpaths(string text)
    {
        var spans = new List<PersonalSubpathSpan>();
        if (string.IsNullOrEmpty(text)) return spans;

        int i = 0;
        while (i < text.Length)
        {
            bool matchedHere = false;
            foreach (string folder in PersonalFolderNames)
            {
                if (i + folder.Length >= text.Length) continue;
                if (!text.AsSpan(i, folder.Length).Equals(folder.AsSpan(), StringComparison.OrdinalIgnoreCase)) continue;

                // Left boundary check
                bool hasLeadingSep = i > 0 && text[i - 1] is '\\' or '/';
                if (!hasLeadingSep && i > 0)
                {
                    char prev = text[i - 1];
                    if (IsCjkFolderName(folder))
                    {
                        if (!char.IsWhiteSpace(prev) && prev is not ('(' or '（' or '[' or '【' or '"' or '\'' or '：' or ':' or '，' or ',' or '；' or ';'))
                        {
                            continue;
                        }
                    }
                    else if (IsWordChar(prev))
                    {
                        continue;
                    }
                }

                // Separator check immediately after folder name
                int afterFolder = i + folder.Length;
                int sepEnd = -1;
                bool isForwardSlash = false;
                if (text[afterFolder] == '\\')
                {
                    sepEnd = (afterFolder + 1 < text.Length && text[afterFolder + 1] == '\\') ? afterFolder + 2 : afterFolder + 1;
                }
                else if (text[afterFolder] == '/')
                {
                    sepEnd = afterFolder + 1;
                    isForwardSlash = true;
                }
                else
                {
                    continue;
                }

                if (sepEnd >= text.Length || IsHardPathDelimiter(text[sepEnd]) || char.IsWhiteSpace(text[sepEnd]))
                {
                    continue;
                }

                // Avoid false positives on Chinese prose slashes like "文档/图片保护" unless preceded by slash or followed by another slash/extension
                if (isForwardSlash && IsCjkFolderName(folder) && !hasLeadingSep && !LooksLikeFilenameTailAfter(text, sepEnd))
                {
                    continue;
                }

                int end = ScanPathEnd(text, i, sepEnd);
                if (end <= sepEnd) continue;

                string tail = text.Substring(sepEnd, end - sepEnd);
                if (!tail.Equals(RedactedPersonalPathPlaceholder, StringComparison.Ordinal))
                {
                    spans.Add(new PersonalSubpathSpan(sepEnd, end));
                }

                i = end;
                matchedHere = true;
                break;
            }

            if (!matchedHere) i++;
        }

        return spans;
    }

    private static string RedactPersonalFolderSubpaths(string text)
    {
        List<PersonalSubpathSpan> spans = FindUnredactedPersonalFolderSubpaths(text);
        if (spans.Count == 0) return text;

        var sb = new System.Text.StringBuilder(text.Length);
        int cursor = 0;
        foreach (PersonalSubpathSpan span in spans)
        {
            if (span.TailStart > cursor)
            {
                sb.Append(text, cursor, span.TailStart - cursor);
            }
            sb.Append(RedactedPersonalPathPlaceholder);
            cursor = span.TailEnd;
        }
        if (cursor < text.Length)
        {
            sb.Append(text, cursor, text.Length - cursor);
        }
        return sb.ToString();
    }

    private static bool HasUnredactedPersonalFolderSubpath(string normalizedPath)
    {
        foreach (string folder in PersonalFolderNames)
        {
            string marker = $"\\{folder}\\";
            int idx = normalizedPath.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (idx >= 0)
            {
                string tail = normalizedPath[(idx + marker.Length)..];
                if (!string.IsNullOrWhiteSpace(tail) &&
                    !tail.Equals(RedactedPersonalPathPlaceholder, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }
        return false;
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
                string forward = unescaped.Replace('\\', '/');

                foreach (string variant in new[] { escaped, unescaped, forward }.Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    if (variant.Length < 4) continue;
                    int searchFrom = 0;
                    while (searchFrom < result.Length)
                    {
                        int hit = result.IndexOf(variant, searchFrom, StringComparison.OrdinalIgnoreCase);
                        if (hit < 0) break;
                        int end = ScanPathEnd(result, hit, hit + variant.Length);
                        result = result[..hit] + RedactedPersonalPathPlaceholder + result[end..];
                        searchFrom = hit + RedactedPersonalPathPlaceholder.Length;
                    }
                }
            }
        }

        // 2. Deterministic scanner for Volume GUID paths, device paths, UNC paths, and drive paths (full root + subdirectories + filename)
        List<DetectedPathSpan> spans = FindPathSpans(result);
        if (spans.Count > 0)
        {
            var sb = new System.Text.StringBuilder(result.Length);
            int cursor = 0;
            foreach (DetectedPathSpan span in spans)
            {
                if (span.Start > cursor)
                {
                    sb.Append(result, cursor, span.Start - cursor);
                }

                string raw = result.Substring(span.Start, span.Length);
                string replacement = span.Kind switch
                {
                    DetectedPathKind.VolumeGuidPath => RedactedVolumeGuidPlaceholder,
                    DetectedPathKind.DevicePath => RedactedPathPlaceholder,
                    DetectedPathKind.UncPath => RedactedNetworkPathPlaceholder,
                    _ => RedactDetectedDrivePath(raw)
                };
                sb.Append(replacement);
                cursor = span.Start + span.Length;
            }
            if (cursor < result.Length)
            {
                sb.Append(result, cursor, result.Length - cursor);
            }
            result = sb.ToString();
        }

        // 2b. Safety sweep for any standalone Volume GUID fragments not followed by a path
        result = VolumeGuidRegex.Replace(result, RedactedVolumeGuidPlaceholder);

        // 3. Personal folder fragments even if partial/relative
        result = RedactPersonalFolderSubpaths(result);

        // 4. Email addresses
        result = EmailRegex.Replace(result, RedactedEmailPlaceholder);

        // 5. Current OS username & machine name (avoiding short or generic system tokens)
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
        return SystemRootPathRegex.IsMatch(normalized) &&
               !normalized.Contains("..", StringComparison.Ordinal) &&
               !normalized.Contains(@"\Users\", StringComparison.OrdinalIgnoreCase);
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

        // Check Volume GUIDs
        if (VolumeGuidRegex.IsMatch(text))
        {
            violations.Add("UNREDACTED_VOLUME_GUID");
        }

        // Check paths using deterministic scanner
        bool foundUserPath = false;
        bool foundUnc = false;
        bool foundNonSystemPath = false;
        bool foundDevicePath = false;
        foreach (DetectedPathSpan span in FindPathSpans(text))
        {
            string raw = text.Substring(span.Start, span.Length);
            if (span.Kind == DetectedPathKind.VolumeGuidPath)
            {
                if (!violations.Contains("UNREDACTED_VOLUME_GUID", StringComparer.Ordinal))
                {
                    violations.Add("UNREDACTED_VOLUME_GUID");
                }
                continue;
            }
            if (span.Kind == DetectedPathKind.DevicePath)
            {
                if (!foundDevicePath)
                {
                    violations.Add("UNREDACTED_DEVICE_PATH");
                    foundDevicePath = true;
                }
                continue;
            }
            if (span.Kind == DetectedPathKind.UncPath)
            {
                if (!foundUnc)
                {
                    violations.Add("UNREDACTED_UNC_PATH");
                    foundUnc = true;
                }
                continue;
            }

            string normalized = raw.Replace("\\\\", "\\", StringComparison.Ordinal).Replace('/', '\\');
            if (normalized.Length <= 3)
            {
                continue;
            }

            if (raw.Contains("<已脱敏", StringComparison.Ordinal))
            {
                // Already fully redacted C:\Users\<已脱敏用户>[\<已脱敏个人路径>]
                if (RedactedUsersPathRegex.IsMatch(raw))
                {
                    continue;
                }
                if (Regex.IsMatch(raw, $@"^[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/){Regex.Escape(RedactedUserPlaceholder)}(?:\\\\|\\|/).+", RegexOptions.IgnoreCase))
                {
                    if (!foundUserPath)
                    {
                        violations.Add("UNREDACTED_USER_PATH");
                        foundUserPath = true;
                    }
                    continue;
                }
                // Fall through so Public/Default, System, or arbitrary non-system paths (like D:\Secret\<已脱敏路径>) are strictly checked below!
            }

            Match um = UsersPathPrefixRegex.Match(raw);
            if (um.Success)
            {
                string user = um.Groups["user"].Value;
                if ((user.Equals("Public", StringComparison.OrdinalIgnoreCase) ||
                     user.Equals("Default", StringComparison.OrdinalIgnoreCase)) &&
                    !normalized.Contains("..", StringComparison.Ordinal))
                {
                    if (HasUnredactedPersonalFolderSubpath(normalized) && !foundUserPath)
                    {
                        violations.Add("UNREDACTED_USER_PATH");
                        foundUserPath = true;
                    }
                    continue;
                }

                if (!user.Contains("已脱敏", StringComparison.Ordinal) || normalized.Contains("..", StringComparison.Ordinal))
                {
                    if (!foundUserPath)
                    {
                        violations.Add("UNREDACTED_USER_PATH");
                        foundUserPath = true;
                    }
                }
                continue;
            }

            if (!IsSystemInstallOrOsPath(normalized))
            {
                if (!foundNonSystemPath)
                {
                    violations.Add("UNREDACTED_NON_SYSTEM_PATH");
                    foundNonSystemPath = true;
                }
            }
        }

        // Check unredacted relative/standalone personal folder subpaths (e.g. Desktop\secret.docx, 桌面\报价.xlsx)
        if (!foundUserPath && FindUnredactedPersonalFolderSubpaths(text).Count > 0)
        {
            violations.Add("UNREDACTED_USER_PATH");
            foundUserPath = true;
        }

        // Check unredacted email addresses
        if (EmailRegex.IsMatch(text))
        {
            violations.Add("UNREDACTED_EMAIL_ADDRESS");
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

        // Independent secondary audit (decoupled from primary scanner/regex rules)
        foreach (string sec in FindIndependentResidualPrivacyRisks(text, includeStrictFilenameCheck: true))
        {
            if (!violations.Contains(sec, StringComparer.Ordinal))
            {
                violations.Add(sec);
            }
        }

        return violations;
    }

    /// <summary>
    /// Independent defense-in-depth secondary privacy audit that does NOT reuse FindPathSpans, EmailRegex, or VolumeGuidRegex.
    /// Catches residual leaks such as glued placeholder tails, dangling backslash path segments, extended/device prefixes,
    /// sentence-final emails, and unredacted personal document filenames.
    /// </summary>
    public static IReadOnlyList<string> FindIndependentResidualPrivacyRisks(
        string text,
        bool includeStrictFilenameCheck = true)
    {
        var risks = new List<string>();
        if (string.IsNullOrEmpty(text))
        {
            return risks;
        }

        // If input is a JSON document or JSONL stream, inspect decoded string values so JSON escapes (\n, \", \\) are normalized cleanly.
        string trimmed = text.Trim();
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            if (TryAuditJsonStringsIndependently(trimmed, includeStrictFilenameCheck, risks))
            {
                return risks;
            }
        }

        AuditPlainTextIndependently(text, includeStrictFilenameCheck, risks);
        return risks;
    }

    private static bool TryAuditJsonStringsIndependently(string trimmedJson, bool includeStrictFilenameCheck, List<string> risks)
    {
        // Try single JSON document first
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmedJson);
            WalkJsonStringsForIndependentAudit(doc.RootElement, includeStrictFilenameCheck, risks);
            return true;
        }
        catch (JsonException)
        {
            // Try JSONL (newline-delimited JSON objects)
            string[] lines = trimmedJson.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (lines.Length <= 1) return false;
            try
            {
                foreach (string line in lines)
                {
                    using JsonDocument doc = JsonDocument.Parse(line);
                    WalkJsonStringsForIndependentAudit(doc.RootElement, includeStrictFilenameCheck, risks);
                }
                return true;
            }
            catch (JsonException)
            {
                return false;
            }
        }
    }

    private static void WalkJsonStringsForIndependentAudit(JsonElement element, bool includeStrictFilenameCheck, List<string> risks)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                string? s = element.GetString();
                if (!string.IsNullOrEmpty(s))
                {
                    AuditPlainTextIndependently(s, includeStrictFilenameCheck, risks);
                }
                break;
            case JsonValueKind.Object:
                foreach (JsonProperty p in element.EnumerateObject())
                {
                    WalkJsonStringsForIndependentAudit(p.Value, includeStrictFilenameCheck, risks);
                }
                break;
            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray())
                {
                    WalkJsonStringsForIndependentAudit(item, includeStrictFilenameCheck, risks);
                }
                break;
        }
    }

    private static void AddRiskOnce(List<string> risks, string code)
    {
        if (!risks.Contains(code, StringComparer.Ordinal))
        {
            risks.Add(code);
        }
    }

    private static void AuditPlainTextIndependently(string text, bool includeStrictFilenameCheck, List<string> risks)
    {
        // 1. Independent email pattern (no fragile trailing period lookahead)
        if (IndependentEmailAuditRegex.IsMatch(text))
        {
            AddRiskOnce(risks, "SECONDARY_RESIDUAL_EMAIL");
        }

        // 2. Independent Volume GUID or extended/device prefix check
        if (IndependentVolumeOrDeviceAuditRegex.IsMatch(text))
        {
            AddRiskOnce(risks, "SECONDARY_RESIDUAL_VOLUME_OR_DEVICE");
        }

        // 3. Glued tail directly after a redacted placeholder (e.g. <已脱敏卷标识>Archive\secret.pdf or <已脱敏路径>`2\secret.docx)
        if (IndependentRedactedPlaceholderTailRegex.IsMatch(text))
        {
            AddRiskOnce(risks, "SECONDARY_RESIDUAL_PLACEHOLDER_TAIL");
        }

        // 4. Independent dangling backslash path segment check (catches partial leaks like Archive\TOKEN.pdf or `2\TOKEN.docx)
        string backslashAuditText = Regex.Replace(
            text,
            $@"[A-Za-z]:\\Users\\{Regex.Escape(RedactedUserPlaceholder)}(?:\\{Regex.Escape(RedactedPersonalPathPlaceholder)})?",
            "<SAFE_USER>",
            RegexOptions.IgnoreCase);
        backslashAuditText = Regex.Replace(
            backslashAuditText,
            $@"{Regex.Escape(RedactedAuditDirPlaceholder)}\\audit_[A-Za-z0-9._-]+",
            "<SAFE_AUDIT>",
            RegexOptions.IgnoreCase);
        backslashAuditText = Regex.Replace(
            backslashAuditText,
            @"(?<![A-Za-z0-9_])tools\\SpaceSniffer\.exe(?![A-Za-z0-9_])",
            "<SAFE_TOOL>",
            RegexOptions.IgnoreCase);
        backslashAuditText = StripSafeOsAndPublicPathsForAudit(backslashAuditText);

        foreach (Match m in IndependentBackslashSegmentRegex.Matches(backslashAuditText))
        {
            string right = m.Groups["right"].Value;
            if (right.StartsWith('|')) continue;

            AddRiskOnce(risks, "SECONDARY_RESIDUAL_PATH_FRAGMENT");
            break;
        }

        // 5. Independent personal document / archive filename check in free text
        if (includeStrictFilenameCheck)
        {
            foreach (Match fm in IndependentPersonalDocumentFilenameRegex.Matches(text))
            {
                string val = fm.Value;
                if (val.StartsWith("SpaceMaster-Acceptance-", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                AddRiskOnce(risks, "SECONDARY_RESIDUAL_PERSONAL_FILENAME");
                break;
            }
        }
    }

    private static readonly Regex SafeOsOrPublicRootRegex = new(
        @"(?<![A-Za-z0-9_])[A-Za-z]:\\(?:Windows|Program Files \(x86\)|Program Files|ProgramData|Users\\(?:Public|Default))(?=$|\\|[\s""<>|:，。；！？\r\n])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly HashSet<string> AuditProseJoinWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "and", "or", "with", "to", "from", "in", "at", "for", "of", "the", "vs", "plus"
    };

    private static string StripSafeOsAndPublicPathsForAudit(string text)
    {
        if (string.IsNullOrEmpty(text)) return text;
        var sb = new System.Text.StringBuilder(text.Length);
        int cursor = 0;

        foreach (Match rootMatch in SafeOsOrPublicRootRegex.Matches(text))
        {
            if (rootMatch.Index < cursor) continue;
            int start = rootMatch.Index;
            int end = start + rootMatch.Length;
            bool isPublicOrDefault = rootMatch.Value.Contains(@"\Users\", StringComparison.OrdinalIgnoreCase);

            // Walk subsequent path segments conservatively: NEVER cross CJK characters, prose conjunctions,
            // another drive/UNC root, or whitespace after a segment that already ends with a file extension.
            int i = end;
            while (i < text.Length && text[i] == '\\')
            {
                int segStart = i + 1;
                if (segStart >= text.Length) break;
                int segEnd = segStart;
                while (segEnd < text.Length)
                {
                    char c = text[segEnd];
                    if (c is '\\' or '\r' or '\n' or '"' or '<' or '>' or '|' or ':' or '，' or '。' or '；' or '！' or '？' or '\t')
                    {
                        break;
                    }
                    if (c > 127)
                    {
                        // Do not cross CJK/non-ASCII prose inside safe OS path whitelist
                        break;
                    }
                    if (c == ' ')
                    {
                        // Never allow spaces after a segment that already ends with a file extension (e.g. tool.exe and Archive\secret.txt)
                        if (SegmentEndsWithFileExtension(text, segStart, segEnd))
                        {
                            break;
                        }
                        // Peek next word after space
                        int nextWordStart = segEnd + 1;
                        while (nextWordStart < text.Length && text[nextWordStart] == ' ') nextWordStart++;
                        if (nextWordStart >= text.Length || text[nextWordStart] > 127 || text[nextWordStart] is '+' or '&' or ',')
                        {
                            break;
                        }
                        if (StartsAnotherPath(text, nextWordStart))
                        {
                            break;
                        }
                        int nextWordEnd = nextWordStart;
                        while (nextWordEnd < text.Length && !char.IsWhiteSpace(text[nextWordEnd]) && text[nextWordEnd] != '\\')
                        {
                            nextWordEnd++;
                        }
                        string nextWord = text.Substring(nextWordStart, nextWordEnd - nextWordStart);
                        if (AuditProseJoinWords.Contains(nextWord))
                        {
                            break;
                        }
                        // Stop if next whitespace-delimited token itself contains a backslash (it's a separate relative path like "Archive\secret.txt")
                        if (nextWordEnd < text.Length && text[nextWordEnd] == '\\' && segEnd == segStart)
                        {
                            break;
                        }
                        // Only continue across space within a directory name if the token doesn't introduce a separate prose-then-path fragment
                        int afterNext = nextWordEnd;
                        while (afterNext < text.Length && text[afterNext] == ' ') afterNext++;
                        if (nextWordEnd < text.Length && text[nextWordEnd] != '\\' && afterNext < text.Length && text[afterNext] > 127)
                        {
                            break;
                        }
                    }
                    segEnd++;
                }

                // Trim trailing spaces on this segment
                while (segEnd > segStart && text[segEnd - 1] == ' ') segEnd--;
                if (segEnd == segStart) break;

                end = segEnd;
                i = segEnd;
            }

            string candidate = text.Substring(start, end - start);
            bool safe = !candidate.Contains("..", StringComparison.Ordinal) &&
                        (isPublicOrDefault
                            ? !HasUnredactedPersonalFolderSubpath(candidate)
                            : !candidate.Contains(@"\Users\", StringComparison.OrdinalIgnoreCase));
            if (safe)
            {
                if (start > cursor) sb.Append(text, cursor, start - cursor);
                sb.Append(isPublicOrDefault ? "<SAFE_PUBLIC>" : "<SAFE_OS>");
                cursor = end;
            }
        }

        if (cursor < text.Length)
        {
            sb.Append(text, cursor, text.Length - cursor);
        }
        return sb.ToString();
    }
}
