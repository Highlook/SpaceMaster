using System.Diagnostics;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Execution;

public sealed class SpecialCleanupHandlers
{
    private readonly ICommandRunner _commandRunner;
    private readonly Func<string, string, bool> _shellLauncher;
    private readonly TimeSpan _servicePollDelay;
    private readonly bool _enforceReadOnlyDiagnosticMode;

    public SpecialCleanupHandlers(
        ICommandRunner? commandRunner = null,
        Func<string, string, bool>? shellLauncher = null,
        TimeSpan? servicePollDelay = null,
        bool enforceReadOnlyDiagnosticMode = false)
    {
        _commandRunner = commandRunner ?? new ProcessCommandRunner();
        _shellLauncher = shellLauncher ?? DefaultShellLaunch;
        _servicePollDelay = servicePollDelay ?? TimeSpan.FromMilliseconds(200);
        _enforceReadOnlyDiagnosticMode = enforceReadOnlyDiagnosticMode;
    }

    public bool IsReadOnlyDiagnosticMode =>
        ProductBuildPolicy.IsReadOnlyDiagnosticBuild || _enforceReadOnlyDiagnosticMode;

    public async Task<CleanupExecutionItemResult> ExecuteAsync(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes,
        CancellationToken cancellationToken,
        Func<CancellationToken, Task<CleanupExecutionItemResult>>? executeFrozenManifest = null)
    {
        ArgumentNullException.ThrowIfNull(item);

        // G0 defense-in-depth: block ALL system maintenance handlers at component entry in read-only builds
        if (IsReadOnlyDiagnosticMode)
        {
            return new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                beforeBytes, beforeBytes, 0L, 0, 0,
                "BlockedReadOnlyDiagnosticBuild",
                "当前版本为只读诊断候选版，底层维护组件已硬性阻断该操作（零命令、零外部启动、零数据更改）。");
        }
        return item.SpecialHandler switch
        {
            SpecialHandlerKind.WindowsUpdateDownload => await ExecuteWindowsUpdateDownloadAsync(item, request, beforeBytes, executeFrozenManifest, cancellationToken).ConfigureAwait(false),
            SpecialHandlerKind.DeliveryOptimization => await ExecuteDeliveryOptimizationAsync(item, request, beforeBytes, cancellationToken).ConfigureAwait(false),
            SpecialHandlerKind.VssShadowStorage => await ExecuteVssShadowStorageAsync(item, request, beforeBytes, cancellationToken).ConfigureAwait(false),
            SpecialHandlerKind.WindowsOld => ExecuteWindowsOldGuidance(item, request, beforeBytes),
            SpecialHandlerKind.RecycleBin => await ExecuteDriveRecycleBinAsync(item, request, beforeBytes, cancellationToken).ConfigureAwait(false),
            SpecialHandlerKind.DismComponentStore => await ExecuteDismStartComponentCleanupAsync(item, request, beforeBytes, cancellationToken).ConfigureAwait(false),
            _ => new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                beforeBytes, beforeBytes, 0L, 0, 0, "Skipped", $"Unsupported special handler '{item.SpecialHandler}'.")
        };
    }

    private enum ServiceQueryState
    {
        Stopped,
        Running,
        StopPending,
        StartPending,
        Unknown
    }

    private enum ServiceStopOutcome
    {
        NotNeeded,
        RefusedByOs,
        StopAcceptedOrUncertain,
        ConfirmedStopped
    }

    private enum ServiceStateOrigin
    {
        InitiallyStopped,
        ExternalTransitionToStopped,
        StoppedByUs,
        Unknown
    }

    private static ServiceQueryState ParseServiceState(string output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return ServiceQueryState.Unknown;
        }

        var matchedStates = new HashSet<ServiceQueryState>();
        bool sawUnsupportedState = false;
        string[] lines = output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        foreach (string line in lines)
        {
            if (line.Contains("STOP_PENDING", StringComparison.OrdinalIgnoreCase))
                matchedStates.Add(ServiceQueryState.StopPending);
            else if (line.Contains("START_PENDING", StringComparison.OrdinalIgnoreCase))
                matchedStates.Add(ServiceQueryState.StartPending);
            else if (line.Contains("PAUSE_PENDING", StringComparison.OrdinalIgnoreCase) ||
                     line.Contains("CONTINUE_PENDING", StringComparison.OrdinalIgnoreCase) ||
                     System.Text.RegularExpressions.Regex.IsMatch(line, @"\bPAUSED\b", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                sawUnsupportedState = true;
            else if (System.Text.RegularExpressions.Regex.IsMatch(line, @"\bSTOPPED\b", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                matchedStates.Add(ServiceQueryState.Stopped);
            else if (System.Text.RegularExpressions.Regex.IsMatch(line, @"\bRUNNING\b", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                matchedStates.Add(ServiceQueryState.Running);
        }

        // Fail closed on missing, unsupported, or conflicting state lines (e.g. both RUNNING and STOPPED)!
        if (sawUnsupportedState || matchedStates.Count != 1)
        {
            return ServiceQueryState.Unknown;
        }

        return matchedStates.First();
    }

    private async Task<CleanupExecutionItemResult> ExecuteWindowsUpdateDownloadAsync(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes,
        Func<CancellationToken, Task<CleanupExecutionItemResult>>? executeFrozenManifest,
        CancellationToken cancellationToken)
    {
        // Fail closed if no frozen manifest callback is provided (never re-enumerate & delete!)
        if (executeFrozenManifest == null)
        {
            return new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                beforeBytes, beforeBytes, 0L, 0, 1,
                "BlockedNoFrozenPlan", "更新缓存清理必须基于已冻结的逐文件清单执行，已拒绝重新遍历目录。");
        }

        string scExe = ResolveSystemExe(request.Environment, "sc.exe");

        // 1. Query wuauserv strictly — fail closed on timeout, non-zero exit, or unknown state
        CommandExecutionResult queryRes = await _commandRunner.RunAsync(
            scExe,
            "query wuauserv",
            TimeSpan.FromSeconds(15),
            cancellationToken).ConfigureAwait(false);

        if (queryRes.TimedOut)
        {
            return new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                beforeBytes, beforeBytes, 0L, 0, 1,
                "FailedServiceQueryTimeout", "查询 wuauserv 服务状态超时，已中止更新缓存清理（未删除任何文件）。");
        }

        if (queryRes.ExitCode != 0)
        {
            return new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                beforeBytes, beforeBytes, 0L, 0, 1,
                "FailedServiceQuery",
                $"无法确认 wuauserv 服务状态 (exit={queryRes.ExitCode}): {FirstLine(queryRes.StandardError, queryRes.StandardOutput)}。已中止更新缓存清理。");
        }

        ServiceQueryState initialState = ParseServiceState(queryRes.StandardOutput);
        if (initialState == ServiceQueryState.Unknown)
        {
            return new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                beforeBytes, beforeBytes, 0L, 0, 1,
                "FailedServiceStateUnknown",
                $"无法识别 wuauserv 服务状态（输出: {FirstLine(queryRes.StandardOutput, queryRes.StandardError)}），已中止更新缓存清理。");
        }

        ServiceStopOutcome stopOutcome = ServiceStopOutcome.NotNeeded;
        ServiceStateOrigin stateOrigin = ServiceStateOrigin.Unknown;
        bool confirmedStoppedForDeletion = false;
        bool needUsToStop = initialState == ServiceQueryState.Running;
        bool stopTimedOut = false;
        string? restoreWarning = null;
        bool serviceConfirmedRestored = false;
        CleanupExecutionItemResult? manifestResult = null;
        CleanupExecutionItemResult? terminalResult = null;
        bool wasCancelled = false;
        OperationCanceledException? cancelEx = null;

        try
        {
            if (initialState == ServiceQueryState.Stopped)
            {
                confirmedStoppedForDeletion = true;
                stateOrigin = ServiceStateOrigin.InitiallyStopped;
                stopOutcome = ServiceStopOutcome.NotNeeded;
            }
            else if (initialState is ServiceQueryState.StartPending or ServiceQueryState.StopPending)
            {
                // Transitional state MUST settle to a verified STOPPED (or RUNNING -> stop by us) state.
                // Never delete on an unconfirmed START_PENDING or STOP_PENDING observation!
                bool settled = false;
                for (int i = 0; i < 10; i++)
                {
                    CommandExecutionResult waitPoll;
                    try
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if (_servicePollDelay > TimeSpan.Zero)
                        {
                            await Task.Delay(_servicePollDelay, cancellationToken).ConfigureAwait(false);
                        }

                        waitPoll = await _commandRunner.RunAsync(
                            scExe,
                            "query wuauserv",
                            TimeSpan.FromSeconds(10),
                            cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException ex)
                    {
                        wasCancelled = true;
                        cancelEx = ex;
                        break;
                    }

                    if (waitPoll.TimedOut || waitPoll.ExitCode != 0)
                    {
                        terminalResult = new CleanupExecutionItemResult(
                            item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                            beforeBytes, beforeBytes, 0L, 0, 1,
                            "FailedServiceStopUnconfirmed",
                            waitPoll.TimedOut
                                ? "等待 wuauserv 脱离过渡态时查询超时，已中止更新缓存清理（未删除任何文件）。"
                                : $"等待 wuauserv 脱离过渡态时查询失败 (exit={waitPoll.ExitCode})，已中止更新缓存清理（未删除任何文件）。");
                        settled = true;
                        break;
                    }

                    ServiceQueryState polledState = ParseServiceState(waitPoll.StandardOutput);
                    if (polledState == ServiceQueryState.Stopped)
                    {
                        confirmedStoppedForDeletion = true;
                        stateOrigin = ServiceStateOrigin.ExternalTransitionToStopped;
                        stopOutcome = ServiceStopOutcome.NotNeeded;
                        settled = true;
                        break;
                    }

                    if (polledState == ServiceQueryState.Running)
                    {
                        needUsToStop = true;
                        settled = true;
                        break;
                    }

                    if (polledState == ServiceQueryState.Unknown)
                    {
                        terminalResult = new CleanupExecutionItemResult(
                            item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                            beforeBytes, beforeBytes, 0L, 0, 1,
                            "FailedServiceStateUnknown",
                            $"wuauserv 从过渡态转为无法识别状态（输出: {FirstLine(waitPoll.StandardOutput, waitPoll.StandardError)}），已中止更新缓存清理（未删除任何文件）。");
                        settled = true;
                        break;
                    }
                }

                if (!settled && terminalResult == null && !wasCancelled)
                {
                    terminalResult = new CleanupExecutionItemResult(
                        item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                        beforeBytes, beforeBytes, 0L, 0, 1,
                        "FailedServiceStopIncomplete",
                        "wuauserv 初始处于过渡态且未在限定时间内确认停止，已中止更新缓存清理（未删除任何文件）。");
                }
            }

            if (terminalResult == null && !wasCancelled && needUsToStop)
            {
                CommandExecutionResult? stopRes = null;
                try
                {
                    stopRes = await _commandRunner.RunAsync(
                        scExe,
                        "stop wuauserv",
                        TimeSpan.FromSeconds(30),
                        cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException ex)
                {
                    // Cancellation occurred during/after stop call; state is uncertain so finally must verify/restore
                    stopOutcome = ServiceStopOutcome.StopAcceptedOrUncertain;
                    wasCancelled = true;
                    cancelEx = ex;
                }

                if (stopRes != null)
                {
                    if (stopRes.TimedOut)
                    {
                        stopOutcome = ServiceStopOutcome.StopAcceptedOrUncertain;
                        stopTimedOut = true;
                        terminalResult = new CleanupExecutionItemResult(
                            item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                            beforeBytes, beforeBytes, 0L, 0, 1,
                            "FailedServiceStopTimeout", "停止 wuauserv 服务超时，已中止更新缓存清理（未删除任何文件）。");
                    }
                    else if (stopRes.ExitCode == 1062)
                    {
                        // ERROR_SERVICE_NOT_ACTIVE — confirm via query before deleting; do NOT restart later
                        stopOutcome = ServiceStopOutcome.NotNeeded;
                        CommandExecutionResult verifyStoppedRes;
                        try
                        {
                            verifyStoppedRes = await _commandRunner.RunAsync(
                                scExe,
                                "query wuauserv",
                                TimeSpan.FromSeconds(10),
                                cancellationToken).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException ex)
                        {
                            wasCancelled = true;
                            cancelEx = ex;
                            verifyStoppedRes = new CommandExecutionResult(-1, string.Empty, string.Empty, false);
                        }

                        if (!wasCancelled)
                        {
                            if (!verifyStoppedRes.TimedOut && verifyStoppedRes.ExitCode == 0 &&
                                ParseServiceState(verifyStoppedRes.StandardOutput) == ServiceQueryState.Stopped)
                            {
                                confirmedStoppedForDeletion = true;
                                stateOrigin = ServiceStateOrigin.ExternalTransitionToStopped;
                            }
                            else
                            {
                                terminalResult = new CleanupExecutionItemResult(
                                    item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                                    beforeBytes, beforeBytes, 0L, 0, 1,
                                    "FailedServiceStopUnconfirmed",
                                    "停止 wuauserv 返回未激活但复查未能确认 STOPPED 状态，已中止更新缓存清理（未删除任何文件）。");
                            }
                        }
                    }
                    else if (stopRes.ExitCode != 0)
                    {
                        // OS refused stop (e.g. access denied) — NEVER attempt to start the service!
                        stopOutcome = ServiceStopOutcome.RefusedByOs;
                        terminalResult = new CleanupExecutionItemResult(
                            item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                            beforeBytes, beforeBytes, 0L, 0, 1,
                            "FailedServiceStop",
                            $"停止 wuauserv 服务失败 (exit={stopRes.ExitCode}): {FirstLine(stopRes.StandardError, stopRes.StandardOutput)}。已中止更新缓存清理。");
                    }
                    else
                    {
                        stopOutcome = ServiceStopOutcome.StopAcceptedOrUncertain;
                        bool confirmedStopped = false;
                        for (int i = 0; i < 10; i++)
                        {
                            CommandExecutionResult poll;
                            try
                            {
                                cancellationToken.ThrowIfCancellationRequested();
                                poll = await _commandRunner.RunAsync(
                                    scExe,
                                    "query wuauserv",
                                    TimeSpan.FromSeconds(10),
                                    cancellationToken).ConfigureAwait(false);
                            }
                            catch (OperationCanceledException ex)
                            {
                                wasCancelled = true;
                                cancelEx = ex;
                                break;
                            }

                            if (poll.TimedOut || poll.ExitCode != 0)
                            {
                                terminalResult = new CleanupExecutionItemResult(
                                    item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                                    beforeBytes, beforeBytes, 0L, 0, 1,
                                    "FailedServiceStopUnconfirmed",
                                    poll.TimedOut
                                        ? "等待 wuauserv 停止时查询超时，已中止更新缓存清理（未删除任何文件）。"
                                        : $"等待 wuauserv 停止时查询失败 (exit={poll.ExitCode})，已中止更新缓存清理（未删除任何文件）。");
                                break;
                            }

                            ServiceQueryState polledState = ParseServiceState(poll.StandardOutput);
                            if (polledState == ServiceQueryState.Stopped)
                            {
                                confirmedStopped = true;
                                confirmedStoppedForDeletion = true;
                                stateOrigin = ServiceStateOrigin.StoppedByUs;
                                stopOutcome = ServiceStopOutcome.ConfirmedStopped;
                                break;
                            }

                            if (_servicePollDelay > TimeSpan.Zero)
                            {
                                try
                                {
                                    await Task.Delay(_servicePollDelay, cancellationToken).ConfigureAwait(false);
                                }
                                catch (OperationCanceledException ex)
                                {
                                    wasCancelled = true;
                                    cancelEx = ex;
                                    break;
                                }
                            }
                        }

                        if (!confirmedStopped && terminalResult == null && !wasCancelled)
                        {
                            terminalResult = new CleanupExecutionItemResult(
                                item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                                beforeBytes, beforeBytes, 0L, 0, 1,
                                "FailedServiceStopIncomplete", "wuauserv 未能在限定时间内确认停止，已中止更新缓存清理（未删除任何文件）。");
                        }
                    }
                }
            }

            // 2. Delete STRICTLY from the frozen per-file manifest AND only when STOPPED is positively confirmed!
            if (terminalResult == null && !wasCancelled && confirmedStoppedForDeletion)
            {
                try
                {
                    manifestResult = await executeFrozenManifest(cancellationToken).ConfigureAwait(false);
                }
                catch (CleanupItemCancelledException cex)
                {
                    manifestResult = cex.ItemResult;
                    wasCancelled = true;
                    cancelEx = cex;
                }
                catch (OperationCanceledException ex)
                {
                    wasCancelled = true;
                    cancelEx = ex;
                }
            }
            else if (terminalResult == null && !wasCancelled)
            {
                terminalResult = new CleanupExecutionItemResult(
                    item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                    beforeBytes, beforeBytes, 0L, 0, 1,
                    "FailedServiceStopUnconfirmed",
                    "未取得 wuauserv 已停止的确切证据，已中止更新缓存清理（未删除任何文件）。");
            }
        }
        finally
        {
            if (stopOutcome is ServiceStopOutcome.StopAcceptedOrUncertain or ServiceStopOutcome.ConfirmedStopped)
            {
                try
                {
                    bool alreadyRunning = false;
                    bool abortBlindStart = false;
                    if (stopOutcome == ServiceStopOutcome.StopAcceptedOrUncertain || stopTimedOut)
                    {
                        // Stop outcome is uncertain (timeout, cancellation during stop, or poll failure/cancel):
                        // ALWAYS perform a bounded independent query first before deciding to start!
                        ServiceQueryState observed = ServiceQueryState.Unknown;
                        for (int q = 0; q < 5; q++)
                        {
                            CommandExecutionResult checkRes = await _commandRunner.RunAsync(
                                scExe,
                                "query wuauserv",
                                TimeSpan.FromSeconds(10),
                                CancellationToken.None).ConfigureAwait(false);
                            if (checkRes.TimedOut || checkRes.ExitCode != 0)
                            {
                                observed = ServiceQueryState.Unknown;
                                break;
                            }

                            observed = ParseServiceState(checkRes.StandardOutput);
                            if (observed is ServiceQueryState.Running or ServiceQueryState.Stopped or ServiceQueryState.Unknown)
                            {
                                break;
                            }

                            if (_servicePollDelay > TimeSpan.Zero)
                            {
                                await Task.Delay(_servicePollDelay, CancellationToken.None).ConfigureAwait(false);
                            }
                        }

                        if (observed == ServiceQueryState.Running)
                        {
                            alreadyRunning = true;
                            serviceConfirmedRestored = true;
                        }
                        else if (observed != ServiceQueryState.Stopped)
                        {
                            abortBlindStart = true;
                            restoreWarning = $"警告：停止 wuauserv 结果不确定且复查未能确认状态（当前：{observed}），未盲目执行启动；请以管理员身份手动执行 sc query wuauserv 核实并在需要时执行 sc start wuauserv。";
                        }
                    }

                    if (!alreadyRunning && !abortBlindStart)
                    {
                        CommandExecutionResult startRes = await _commandRunner.RunAsync(
                            scExe,
                            "start wuauserv",
                            TimeSpan.FromSeconds(30),
                            CancellationToken.None).ConfigureAwait(false);
                        if (startRes.TimedOut)
                        {
                            restoreWarning = "警告：尝试恢复启动 wuauserv（Windows Update）服务超时，请以管理员身份手动执行 sc start wuauserv 检查并恢复。";
                        }
                        else if (startRes.ExitCode != 0 && startRes.ExitCode != 1056)
                        {
                            restoreWarning = $"警告：恢复启动 wuauserv（Windows Update）服务失败 (exit={startRes.ExitCode}): {FirstLine(startRes.StandardError, startRes.StandardOutput)}，请手动执行 sc start wuauserv 启动。";
                        }
                        else if (ParseServiceState(startRes.StandardOutput) == ServiceQueryState.Running)
                        {
                            serviceConfirmedRestored = true;
                        }
                        else
                        {
                            // Start request accepted (e.g. START_PENDING) — MUST poll until RUNNING is confirmed!
                            bool confirmedRunning = false;
                            ServiceQueryState lastPolled = ParseServiceState(startRes.StandardOutput);
                            for (int i = 0; i < 10; i++)
                            {
                                if (_servicePollDelay > TimeSpan.Zero)
                                {
                                    await Task.Delay(_servicePollDelay, CancellationToken.None).ConfigureAwait(false);
                                }

                                CommandExecutionResult verifyRes = await _commandRunner.RunAsync(
                                    scExe,
                                    "query wuauserv",
                                    TimeSpan.FromSeconds(10),
                                    CancellationToken.None).ConfigureAwait(false);
                                if (verifyRes.TimedOut || verifyRes.ExitCode != 0)
                                {
                                    lastPolled = ServiceQueryState.Unknown;
                                    break;
                                }

                                lastPolled = ParseServiceState(verifyRes.StandardOutput);
                                if (lastPolled == ServiceQueryState.Running)
                                {
                                    confirmedRunning = true;
                                    break;
                                }

                                if (lastPolled == ServiceQueryState.Stopped)
                                {
                                    break;
                                }
                            }

                            if (confirmedRunning)
                            {
                                serviceConfirmedRestored = true;
                            }
                            else
                            {
                                restoreWarning = $"警告：已发送启动请求但未确认 wuauserv（Windows Update）进入 RUNNING 状态（当前：{lastPolled}），请手动执行 sc query wuauserv / sc start wuauserv 检查恢复。";
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    restoreWarning = $"警告：恢复启动 wuauserv（Windows Update）服务异常 ({ex.Message})，请手动执行 sc start wuauserv 启动。";
                }
            }
        }

        // Unified exit merging cleanup outcome + cancellation + service restore state
        if (wasCancelled)
        {
            CleanupExecutionItemResult baseCancel = manifestResult ?? new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                beforeBytes, beforeBytes, 0L, 0, 0,
                "Cancelled", "操作在 Windows Update 更新缓存清理期间被取消。");
            string cancelStatus = !string.IsNullOrEmpty(restoreWarning)
                ? "CancelledWithServiceRestoreWarning"
                : baseCancel.Status;
            string cancelMsg = !string.IsNullOrEmpty(restoreWarning)
                ? $"{baseCancel.Message} {restoreWarning}".Trim()
                : baseCancel.Message;
            CleanupExecutionItemResult mergedCancel = baseCancel with { Status = cancelStatus, Message = cancelMsg };
            throw new CleanupItemCancelledException(
                mergedCancel,
                recycledBytes: 0L,
                permanentBytes: mergedCancel.ReclaimedBytes,
                recoveryWarnings: !string.IsNullOrEmpty(restoreWarning) ? [restoreWarning] : [],
                innerException: cancelEx);
        }

        if (terminalResult != null)
        {
            if (!string.IsNullOrEmpty(restoreWarning))
            {
                return terminalResult with
                {
                    Status = $"{terminalResult.Status}WithRestoreWarning",
                    Message = $"{terminalResult.Message} {restoreWarning}".Trim()
                };
            }

            if (serviceConfirmedRestored)
            {
                return terminalResult with
                {
                    Message = $"{terminalResult.Message}（已恢复并确认 wuauserv 运行）".Trim()
                };
            }

            return terminalResult;
        }

        if (manifestResult == null)
        {
            return new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                beforeBytes, beforeBytes, 0L, 0, 1,
                !string.IsNullOrEmpty(restoreWarning) ? "FailedServiceRestore" : "Failed",
                restoreWarning ?? "更新缓存清理未完成。");
        }

        if (!string.IsNullOrEmpty(restoreWarning))
        {
            string warnStatus = manifestResult.DeletedFiles > 0 ? "CleanedWithServiceRestoreWarning" : "FailedServiceRestore";
            return manifestResult with
            {
                Status = warnStatus,
                Message = $"{manifestResult.Message} {restoreWarning}".Trim()
            };
        }

        string svcNote = stateOrigin switch
        {
            ServiceStateOrigin.InitiallyStopped => "（wuauserv 原已停止，未触发重启）",
            ServiceStateOrigin.ExternalTransitionToStopped => "（wuauserv 经等待确认已停止，非本工具停止，未触发重启）",
            ServiceStateOrigin.StoppedByUs when serviceConfirmedRestored => "（已由本工具停止并恢复确认 wuauserv 运行）",
            _ => "（wuauserv 状态已核实）"
        };
        return manifestResult with
        {
            Message = $"{manifestResult.Message} {svcNote}".Trim()
        };
    }

    private async Task<CleanupExecutionItemResult> ExecuteDeliveryOptimizationAsync(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes,
        CancellationToken cancellationToken)
    {
        string psExe = ResolvePowerShellExe(request.Environment);
        CommandExecutionResult res = await _commandRunner.RunAsync(
            psExe,
            "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"Delete-DeliveryOptimizationCache -Force\"",
            TimeSpan.FromMinutes(2),
            cancellationToken).ConfigureAwait(false);

        bool ok = res.ExitCode == 0 && !res.TimedOut;
        long afterBytes = ok ? DuplicateAndDeadFileAnalyzer.ComputeDirectorySizeSafe(item.TargetPath) : beforeBytes;
        long reclaimed = ok ? Math.Max(0L, beforeBytes - afterBytes) : 0L;

        return new CleanupExecutionItemResult(
            ItemId: item.Id,
            Category: item.Category,
            TargetPath: item.TargetPath,
            Tier: item.Tier,
            EffectiveMode: DeletionMode.PermanentDelete,
            BeforeBytes: beforeBytes,
            AfterBytes: afterBytes,
            ReclaimedBytes: reclaimed,
            DeletedFiles: 0,
            SkippedLockedItems: ok ? 0 : 1,
            Status: res.TimedOut ? "FailedTimeout" : (ok ? "Cleaned" : "Failed"),
            Message: res.TimedOut
                ? "Delete-DeliveryOptimizationCache timed out."
                : ok
                    ? "Executed Delete-DeliveryOptimizationCache -Force."
                    : $"DeliveryOptimization cleanup failed (exit={res.ExitCode}): {FirstLine(res.StandardError, res.StandardOutput)}");
    }

    private async Task<CleanupExecutionItemResult> ExecuteVssShadowStorageAsync(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes,
        CancellationToken cancellationToken)
    {
        char driveLetter = !string.IsNullOrWhiteSpace(request.Environment.TargetDriveRoot)
            ? char.ToUpperInvariant(request.Environment.TargetDriveRoot[0])
            : 'C';

        string vssExe = ResolveSystemExe(request.Environment, "vssadmin.exe");

        // Safety invariant: NEVER use /all — only delete /oldest
        CommandExecutionResult res = await _commandRunner.RunAsync(
            vssExe,
            $"delete shadows /for={driveLetter}: /oldest /quiet",
            TimeSpan.FromMinutes(2),
            cancellationToken).ConfigureAwait(false);

        long afterBytes = beforeBytes;
        long reclaimed = 0L;
        bool isAfterUnknown = false;
        bool isReclaimedUnknown = false;
        bool ok = res.ExitCode == 0 && !res.TimedOut;
        string status = res.TimedOut ? "FailedTimeout" : (ok ? "Cleaned" : "Failed");
        string message = res.TimedOut
            ? $"vssadmin delete shadows /oldest timed out on {driveLetter}:."
            : $"vssadmin delete shadows /oldest failed (exit={res.ExitCode}): {FirstLine(res.StandardError, res.StandardOutput)}";

        if (ok)
        {
            CommandExecutionResult queryAfter;
            try
            {
                queryAfter = await _commandRunner.RunAsync(
                    vssExe,
                    $"list shadowstorage /for={driveLetter}:",
                    TimeSpan.FromSeconds(30),
                    cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException cancelEx)
            {
                var vssCancelledResult = new CleanupExecutionItemResult(
                    ItemId: item.Id,
                    Category: item.Category,
                    TargetPath: item.TargetPath,
                    Tier: item.Tier,
                    EffectiveMode: DeletionMode.PermanentDelete,
                    BeforeBytes: beforeBytes,
                    AfterBytes: -1L,
                    ReclaimedBytes: 0L,
                    DeletedFiles: 0,
                    SkippedLockedItems: 0,
                    Status: "CleanedAfterQueryCancelled",
                    Message: $"已执行 vssadmin delete shadows /oldest ({driveLetter}:)，但后续查询被取消，释放量未知（未计入已确认永久释放字节；请勿自动重试以免删除额外还原点）。",
                    IsAfterBytesUnknown: true,
                    IsReclaimedBytesUnknown: true);
                throw new CleanupItemCancelledException(
                    vssCancelledResult,
                    0L,
                    0L,
                    ["卷影最旧还原点删除命令已完成，但后续空间查询被取消；释放量未知，请先手动执行 vssadmin list shadowstorage 核实后再决定是否继续。"],
                    cancelEx);
            }
            catch (Exception queryEx)
            {
                return new CleanupExecutionItemResult(
                    ItemId: item.Id,
                    Category: item.Category,
                    TargetPath: item.TargetPath,
                    Tier: item.Tier,
                    EffectiveMode: DeletionMode.PermanentDelete,
                    BeforeBytes: beforeBytes,
                    AfterBytes: -1L,
                    ReclaimedBytes: 0L,
                    DeletedFiles: 0,
                    SkippedLockedItems: 0,
                    Status: "CleanedAfterQueryFailed",
                    Message: $"已执行 vssadmin delete shadows /oldest ({driveLetter}:)，但后续查询异常（{queryEx.Message}），释放量未知（未计入已确认永久释放字节；请勿自动重试以免删除额外还原点）。",
                    IsAfterBytesUnknown: true,
                    IsReclaimedBytesUnknown: true);
            }

            long? parsedAfter = (!queryAfter.TimedOut && queryAfter.ExitCode == 0)
                ? LocalScanCoordinator.ParseVssShadowStorageUsedBytes(
                    queryAfter.StandardOutput + Environment.NewLine + queryAfter.StandardError)
                : null;

            if (parsedAfter.HasValue)
            {
                afterBytes = parsedAfter.Value;
                reclaimed = Math.Max(0L, beforeBytes - afterBytes);
                message = $"已执行 vssadmin delete shadows /oldest ({driveLetter}:)；释放量按卷影存储总占用差值估算（非单个还原点精确大小）。";
            }
            else
            {
                afterBytes = -1L;
                reclaimed = 0L;
                isAfterUnknown = true;
                isReclaimedUnknown = true;
                status = queryAfter.TimedOut ? "CleanedAfterQueryTimeout" : "CleanedAfterQueryUnknown";
                message = queryAfter.TimedOut
                    ? $"已执行 vssadmin delete shadows /oldest ({driveLetter}:)，但后续查询超时，释放量未知（未计入已确认永久释放字节）。"
                    : $"已执行 vssadmin delete shadows /oldest ({driveLetter}:)，但后续查询失败或无法解析，释放量未知（未计入已确认永久释放字节）。";
            }
        }

        return new CleanupExecutionItemResult(
            ItemId: item.Id,
            Category: item.Category,
            TargetPath: item.TargetPath,
            Tier: item.Tier,
            EffectiveMode: DeletionMode.PermanentDelete,
            BeforeBytes: beforeBytes,
            AfterBytes: afterBytes,
            ReclaimedBytes: reclaimed,
            DeletedFiles: 0,
            SkippedLockedItems: ok ? 0 : 1,
            Status: status,
            Message: message,
            IsAfterBytesUnknown: isAfterUnknown,
            IsReclaimedBytesUnknown: isReclaimedUnknown);
    }

    private CleanupExecutionItemResult ExecuteWindowsOldGuidance(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes)
    {
        char driveLetter = !string.IsNullOrWhiteSpace(request.Environment.TargetDriveRoot)
            ? char.ToUpperInvariant(request.Environment.TargetDriveRoot[0])
            : 'C';

        string cleanmgr = ResolveSystemExe(request.Environment, "cleanmgr.exe");
        // Safety invariant: Do NOT mutate HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches StateFlags
        bool launched = _shellLauncher(cleanmgr, $"/d {driveLetter}");
        if (!launched)
        {
            launched = _shellLauncher("ms-settings:storagesense", string.Empty);
        }

        return new CleanupExecutionItemResult(
            ItemId: item.Id,
            Category: item.Category,
            TargetPath: item.TargetPath,
            Tier: item.Tier,
            EffectiveMode: DeletionMode.PermanentDelete,
            BeforeBytes: beforeBytes,
            AfterBytes: beforeBytes,
            ReclaimedBytes: 0L,
            DeletedFiles: 0,
            SkippedLockedItems: 0,
            Status: launched ? "GuidedExternalLaunch" : "GuidanceOnly",
            Message: launched
                ? $"Launched Windows Disk Cleanup (cleanmgr.exe /d {driveLetter}) without modifying registry. Complete 'Previous Windows installation(s)' removal in Windows UI."
                : "Open Windows Settings -> System -> Storage -> Temporary files (ms-settings:storagesense) or cleanmgr.exe to safely remove Windows.old.");
    }

    private async Task<CleanupExecutionItemResult> ExecuteDriveRecycleBinAsync(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes,
        CancellationToken cancellationToken)
    {
        char driveLetter = !string.IsNullOrWhiteSpace(request.Environment.TargetDriveRoot)
            ? char.ToUpperInvariant(request.Environment.TargetDriveRoot[0])
            : 'C';

        string psExe = ResolvePowerShellExe(request.Environment);
        CommandExecutionResult res = await _commandRunner.RunAsync(
            psExe,
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"Clear-RecycleBin -DriveLetter '{driveLetter}' -Force\"",
            TimeSpan.FromMinutes(2),
            cancellationToken).ConfigureAwait(false);

        bool ok = res.ExitCode == 0 && !res.TimedOut;
        long afterBytes = ok ? DuplicateAndDeadFileAnalyzer.ComputeDirectorySizeSafe(item.TargetPath) : beforeBytes;
        long reclaimed = ok ? Math.Max(0L, beforeBytes - afterBytes) : 0L;

        return new CleanupExecutionItemResult(
            ItemId: item.Id,
            Category: item.Category,
            TargetPath: item.TargetPath,
            Tier: item.Tier,
            EffectiveMode: DeletionMode.PermanentDelete,
            BeforeBytes: beforeBytes,
            AfterBytes: afterBytes,
            ReclaimedBytes: reclaimed,
            DeletedFiles: 0,
            SkippedLockedItems: ok ? 0 : 1,
            Status: res.TimedOut ? "FailedTimeout" : (ok ? "Cleaned" : "Failed"),
            Message: res.TimedOut
                ? $"Clear-RecycleBin -DriveLetter {driveLetter} timed out."
                : ok
                    ? $"Cleared Recycle Bin strictly on drive {driveLetter}:."
                    : $"Clear-RecycleBin -DriveLetter {driveLetter} failed (exit={res.ExitCode}): {FirstLine(res.StandardError, res.StandardOutput)}");
    }

    private async Task<CleanupExecutionItemResult> ExecuteDismStartComponentCleanupAsync(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes,
        CancellationToken cancellationToken)
    {
        var dism = new DismComponentStoreAnalyzer(_commandRunner);
        CommandExecutionResult res = await dism.ExecuteStartComponentCleanupAsync(
            request.Environment,
            cancellationToken).ConfigureAwait(false);

        bool ok = res.ExitCode == 0 && !res.TimedOut;
        long reclaimed = 0L;
        long afterBytes = beforeBytes;
        bool isAfterUnknown = false;
        bool isReclaimedUnknown = false;
        string status = res.TimedOut ? "FailedTimeout" : (ok ? "Cleaned" : "Failed");
        string message = res.TimedOut
            ? "DISM /StartComponentCleanup timed out."
            : ok
                ? "Executed DISM /Online /Cleanup-Image /StartComponentCleanup (without /ResetBase)."
                : $"DISM /StartComponentCleanup failed (exit={res.ExitCode}): {FirstLine(res.StandardError, res.StandardOutput)}";

        if (ok)
        {
            DismComponentStoreStatus postStatus;
            try
            {
                postStatus = await dism.AnalyzeAsync(request.Environment, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException cancelEx)
            {
                var dismCancelledResult = new CleanupExecutionItemResult(
                    ItemId: item.Id,
                    Category: item.Category,
                    TargetPath: item.TargetPath,
                    Tier: item.Tier,
                    EffectiveMode: DeletionMode.PermanentDelete,
                    BeforeBytes: beforeBytes,
                    AfterBytes: -1L,
                    ReclaimedBytes: 0L,
                    DeletedFiles: 0,
                    SkippedLockedItems: 0,
                    Status: "CleanedAfterQueryCancelled",
                    Message: "已执行 DISM /StartComponentCleanup，但后续组件存储查询被取消，释放量未知（未计入已确认永久释放字节；请勿重复执行）。",
                    IsAfterBytesUnknown: true,
                    IsReclaimedBytesUnknown: true);
                throw new CleanupItemCancelledException(
                    dismCancelledResult,
                    0L,
                    0L,
                    ["DISM 组件清理命令已完成，但后续空间查询被取消；释放量未知，请手动执行 Dism /Online /Cleanup-Image /AnalyzeComponentStore 核实。"],
                    cancelEx);
            }
            catch (Exception queryEx)
            {
                return new CleanupExecutionItemResult(
                    ItemId: item.Id,
                    Category: item.Category,
                    TargetPath: item.TargetPath,
                    Tier: item.Tier,
                    EffectiveMode: DeletionMode.PermanentDelete,
                    BeforeBytes: beforeBytes,
                    AfterBytes: -1L,
                    ReclaimedBytes: 0L,
                    DeletedFiles: 0,
                    SkippedLockedItems: 0,
                    Status: "CleanedAfterQueryFailed",
                    Message: $"已执行 DISM /StartComponentCleanup，但后续组件存储查询异常（{queryEx.Message}），释放量未知（未计入已确认永久释放字节；请勿重复执行）。",
                    IsAfterBytesUnknown: true,
                    IsReclaimedBytesUnknown: true);
            }

            if (postStatus.Succeeded)
            {
                afterBytes = (postStatus.BackupsAndDisabledFeaturesBytes ?? 0L) + (postStatus.CacheAndTempBytes ?? 0L);
                reclaimed = Math.Max(0L, beforeBytes - afterBytes);
            }
            else
            {
                afterBytes = -1L;
                reclaimed = 0L;
                isAfterUnknown = true;
                isReclaimedUnknown = true;
                status = "CleanedAfterQueryUnknown";
                message = "Executed DISM /StartComponentCleanup, but post-cleanup component store query failed; reclaimed bytes unknown.";
            }
        }

        return new CleanupExecutionItemResult(
            ItemId: item.Id,
            Category: item.Category,
            TargetPath: item.TargetPath,
            Tier: item.Tier,
            EffectiveMode: DeletionMode.PermanentDelete,
            BeforeBytes: beforeBytes,
            AfterBytes: afterBytes,
            ReclaimedBytes: reclaimed,
            DeletedFiles: 0,
            SkippedLockedItems: ok ? 0 : 1,
            Status: status,
            Message: message,
            IsAfterBytesUnknown: isAfterUnknown,
            IsReclaimedBytesUnknown: isReclaimedUnknown);
    }

    private static string ResolveSystemExe(ScanEnvironmentContext env, string exeName)
    {
        string path = Path.Combine(env.WindowsRoot, "System32", exeName);
        return File.Exists(path) ? path : exeName;
    }

    private static string ResolvePowerShellExe(ScanEnvironmentContext env)
    {
        string path = Path.Combine(env.WindowsRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        return File.Exists(path) ? path : "powershell.exe";
    }

    private static bool DefaultShellLaunch(string fileName, string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = true
            };
            using var proc = Process.Start(psi);
            return proc != null;
        }
        catch
        {
            return false;
        }
    }

    private static string FirstLine(string primary, string secondary)
    {
        string text = !string.IsNullOrWhiteSpace(primary) ? primary : secondary;
        if (string.IsNullOrWhiteSpace(text))
        {
            return "Unknown error";
        }

        using var reader = new StringReader(text.Trim());
        return reader.ReadLine() ?? text.Trim();
    }
}
