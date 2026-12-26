using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;

namespace SpaceSnifferCleaner.Core.Safety;

public sealed class PathGuard : IPathGuard
{
    private readonly IRegistryReader? _registryReader;

    public PathGuard(IRegistryReader? registryReader = null)
    {
        _registryReader = registryReader;
    }

    public static ReparsePointState GetReparsePointState(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return ReparsePointState.Unknown;
        }

        string longPath = path.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase)
            ? path
            : ProtectedPathCatalog.ToLongIoPath(path);
        if (string.IsNullOrEmpty(longPath))
        {
            return ReparsePointState.Unknown;
        }

        try
        {
            FileAttributes attrs = File.GetAttributes(longPath);
            return (attrs & FileAttributes.ReparsePoint) != 0
                ? ReparsePointState.ReparsePoint
                : ReparsePointState.Normal;
        }
        catch (FileNotFoundException)
        {
            return ReparsePointState.Normal;
        }
        catch (DirectoryNotFoundException)
        {
            return ReparsePointState.Normal;
        }
        catch (UnauthorizedAccessException)
        {
            return ReparsePointState.Unknown;
        }
        catch (IOException)
        {
            return ReparsePointState.Unknown;
        }
        catch
        {
            return ReparsePointState.Unknown;
        }
    }

    public ReparsePointState CheckReparsePointOrInside(string path, string stopAtRoot)
    {
        string normPath = ProtectedPathCatalog.CanonicalizePath(path);
        if (string.IsNullOrEmpty(normPath))
        {
            return ReparsePointState.Unknown;
        }

        string normStop = ProtectedPathCatalog.CanonicalizePath(stopAtRoot);
        if (string.IsNullOrEmpty(normStop) || !ProtectedPathCatalog.IsEqualOrDescendant(normPath, normStop))
        {
            normStop = ProtectedPathCatalog.GetDriveRoot(normPath);
        }

        if (string.IsNullOrEmpty(normStop))
        {
            return ReparsePointState.Unknown;
        }

        var checkPaths = new List<string>();
        if (normStop.Length > 3)
        {
            checkPaths.Add(normStop);
        }

        if (!string.Equals(normPath, normStop, StringComparison.OrdinalIgnoreCase))
        {
            string prefix = normStop.EndsWith('\\') ? normStop : normStop + "\\";
            string relative = normPath.Substring(prefix.Length);
            string[] segments = relative.Split('\\', StringSplitOptions.RemoveEmptyEntries);

            string current = normStop;
            foreach (string seg in segments)
            {
                current = Path.Combine(current, seg);
                checkPaths.Add(current);
            }
        }

        bool sawUnknown = false;
        foreach (string segmentPath in checkPaths)
        {
            string longPath = ProtectedPathCatalog.ToLongIoPath(segmentPath);
            try
            {
                FileAttributes attrs = File.GetAttributes(longPath);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    return ReparsePointState.ReparsePoint;
                }
            }
            catch (FileNotFoundException)
            {
                break;
            }
            catch (DirectoryNotFoundException)
            {
                break;
            }
            catch (UnauthorizedAccessException)
            {
                sawUnknown = true;
            }
            catch (IOException)
            {
                sawUnknown = true;
            }
            catch
            {
                sawUnknown = true;
            }
        }

        return sawUnknown ? ReparsePointState.Unknown : ReparsePointState.Normal;
    }

    public bool IsReparsePointOrInsideReparsePoint(string path, string stopAtRoot)
    {
        // Fail-closed: both confirmed ReparsePoint and Unknown attribute state block traversal/deletion
        return CheckReparsePointOrInside(path, stopAtRoot) != ReparsePointState.Normal;
    }

    public PathGuardResult EvaluateTarget(
        PathGuardRequest request,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        ScanEnvironmentContext env)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(env);

        IReadOnlyList<InstalledSoftwareEntry> apps = installedApps ?? Array.Empty<InstalledSoftwareEntry>();

        string normPath = ProtectedPathCatalog.CanonicalizePath(request.CandidatePath);
        if (string.IsNullOrEmpty(normPath))
        {
            return new PathGuardResult(
                PathGuardDecision.BlockedNotWhitelisted,
                string.Empty,
                string.Empty,
                "Candidate path is empty or invalid.");
        }

        string longIoPath = ProtectedPathCatalog.ToLongIoPath(normPath);
        string normTargetDrive = ProtectedPathCatalog.CanonicalizePath(env.TargetDriveRoot);

        // 1 & 2. Drive boundary check
        if (string.IsNullOrEmpty(normTargetDrive) || !ProtectedPathCatalog.IsEqualOrDescendant(normPath, normTargetDrive))
        {
            return new PathGuardResult(
                PathGuardDecision.BlockedWrongDrive,
                normPath,
                longIoPath,
                $"Path '{normPath}' is outside target drive root '{normTargetDrive}'.");
        }

        // 3. Segment-by-segment reparse-point / symlink / unknown-state check (fail-closed)
        ReparsePointState reparseState = CheckReparsePointOrInside(normPath, normTargetDrive);
        if (reparseState == ReparsePointState.ReparsePoint)
        {
            return new PathGuardResult(
                PathGuardDecision.BlockedReparsePoint,
                normPath,
                longIoPath,
                $"Path '{normPath}' is a reparse point or resides inside a reparse point.");
        }

        if (reparseState == ReparsePointState.Unknown)
        {
            return new PathGuardResult(
                PathGuardDecision.BlockedUnknownReparseState,
                normPath,
                longIoPath,
                $"Cannot reliably verify reparse-point attributes for '{normPath}' (fail-closed).");
        }

        // 3b. User/customer exclusion rules take absolute precedence over any recommendation
        if (env.ExcludedPaths != null && env.ExcludedPaths.Count > 0)
        {
            foreach (string rawExcluded in env.ExcludedPaths)
            {
                string normExcluded = ProtectedPathCatalog.CanonicalizePath(rawExcluded);
                if (!string.IsNullOrEmpty(normExcluded) &&
                    ProtectedPathCatalog.IsEqualOrDescendant(normPath, normExcluded))
                {
                    return new PathGuardResult(
                        PathGuardDecision.BlockedExcluded,
                        normPath,
                        longIoPath,
                        $"Path '{normPath}' is excluded by user exclusion rule '{normExcluded}'.");
                }
            }
        }

        ProtectedPathSet protectedSet = ProtectedPathCatalog.Build(env, apps);

        // Special handler explicit gate for DismComponentStore and VssShadowStorage
        if (request.Origin == TargetOrigin.CatalogRule &&
            request.Rule != null &&
            CleanupRuleCatalog.TryGetRule(request.Rule.RuleId, out CleanupRule? specialRule) &&
            specialRule.SpecialHandler is SpecialHandlerKind.DismComponentStore or SpecialHandlerKind.VssShadowStorage)
        {
            if (specialRule.SpecialHandler == SpecialHandlerKind.DismComponentStore)
            {
                string normSysDrive = ProtectedPathCatalog.CanonicalizePath(env.SystemDriveRoot);
                bool isSysDrive = string.Equals(normTargetDrive, normSysDrive, StringComparison.OrdinalIgnoreCase) ||
                                  ProtectedPathCatalog.IsEqualOrDescendant(env.WindowsRoot, normTargetDrive);
                if (!isSysDrive)
                {
                    return new PathGuardResult(
                        PathGuardDecision.BlockedWrongDrive,
                        normPath,
                        longIoPath,
                        "DISM /Online Component Store cleanup is only permitted when TargetDriveRoot is SystemDriveRoot.");
                }
            }

            if (!CleanupRuleCatalog.MatchesCatalogRule(specialRule, normPath, env))
            {
                return new PathGuardResult(
                    PathGuardDecision.BlockedNotWhitelisted,
                    normPath,
                    longIoPath,
                    $"Path '{normPath}' does not match special handler rule '{specialRule.RuleId}'.");
            }

            return new PathGuardResult(
                PathGuardDecision.Allowed,
                normPath,
                longIoPath,
                $"Allowed via catalog special handler '{specialRule.RuleId}'.");
        }

        // 4. Exact-only container roots check
        bool isExactProtectedContainer = false;
        foreach (string container in protectedSet.ExactProtectedContainers)
        {
            if (string.Equals(normPath, container, StringComparison.OrdinalIgnoreCase))
            {
                isExactProtectedContainer = true;
                break;
            }
        }

        if (isExactProtectedContainer && request.Origin != TargetOrigin.CatalogRule)
        {
            return new PathGuardResult(
                PathGuardDecision.BlockedBlacklist,
                normPath,
                longIoPath,
                $"Path '{normPath}' is a protected container root.");
        }

        // 5. CatalogRule evaluation
        if (request.Origin == TargetOrigin.CatalogRule)
        {
            CleanupRule? authoritativeRule = null;
            if (request.Rule != null)
            {
                if (!CleanupRuleCatalog.TryGetRule(request.Rule.RuleId, out CleanupRule? found) ||
                    !CleanupRuleCatalog.MatchesCatalogRule(found, normPath, env))
                {
                    return new PathGuardResult(
                        isExactProtectedContainer ? PathGuardDecision.BlockedBlacklist : PathGuardDecision.BlockedNotWhitelisted,
                        normPath,
                        longIoPath,
                        isExactProtectedContainer
                            ? $"Path '{normPath}' is a protected container root."
                            : $"Path '{normPath}' does not match catalog rule '{request.Rule.RuleId}'.");
                }

                authoritativeRule = found;
            }
            else
            {
                CleanupRule? matched = CleanupRuleCatalog.FindMatchingRule(normPath, env);
                if (matched != null &&
                    matched.SpecialHandler is not SpecialHandlerKind.DismComponentStore and not SpecialHandlerKind.VssShadowStorage)
                {
                    authoritativeRule = matched;
                }
            }

            if (authoritativeRule == null)
            {
                return new PathGuardResult(
                    isExactProtectedContainer ? PathGuardDecision.BlockedBlacklist : PathGuardDecision.BlockedNotWhitelisted,
                    normPath,
                    longIoPath,
                    isExactProtectedContainer
                        ? $"Path '{normPath}' is a protected container root."
                        : $"Path '{normPath}' is not covered by any active catalog whitelist rule.");
            }

            if (isExactProtectedContainer &&
                !(authoritativeRule.Kind == TargetKind.DirectoryFilePattern &&
                  !string.IsNullOrWhiteSpace(authoritativeRule.FilePattern) &&
                  !authoritativeRule.RemoveContainerIfEmpty))
            {
                return new PathGuardResult(
                    PathGuardDecision.BlockedBlacklist,
                    normPath,
                    longIoPath,
                    $"Path '{normPath}' is a protected container root and cannot be cleaned by rule '{authoritativeRule.RuleId}' ({authoritativeRule.Kind}).");
            }

            if (authoritativeRule.Tier == RiskTier.L3_Forbidden)
            {
                return new PathGuardResult(
                    PathGuardDecision.BlockedBlacklist,
                    normPath,
                    longIoPath,
                    $"Rule '{authoritativeRule.RuleId}' is classified L3_Forbidden.");
            }

            // Personal & browser user state & dynamic IDE caches are unconditionally forbidden
            if (ProtectedPathCatalog.IsPersonalPath(normPath, env))
            {
                return new PathGuardResult(
                    PathGuardDecision.BlockedBlacklist,
                    normPath,
                    longIoPath,
                    $"Path '{normPath}' is inside a protected personal directory.");
            }

            if (ProtectedPathCatalog.IsProtectedBrowserStatePath(normPath))
            {
                return new PathGuardResult(
                    PathGuardDecision.BlockedBlacklist,
                    normPath,
                    longIoPath,
                    $"Path '{normPath}' contains protected browser user state.");
            }

            if (ProtectedPathCatalog.IsProtectedIdeDynamicCachePath(normPath, env))
            {
                return new PathGuardResult(
                    PathGuardDecision.BlockedBlacklist,
                    normPath,
                    longIoPath,
                    $"Path '{normPath}' is inside a protected IDE cache directory.");
            }

            bool isExplicitSubException = authoritativeRule.IsExplicitSubException &&
                                          ProtectedPathCatalog.MatchesExplicitSubException(normPath, env);

            if (!isExplicitSubException)
            {
                bool checkAncestry = authoritativeRule.Kind is TargetKind.DirectoryContents or TargetKind.SupersededDirectory;
                foreach (string subtree in protectedSet.RecursiveProtectedSubtrees)
                {
                    if (ProtectedPathCatalog.IsEqualOrDescendant(normPath, subtree) ||
                        (checkAncestry && ProtectedPathCatalog.IsEqualOrDescendant(subtree, normPath)))
                    {
                        return new PathGuardResult(
                            PathGuardDecision.BlockedBlacklist,
                            normPath,
                            longIoPath,
                            $"Path '{normPath}' intersects protected subtree '{subtree}'.");
                    }
                }

                if (ProtectedPathCatalog.IsProtectedInstallLocation(normPath, apps, env, out string? matchedApp))
                {
                    return new PathGuardResult(
                        PathGuardDecision.BlockedInstallLocation,
                        normPath,
                        longIoPath,
                        $"Path '{normPath}' intersects registered InstallLocation for '{matchedApp}'.");
                }
            }
            else
            {
                // Even for explicit sub-exceptions, ensure system/security directories are never touched
                foreach (string subtree in protectedSet.RecursiveProtectedSubtrees)
                {
                    if (IsExplicitSubExceptionParentContainer(subtree))
                    {
                        continue;
                    }

                    if (ProtectedPathCatalog.IsEqualOrDescendant(normPath, subtree))
                    {
                        return new PathGuardResult(
                            PathGuardDecision.BlockedBlacklist,
                            normPath,
                            longIoPath,
                            $"Path '{normPath}' intersects protected subtree '{subtree}'.");
                    }
                }
            }

            if (authoritativeRule.RequiresVersionAssertion)
            {
                VersionAssertionResult assertion = CleanupRuleCatalog.EvaluateVersionAssertion(
                    authoritativeRule,
                    normPath,
                    env,
                    apps,
                    _registryReader);

                if (!assertion.Passed)
                {
                    return new PathGuardResult(
                        PathGuardDecision.BlockedVersionAssertionFailed,
                        normPath,
                        longIoPath,
                        assertion.Reason);
                }
            }

            return new PathGuardResult(
                PathGuardDecision.Allowed,
                normPath,
                longIoPath,
                $"Allowed via catalog rule '{authoritativeRule.RuleId}'.");
        }

        // 6. ManualHeuristicCandidate evaluation (no sub-exceptions permitted)
        if (ProtectedPathCatalog.IsPersonalPath(normPath, env))
        {
            return new PathGuardResult(
                PathGuardDecision.BlockedBlacklist,
                normPath,
                longIoPath,
                $"Manual candidate '{normPath}' is inside a protected personal directory.");
        }

        if (ProtectedPathCatalog.IsProtectedBrowserStatePath(normPath) ||
            IsBrowserUserDataOrProfileContainer(normPath))
        {
            return new PathGuardResult(
                PathGuardDecision.BlockedBlacklist,
                normPath,
                longIoPath,
                $"Manual candidate '{normPath}' targets or contains protected browser user data.");
        }

        if (ProtectedPathCatalog.IsProtectedIdeDynamicCachePath(normPath, env))
        {
            return new PathGuardResult(
                PathGuardDecision.BlockedBlacklist,
                normPath,
                longIoPath,
                $"Manual candidate '{normPath}' is inside a protected IDE cache directory.");
        }

        foreach (string subtree in protectedSet.RecursiveProtectedSubtrees)
        {
            if (ProtectedPathCatalog.IsEqualOrDescendant(normPath, subtree) ||
                ProtectedPathCatalog.IsEqualOrDescendant(subtree, normPath))
            {
                return new PathGuardResult(
                    PathGuardDecision.BlockedBlacklist,
                    normPath,
                    longIoPath,
                    $"Manual candidate '{normPath}' intersects protected subtree '{subtree}'.");
            }
        }

        if (ProtectedPathCatalog.IsProtectedInstallLocation(normPath, apps, env, out string? manualMatchedApp))
        {
            return new PathGuardResult(
                PathGuardDecision.BlockedInstallLocation,
                normPath,
                longIoPath,
                $"Manual candidate '{normPath}' intersects registered InstallLocation for '{manualMatchedApp}'.");
        }

        if (!request.ExplicitUserConfirmed)
        {
            return new PathGuardResult(
                PathGuardDecision.BlockedHighRiskManualOnly,
                normPath,
                longIoPath,
                "Manual/heuristic candidate requires explicit user confirmation before execution.");
        }

        return new PathGuardResult(
            PathGuardDecision.Allowed,
            normPath,
            longIoPath,
            "Allowed manual/heuristic candidate after explicit user confirmation.");
    }

    private static bool IsExplicitSubExceptionParentContainer(string subtree)
    {
        return subtree.EndsWith(@"\pnpm\store", StringComparison.OrdinalIgnoreCase) ||
               subtree.EndsWith(@"\Doubao\User Data\sandbox_runtime", StringComparison.OrdinalIgnoreCase) ||
               subtree.EndsWith(@"\Doubao\User Data\pip_runtime", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsBrowserUserDataOrProfileContainer(string normalizedPath)
    {
        string[] segments = normalizedPath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < segments.Length; i++)
        {
            if (string.Equals(segments[i], "User Data", StringComparison.OrdinalIgnoreCase))
            {
                if (i == segments.Length - 1)
                {
                    return true;
                }

                if (i == segments.Length - 2 &&
                    (string.Equals(segments[i + 1], "Default", StringComparison.OrdinalIgnoreCase) ||
                     segments[i + 1].StartsWith("Profile ", StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
