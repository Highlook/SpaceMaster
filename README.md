# SpaceSniffer Cleaner v2.0.0

A self-contained portable Windows (`win-x64`) desktop GUI and headless CLI toolkit for computer repair technicians to deeply diagnose and safely clean target drives (system and data drives) on Windows 10/11 PCs.

---

## What's New in v2.0.0

- **Centralized Versioning (`2.0.0`)**: Defined via [Directory.Build.props](Directory.Build.props) and surfaced in both WPF title/header badge and CLI `--version`.
- **Technician-Grade Built-In Scan Engine**:
  - Three scan profiles: **Quick (`quick`)**, **Deep (`deep`)**, and **Exhaustive (`exhaustive`)**.
  - Single-pass streaming metadata inventory independent of external SpaceSniffer exports (`MoveNext`-safe error isolation, 3-state reparse point detection, cloud placeholder skip without triggering downloads, no 50/300 item truncation).
  - Data-drive relocated/custom cache attribution with anti-false-positive structure checks, small-file cluster aggregation (by size and file count), download fragment/active-write detection, and honest space accounting (`CoveragePercent`, sparse savings, hard-link dedup, conflict detection).
- **Hardened Cleanup Safety (P0/P1 Regressions Fixed)**:
  - Volume identity (`GUID` + serial) & session generation guard — switching drives, cancelling scans, or swapping removable volumes invalidates stale plans immediately.
  - Per-file manifest expansion with protected subtree pruning (`WeChat Files`, personal folders, browser state, IDE caches, registered `InstallLocation`, reparse points, and user exclusions); unclassified large directories are read-only.
  - Unified selection store preventing cross-tab double counting and enforcing at least one retained physical copy per duplicate group.
  - Hard rejection of mixed "Move to Recycle Bin" + "Empty Recycle Bin" batches on the same drive.
  - Read-only plan review strictly separated from execution confirmation (default `MoveToRecycleBin`, no `IsDefault` on confirm button, retention policies for temp/log/dump files, partial audit reports on mid-run cancellation).
- **Extended Rule Packs & Detectors**:
  - Extended packs across browsers/WebView2, messaging/office, Adobe/OBS, games/GPU, and dev tools (all unselected & confirmation-gated).
  - Read-only detector for virtual disks (`VHDX`/`WSL2`/`Docker`/emulators) and local AI models (`Ollama`/`HuggingFace`/`LM Studio`/`ComfyUI`, hard-link deduplicated).
  - Duplicate directory grouping (`ExactMatch` vs `PartialOverlap`) and 4-sentence technician explanations.
- **Snapshots, Customer Isolation & Redacted Reports**:
  - Volume snapshot diffing with strict comparability checks (`VolumeId`, `CanonicalRoot`, `RulesVersion`, elevation).
  - Customer/volume-isolated exclusions & technician config persistence.
  - Redacted client-friendly Markdown summary reports and full technical JSON exports.

---

## Architecture

```text
spacesniffer_cleaner/
├── Directory.Build.props                 # Centralized v2.0.0 versioning
├── SpaceSnifferCleaner.sln
├── build/
│   └── publish-portable.ps1              # Self-contained win-x64 portable bundler
├── src/
│   ├── SpaceSnifferCleaner.Core/         # Pure .NET 8 engine (zero 3rd-party NuGet deps)
│   │   ├── Models/                       # DTOs, ScanProfile, VolumeIdentity, interfaces
│   │   ├── Safety/                       # PathGuard (3-state reparse), ProtectedPathCatalog, native metadata
│   │   ├── Rules/                        # CleanupRuleCatalog, ExtendedRulePacks
│   │   ├── SpaceSniffer/                 # Locator, export parser, process runner
│   │   ├── Analyzers/                    # Inventory engine, app discovery, DISM, dup/dead, AI/VM, snapshot diff
│   │   └── Execution/                    # Selection/plan engine, Recycle Bin COM, executor, audit/report writers
│   ├── SpaceSnifferCleaner.App/          # WPF GUI (`SpaceSnifferCleaner.exe`)
│   └── SpaceSnifferCleaner.Cli/          # Read-only diagnostic & dry-run CLI (`SpaceSnifferCleaner.Cli.exe`)
└── tests/
    ├── SpaceSnifferCleaner.Tests/        # Core & CLI xUnit suite (197 unit + integration tests)
    └── SpaceSnifferCleaner.App.Tests/    # WPF ViewModel & dialog safety xUnit suite (6 tests)
```

---

## Build, Test & Portable Publish

```powershell
# Build entire solution (Release)
dotnet build .\SpaceSnifferCleaner.sln -c Release

# Run automated unit tests (excluding real-drive integration tests)
dotnet test .\SpaceSnifferCleaner.sln -c Release --no-build --filter "FullyQualifiedName!~RealDriveDryRunTests&FullyQualifiedName!~SpaceSnifferRunner_KillsProcessTreeOnTimeout_WhenExecutableAvailable"

# Publish self-contained portable v2 bundle to an isolated folder
powershell -ExecutionPolicy Bypass -File .\build\publish-portable.ps1 -Configuration Release -Runtime win-x64 -OutputDir ".\dist\SpaceSnifferCleaner-v2-win-x64"
```

---

## CLI Usage (`SpaceSnifferCleaner.Cli.exe` — Read-Only)

| Flag | Description |
|---|---|
| `--scan` | Run non-destructive diagnostic scan on target drive |
| `--drive <LetterOrRoot>` | Target drive letter or root (e.g., `C` or `D:\`) |
| `--profile <mode>` | Scan profile: `quick` \| `deep` \| `exhaustive` |
| `--large-file-mib <int>` | Override large-file threshold (`>= 8` MiB) |
| `--duplicate-min-kib <n>` | Override duplicate minimum size threshold (`>= 64` KiB) |
| `--age-days <int>` | Override stale/old file age threshold (`>= 1` day) |
| `--dry-run` | Simulate cleanup plan without modifying disk or registry |
| `--filter <expr>` | Optional SpaceSniffer filter expression (e.g., `"*.log;>50mb"`) |
| `--report <jsonPath>` | Write full technical JSON scan & dry-run audit report |
| `--client-report <mdPath>` | Write redacted client-friendly Markdown summary report |
| `--baseline-in <path>` | Compare scan against an existing volume snapshot baseline |
| `--baseline-out <path>` | Save current volume snapshot baseline for future growth diff |
| `--no-spacesniffer` | Skip `SpaceSniffer.exe` export (built-in engine only) |
| `--no-duplicates` | Skip duplicate content hashing scan |
| `--no-dead-files` | Skip stale/old-file heuristics scan |
| `--no-dism` | Skip `DISM /AnalyzeComponentStore` check |
| `--require-elevation` | Exit with code `3` if not running as Administrator |
| `--version`, `-v` | Print CLI version (`2.0.0`) and exit |
| `--help`, `-h` | Show usage help |

**Exit Codes**: `0` = Success, `1` = Runtime / I/O failure, `2` = Invalid CLI arguments, `3` = Elevation required.
