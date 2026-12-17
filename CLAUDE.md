# CLAUDE.md

This file provides guidance to Claude Code when working with this codebase.

## Project Overview

CHOAM is a CLI tool for managing melange build specifications and securing software supply chains in the Chainguard/Wolfi ecosystem. It provides automated dependency updates and vulnerability scanning through a processor-based architecture.

**Core Capabilities:**
- Multi-source update detection (GitHub, Git, release-monitoring.org)
- Security vulnerability scanning with OSV database integration
- Pipeline-based updates with comment-preserving YAML processing
- Supply chain security for container-optimized Linux distributions

**Ecosystem Context:**
- **Melange**: APK package builder that CHOAM manages
- **Wolfi**: Container-optimized Linux distribution using CHOAM
- **OSV database (api.osv.dev)**: Vulnerability data source, queried by a small choam client (`internal/scan/osv.go`: lenient decoding, ctx-aware retries) over the official osv.dev binding message types
- **omnibump**: Multi-ecosystem (Go/Rust/Java) dependency-bump tooling backing the `bump` command

## Architecture

**Core Layers:**
1. **CLI Layer** (`cmd/`, `main.go`): Cobra-based commands (check, update, bump — with `gobump` retained as an alias)
2. **Processor Layer** (`internal/processor/`): Modern processing architecture with pipeline stages
3. **Service Clients**: GitHub, Git, Anitya integrations with interface-based design
4. **Business Logic**: Update engine, multi-ecosystem bump system, YAML configuration

**Key Architectural Patterns:**
- **Processor Pattern**: Unified processing interface with extensible stage system
- **Interface Segregation**: Clean client interfaces in `internal/*/types.go`
- **Comment-Preserving YAML**: Maintains formatting, comments, and structure
- **Pipeline Composition**: Configurable pipelines (git-checkout, go/build, bump, go/bump)
- **Change Tracking**: Comprehensive tracking with rollback capabilities
- **Security-First Design**: Vulnerability scanning throughout update process

## Essential Navigation Map

### CLI Entry Points
- `main.go:12` - Application bootstrap (Execute command)
- `cmd/root.go:33` - `NewRootCmd()` base command constructor
- `cmd/root.go:55` - `collectMelangeFiles()` YAML discovery
- `cmd/check.go:15` - `NewCheckCmd()` update detection command
- `cmd/update.go:16` - `NewUpdateCmd()` apply updates command
- `cmd/bump.go:19` - `NewBumpCmd()` vulnerability-bump command (`gobump` alias; flags: `--dry-run`, `--format`, `--backup-suffix`, `--no-validate`, `--no-typecheck`, `--simulation-timeout`, `--no-stdlib`, `--no-apk-advisories`, `--no-git-range`, `--fail-on-residual`)
- `cmd/bump.go:51` - `runBump()` vulnerability scan/apply logic; exits non-zero (`ErrBumpFailed`) when any file errors; `summarizeBumpResults()` feeds both table and JSON/YAML (results keyed by file path)

### Core Processing Architecture
- `internal/processor/processor.go:12` - `Processor` interface definition
- `internal/processor/processor.go:76` - `BaseProcessor` struct
- `internal/processor/stages/file.go` - YAML I/O with backup operations
- `internal/processor/stages/validation.go` - Configuration integrity validation
- `internal/processor/stages/epoch.go` - Epoch management and updates

### Vulnerability Bumping (bump)
- `internal/gobump/processor.go` - `NewProcessor()` constructor
- `internal/gobump/doc.go` - package doc: which files are generic and which are Go-only (`go_*.go`)
- `internal/gobump/run.go` - `ProcessFile()` per-file entry point
- `internal/gobump/pipeline.go` - `NewPipeline()` assembly, `Applier`, epoch hooks/comment
- `internal/gobump/analyze.go` - language-agnostic analysis (`VulnerabilityChecker`, per-modroot fetch/scan, security-fix/hygiene recording, coordinate helpers)
- `internal/gobump/reconcile.go` - language-agnostic reconcile of desired deps into bump/go-bump steps (plan/apply edits, coalesce modroots)
- `internal/gobump/go_simulate.go` + `internal/simulate/` (Go-only) - bump simulation (proves candidate sets resolve, cover advisories and type-check with a real go toolchain)
- `internal/simulate/hygiene.go` - scanner-hygiene ("bump when free") pass: a linked module whose advisories' vulnerable packages are not linked is raised anyway only when free (final go.mod changes by that module alone, no newer dependency Go, type-checks, rescan clean); reported as `hygiene_bumps`/HYGIENE column, never as a security fix; a hygiene pin already in the spec (`Candidate.Pinned`) is kept even when not free (free gates only new bumps; reported as `not_free`, -v "kept existing pin"), unless it does not apply, breaks type-check or the rescan
- `internal/gobump/discovery.go` + `internal/gobump/go_discovery.go` (Go-only parts: `go/install`, build tags, GOARCHes) - analysis units from `go/build`, `go/install` (unversioned only; `go/install pkg@version` ignores the checkout's go.mod, so it is reported, not bumped), `cargo/build`, bump steps and annotations (`choam/bump-<language>` modroots; `choam/bump-go-packages` declares the build packages of modroot `.` for a spec that builds through a raw `runs:` script); derives the build target the simulation evaluates: GOARCHes from `package.target-architecture` (empty/`all` = amd64+arm64) and the spec's build environment (`CGO_ENABLED` step > package > melange default 1; GOEXPERIMENT from go/build's `experiments` input; GOFLAGS `-tags` only for build-step-less roots) - whatever is not mirrored is reported as a `build:` message
- `internal/simulate/gotool.go` `targetBuildEnv()` - the single build environment (GOOS=linux, GOARCH, the spec's CGO_ENABLED, GOEXPERIMENT) for `Linked`, `LinkedStd` and `Typecheck`; neither needs a C toolchain, so there is no CGO fallback: reachability is the union over the target arches (concurrent `go list -deps`); every `Typecheck` trial (baseline, gate, hygiene) type-checks all target arches in order and merges them into one verdict (a failure only on a later arch is prefixed `GOARCH=<arch>:`); later arches mostly hit the cache
- `internal/simulate/gotool.go` `listDeps()`/`parseDeps()` - `Linked`/`LinkedStd` walk with `go list -e -deps -json` and inspect every package's `Error`/`DepsErrors`: an unmatched `//go:embed` pattern (`no matching files found` / `contains no embeddable files`, files generated at build time) is tolerated and reported (`Linkage.Embeds`, -v message); any other load error fails reachability OPEN with the first offending package as the cause - surfaced at default verbosity as a `Note <pkg>: artifact linkage unavailable (...)` line and the `notes` JSON/YAML key (`Result.Notes`). Nothing is generated in the checkout (no placeholder files, no spec scripts); the type-check gate's baseline-failing packages (its blind spot) are a -v message
- `internal/simulate/gotool.go` `parseModules()` - `ListModules`/`DepGoVersions` read `go list -m -e -json all` (plain `go list -m` aborts on the first unloadable module): a module that fails to load at a placeholder version (`v0.0.0` or the zero pseudo-version - what a consumer of k8s.io/kubernetes inherits for its staging modules, whose replaces do not apply to it) is skipped, since the real build never loads a module no package of which is imported (a linked one fails tidy instead); any other load error fails closed, a network one as `ErrInfrastructure`. The skip is a debug log only; `TestGoToolchain_ListModulesPlaceholders` pins it to the real go tool's output offline
- `internal/simulate/engine.go` - apply engines: `uses: bump` steps (and new steps) simulate with the linked omnibump's `golang.DoUpdate` behind its CLI's raw-go.mod filter; `uses: go/bump` steps keep the gobump model (both honour `tidy: false`)
- `internal/simulate/loop.go` - `RunLoop()` and its phases; topic files `loop_apply.go` (apply/tidy/get failure handling; a tidy failure drops floors a CVE pin's go.mod implies before shedding any pin; tidy-shed candidates are retried one at a time once the graph tidies, keeping those that still tidy), `loop_reach.go` (reachability), `loop_scan.go` (scan findings, residuals), `loop_minimise.go`, `loop_gate.go` (type-check gate: per-arch baseline, all-arch trials, repair fixpoint), `loop_trace.go` (trial/repair logging)
- `internal/simulate/typecheck.go` - in-process go/types engine behind `Typecheck`: file selection from `go list -e -deps`, per-package cache keyed by the dependencies' API hashes (a bump rechecks only what actually changed; keys are arch-independent, so later arches mostly hit)
- `internal/simulate/loop_minimise.go` `minimise()` - effect-based redundancy removal on the final set: an entry is dropped when it matches/regresses upstream or the engine's final go.mod is identical without it (written deps carry only entries that do work; no co-update declaration); spec pins with no advisory are kept until redundant (never shed for lacking one, nor for being unlinked)
- `internal/gobump/go_migrate.go` - automatic `uses: go/bump` -> `uses: bump` migration planning and editing (drops `go-version`, adds `go-package` pins; skipped for `work: true`/unvalidated steps)
- `internal/gobump/go_pin.go` + `internal/gobump/go_pin_stage.go` - `go-package` toolchain pin parsing and raising on `go/build`/`go/install` steps
- `internal/gobump/go_version_fallback.go` + `internal/gobump/go_fallback_stage.go` - best-effort `go-version` proxy fallback used under `--no-validate`
- `internal/gobump/apk_advisory.go` - apk-advisory pure logic: fixed-epoch (`-rN`) parsing, proven/first-party classification, epoch target
- `internal/gobump/apk_advisory_stage.go` - `apk_advisories` stage: queries the package's own Chainguard/Wolfi advisories, aligns the epoch, records first-party alerts (`PATCH-NEEDED`)
- `internal/gobump/go_stdlib.go` + `internal/gobump/go_stdlib_stage.go` - Go stdlib staleness check and epoch-bump trigger (`--no-stdlib` to disable); `resolveRebuildVersions()` resolves the rebuild Go toolchain independently of git (`StdlibRebuildGoVersions`, the apk stage's stdlib proof)
- `internal/gorelease/` - Go release index (latest stable release as-of a time / available now), backed by the module proxy's `golang.org/toolchain` pseudo-module
- `internal/goversion/` - bare Go version comparison/parsing helpers shared across the above
- `internal/git/local.go` - `LastCommitInfo()` last-commit-time/dirty/shallow lookup used by the stdlib staleness idempotency guard (a dirty/untracked/non-git file skips only the staleness trigger, not the rebuild-toolchain resolution)
- `internal/ecosystem/` - per-language `Ecosystem` implementations (`golang/`, `rust/`, `java/`) behind a self-registering plugin registry
- `internal/ecosystem/rust/` - a crate locked at several Cargo.lock versions gets one deps entry per vulnerable locked version, `name@<locked>=<fix>` (omnibump keys plain `name@v` entries by name, so they would overwrite each other); a single-version crate keeps `name@fix`. The scan keys crates.io fixes by locked version, and `ecosystem.SplitDep` splits the pinned form into coord `name@<locked>`
- `internal/ecosystem/fetcher.go` - remote manifest fetching (go.mod/Cargo.lock/pom.xml)
- `internal/scan/vulnerability.go` - `NewVulnerabilityScanner()` OSV scanner (language-agnostic `ScanPackages`; fails closed on incomplete pages or advisory lookups)
- `internal/scan/osv.go` - minimal api.osv.dev client (querybatch + vulns/{id})
- `internal/scan/gitrange.go` - git-range advisories: proxy origin commit -> OSV commit query, fix resolved from release tags
- `internal/scan/cache.go` - Vulnerability result caching (ecosystem-qualified keys)

### Service Clients
- `internal/github/client.go` - GitHub API client with rate limiting
- `internal/git/client.go` - Git operations using go-git
- `internal/anitya/client.go` - Release-monitoring.org integration

### YAML & Configuration
- `internal/config/loader.go` - Comment-preserving YAML loader
- `internal/config/renderer.go` - Formatted YAML output
- `internal/types/types.go` - Core data structures and types

### Update Detection & Processing
- `internal/updater/orchestrator.go:41` - `NewOrchestratorWithTimeout()` update coordinator
- `internal/updater/processor.go:24` - `NewUpdaterProcessor()` update processor
- `internal/updater/pipeline.go` - Pipeline composition and execution
- `internal/updater/version.go` - Semantic version comparison and handling
- `internal/updater/filter.go` - Update filtering logic

## Environment Setup

```bash
# Required tokens
export GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxx
export ANITYA_TOKEN=your-anitya-token-here

# Go environment
export GO111MODULE=on
export GOPROXY=https://proxy.golang.org,direct
```

## Installation Methods

For development, build from source. For users/deployment:

```bash
# Homebrew (recommended for macOS/Linux)
brew trust isometry/tap   # once, required on Homebrew >= 6
brew install isometry/tap/choam

# Go install
go install github.com/isometry/choam@latest
go run github.com/isometry/choam@latest bump ./packages/   # one-off run, built with the newest Go

# From source (development)
make deps && make build
```

## Development Workflow

### Building & Dependencies
```bash
make deps          # Install dependencies (go mod download + tidy)
make build         # Build binary (output: ./choam)
make install       # Install binary to $GOPATH/bin
make clean         # Remove build artifacts (choam, coverage.out, coverage.html)
```

### Testing
```bash
# Run all tests
make test          # Run all tests with verbose output

# Run tests with specific options
make test-short    # Skip slow tests (uses -short flag)
make test-race     # Run with race detector

# Coverage reports
make test-coverage          # Generate coverage.html report
make test-coverage-detailed # Show per-package coverage breakdown

# Test specific package
make test-package PKG=internal/scan      # Test just the scan package
make test-package PKG=internal/gobump    # Test just the gobump package

# Direct go test commands
go test -v ./...                         # All tests verbose
go test -run TestVulnerabilityScanner ./internal/scan  # Specific test
go test -short -v ./internal/processor/...             # Package subtree
```

### Code Quality
```bash
make fmt           # Format code (go fmt ./...)
make lint          # Lint code (requires golangci-lint)
make help          # Show all available make targets

# Quick validation before commit
make fmt && make lint && make test
```

### Running CHOAM
```bash
# Check for updates
./choam check ./packages/                 # Check directory
./choam check package.yaml                # Check single file
./choam check --dry-run ./packages/       # Dry run (no API calls)
./choam check --format json ./packages/   # JSON output

# Apply updates
./choam update ./packages/                # Apply available updates
./choam update --force ./packages/        # Force update even if risky

# Fix dependency vulnerabilities via bump pipeline steps
./choam bump ./packages/                  # Scan and fix (simulation needs a go toolchain)
./choam bump --no-validate ./packages/    # Skip simulation (no toolchain required)
./choam bump --no-typecheck ./packages/   # Simulate but skip the type-check gate
./choam bump --no-stdlib ./packages/      # Skip the Go stdlib staleness/epoch-bump check
./choam bump --no-apk-advisories ./packages/  # Skip the Chainguard/Wolfi apk advisory epoch alignment
./choam bump --no-git-range ./packages/   # Skip the git-range advisory pass (needs the module proxy)

# Verbosity control (available for all commands)
./choam check -v ./packages/              # Info level
./choam check -vv ./packages/             # Debug level

# Global flags available for all commands
./choam check --http-timeout 30s ./packages/  # Custom HTTP timeout
```

## Common Extension Points

**Adding New Update Sources:**
1. Create client in `internal/newservice/` (client.go, types.go, tests)
2. Implement service interface from types
3. Integrate to `internal/updater/orchestrator.go`
4. Update `internal/config/loader.go` for new config

**Adding Pipeline Stages:**
1. Create stage in `internal/processor/stages/`
2. Implement processor interface
3. Register in pipeline
4. Add tests

**Adding Vulnerability-Bump Ecosystems:**
1. Create `internal/ecosystem/<lang>/` implementing `ecosystem.Ecosystem`, self-registering via `init()`
2. Blank-import it from `internal/gobump/ecosystems.go`
3. Extend `internal/scan/vulnerability.go` if the ecosystem needs its own version comparator

## Critical Development Guidelines

**Code Quality:**
- Run `make lint` before committing (must pass)
- Maintain ≥80% test coverage for new code
- Preserve YAML comments in all YAML operations
- Follow Go conventions (gofmt, interfaces, error handling)

**Security:**
- Validate all external inputs (YAML configs, API responses)
- Use secure HTTP clients with proper timeouts
- Never log API tokens or secrets
- Run `choam bump` on dependency updates

**Performance:**
- Profile before optimizing
- Cache expensive operations (network, file I/O)
- Use streaming for large files
- Implement graceful timeouts on external calls

**Testing:**
- Write tests with new functionality
- Test error conditions thoroughly
- Mock external dependencies via interfaces
- Validate security fixes with known vulnerabilities

## Key Technical Considerations

**YAML Comment Preservation:**
- Critical requirement throughout YAML processing
- Check `internal/config/loader.go` and `renderer.go` for issues
- Test with complex melange files containing varied comment styles

**Processor Pattern:**
- Modern architecture for all new functionality
- Provides change tracking, version management, error handling
- Extensible via pipeline stages

**Vulnerability Scanning:**
- Security is highest priority
- OSV database integration via `internal/scan/vulnerability.go`
- Advisory records are fetched into the shared per-run `VulnerabilityCache` concurrently (`PrefetchAdvisories`, at most `osvFetchConcurrency` = 8 in flight, one request per ID via singleflight); it is only a warm-up - the ordered hydration pass still decides results and errors, so scans fail closed exactly as before
- Git-range advisories (`internal/scan/gitrange.go`): CNA records that reach OSV only as GIT commit ranges with no Go package (e.g. HashiCorp's go-getter CVEs) never match a package@version query. For every non-private Go module at its repo root (the module proxy's `.info` `Origin.Subdir` is empty; submodules of a monorepo would inherit the whole repo's advisories, so they are skipped) the scan queries OSV by the proxy's `Origin.Hash` commit, drops anything a package-scoped record already covers (`fixAccumulator.known`: IDs and aliases) or that names a Go package, and resolves the fix as the first same-major release cut from one of the record's fixed commits, else the first whose commit OSV no longer matches. Findings carry no vulnerable imports (linked whenever the module is) and `database_specific.source` = `osv-git-range`. Origins, version lists and commit hits are cached in `VulnerabilityCache`; a proxy 4xx skips the module, a transport/5xx failure fails the scan closed; `--no-git-range` (or `GOPROXY=off|direct`) disables the pass. `+incompatible` releases count as later versions. The scan logs a match at debug level only (it repeats on every simulation rescan); the per-package report names each one once (`gitRangeMessages`, `-v`)
- Private modules: a spec's `environment.environment` GOPRIVATE/GONOPROXY/GONOSUMDB/GOINSECURE are unioned with the process env per spec (`goproxy.WithSpecEnv` in `ProcessFile`; read via `goproxy.Getenv`/`Environ`) and apply to the OSV/git-range/go-version-fallback private skips and every go subprocess (`runEnvTimeout`, omnibump via `omnibumpEnv`); those subprocesses also get a `credential.https://github.com.helper` from `GITHUB_TOKEN` via `GIT_CONFIG_*` env (`git.CredentialEnv`; the token stays in the env, never argv/file/config value)
- Minimal fix strategy to reduce update impact; choam never proposes a major-version raise of its own (v1 -> v2, `+incompatible`; REVIEW residual), with one exception: a same-path v0 -> v1 graduation (no `/vN` or gopkg.in path major) that is a security fix for a linked advisory is raised when the type-check gate is on (`gatedV0ToV1`, `internal/simulate/loop_scan.go`) - the gate proves it or relaxes it to the highest v0 fix rung, and a surviving one is reported as a default-verbosity note (`ModrootResult.MajorRaises`); with `--no-typecheck` it stays a REVIEW residual. Hygiene bumps never cross a major. In addition, an existing spec pin that crosses a major of a module go.mod already has - same module path, a version the path admits - is kept (`pinnedCrossMajor`, `internal/ecosystem/golang/analyzer.go`); the toolchain and type-check gate still decide whether it holds. A `/vN` path change is a different module, never a pin
- Reported advisory IDs are CVE-first (`scan.PreferredID`; `Vulnerability.Aliases` retained); the epoch is aligned to proven Chainguard/Wolfi apk advisories (`--no-apk-advisories` to disable) and never raised past an advisory not proven fixed (a rerun with no bump actions still runs the simulation when such an advisory shares an upstream ID with a pristine Go dependency advisory - `apkProofWanted` - since only the simulation proves the spec's existing deps fix it; hygiene pins already in the spec count as fixing their advisories, not only ones this run writes - `shippedHygieneIDs`); an advisory whose upstream records affect only modules outside the analysed dependency graph is `not-applicable` (cannot ship, so it never blocks and the epoch may align with it)
- Epoch management tied to actual fixes (security fixes, scanner-hygiene bumps or stdlib rebuilds) and to any other edit this run writes to the build inputs (`Processor.buildInputsChanged`: parsed original vs current YAML minus `package.epoch`; comment-only rewrites do not count)
- `choam/bump-exclude-reason` package annotation (`excludeAnnotation`, set in `ProcessFile` as `Processor.ExcludedReason`) opts a spec out of everything except Go stdlib rebuild epoch bumps: `VulnerabilityChecker`, `ApkAdvisoryStage` and `StdlibStage`'s fallback checkout gate on it, so `VulnerabilityAnalysis` stays nil and the downstream gates turn off; reported as `EXCLUDED` / `PackagesExcluded` (not a skip, not an action); empty value = `no reason given`
- A module's security target is the highest fix among its LINKED advisories;
  advisories in unlinked packages of a linked module are info (UNLINKED) and
  at most a scanner-hygiene bump (`internal/simulate/hygiene.go`), never a
  security fix: no go-package pin raise, no module added, shed when not free

**Type-check gate (`internal/simulate/typecheck.go`, `loop_gate.go`; `--no-typecheck` to disable):**
- Checks the go/build packages in process with go/types; nothing is compiled
- cgo files are checked with `FakeImportC`: errors in expressions using C
  types are not caught, and `cgoArtefact` drops the follow-on "invalid
  type/operand" errors (pinned by `TestTypecheck_CgoLimitation_CTypedErrorNotCaught`)
- An unmatched `//go:embed` is not a baseline failure (embeds are not
  resolved), so `GateUnchecked` counts can shrink
- Fails closed with `ErrToolchainTooNew` when choam's go/types is older than
  the toolchain or any module's go directive; remedy: run a choam built with
  a newer Go, e.g. `go run github.com/isometry/choam@latest` (works because
  go.mod has no replace/exclude directives - guarded by `TestGoModRunnable`
  in `main_test.go`)
- The cache is in memory, lives for one spec and is never evicted

**Logging (`internal/logging`):**
- `ctx context.Context` is the first parameter on every function that logs,
  does I/O, runs a subprocess, or makes a network call - no bare
  `slog.Debug/Info/Warn/Error` calls; `make lint` enforces this (forbidigo in
  `.golangci.yml`, with narrow `//nolint:forbidigo` exemptions at the handful
  of genuinely pre-per-file sites, e.g. `cmd/bump.go`'s "found N files"
  announcement before any file's processor exists).
- The per-file logger rides on `ctx`, not a separate parameter: call
  `logging.From(ctx)` to log, `logging.Into(ctx, logger)` to seed a fresh
  logger (replaces whatever ctx carried - never call it to add attributes),
  and `logging.With(ctx, "key", val, ...)` to layer attributes as ctx
  descends a call chain (the safe way to extend, since it reads the current
  logger before replacing). `logging.ForFile(path)` covers the moment before
  a `processor.Processor` exists (e.g. a read/parse failure).
- `processor.Pipeline.Execute` seeds ctx once with the processor's logger,
  then layers `stage`/`stage_index` per stage before calling any stage
  method - a stage should never re-derive `stage` itself (duplicates the
  key; `internal/updater/orchestrator_test.go`'s
  `TestProcessPackageCheck_LogsCarryFileAttributionNoDuplicateKeys` guards
  against regressing this).
- Attribute vocabulary: `file` = melange spec path (always, never a
  manifest/build-file name - see `manifest` below), `package` = melange
  package name, `pipeline` = the `processor.Pipeline` name, `stage`/
  `stage_index` = current pipeline stage, `modroot`/`language` = current
  bump-analysis modroot/language, `manifest` = ecosystem manifest basename
  (go.mod/go.sum/Cargo.lock/pom.xml).
- Two independent, intentionally separate channels: `slog` via ctx is the
  chronological operational stream (stderr, gated by `-v`/`-vv`);
  `processor.Processor.AddMessage` is the per-package user-facing report
  (stdout, grouped after the results table, shown at `-v`). Don't try to
  unify them - some sites intentionally log and message the same fact for
  different audiences.
- Ctrl+C actually cancels a run (`main.go` wires `signal.NotifyContext` into
  `cmd.ExecuteContext`). Check `ctx.Err()` before falling back to a
  best-effort degrade (see `SimulationStage.degrade`,
  `StdlibStage.skipWarn`) - a cancellation must propagate, not be
  misreported as an ordinary tool failure.

## Important Reminders

- **Edit over create**: Always prefer editing existing files over creating new ones
- **Testing**: Run `make lint` and `make test` before considering work complete
- **Navigation**: Use the file:line references in this guide for efficient code navigation
- **Architecture**: Focus on the processor pattern when adding new functionality
- **Security**: Vulnerability scanning is highest priority - treat security issues accordingly
- **YAML preservation**: All YAML operations must maintain formatting and comments
- **Go version**: Project requires Go 1.26.4 or later (match go.mod)
- **Command visibility**: the `bump` command is fully supported and visible in `--help` (`gobump` is kept as a compatibility alias)