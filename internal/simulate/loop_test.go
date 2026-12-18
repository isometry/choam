package simulate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/isometry/choam/internal/logging"
	"github.com/isometry/choam/internal/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/mod/semver"
)

// fakeToolchain models the go tool over an in-memory module graph: the
// resolved graph is base overlaid with every successful `go get` of the
// current apply attempt. Attempt boundaries are detected by call sequence: a
// ModTidy not directly preceded by a successful Get is an attempt-opening
// tidy and resets the applied set (the loop restores go.mod/go.sum right
// before it).
type fakeToolchain struct {
	base     map[string]string                                             // module -> version before any gets
	failGets map[string]error                                              // "module@version" -> error
	getErr   func(moduleAtVersion string, applied map[string]string) error // dynamic get failures
	tidyErr  func(applied map[string]string) error                         // invoked on attempt-closing tidy only
	pruned   map[string]bool                                               // modules `go mod tidy` removes from the graph
	capped   map[string]string                                             // module -> max version the tidied go.mod sustains

	// pruneUnless models a module whose require-block membership tracks
	// whether a SPECIFIC other candidate's `go get` actually ran in the
	// CURRENT attempt (unlike the static `pruned` above, which prunes the
	// same way every attempt, main-loop or trial): Requirements() excludes
	// the key module unless the value (trigger) module is present in
	// f.applied. Lets a test express "Y only becomes required because X's
	// closure pulls it in" - keyed off f.applied (reset every attempt, so
	// a trialApply that excludes X sees Y drop back out) while Y stays
	// resolvable via `base` regardless, exercising trialApply/scanTargets'
	// requirements-vs-resolved distinction - the exact thing the static
	// `pruned` set can't do, since it can't differ between a trial and the
	// main loop.
	pruneUnless map[string]string // module -> trigger module

	// getEffects models a get's transitive require changes, keyed by the
	// exact "module@version" argument: each listed module's applied version
	// is set alongside the got module itself - raised, or dragged back DOWN
	// (a real `go get` of a lower version downgrades modules that require a
	// higher one). Downgrades below base are not representable: baseGraph
	// overlays applied over base only when higher.
	getEffects map[string]map[string]string

	pristineReplaces map[string]ReplaceTarget // upstream go.mod replace directives

	// linked models `go list -deps` reachability: nil means "every module
	// in the current resolved graph is linked" (keeps reachability inert
	// for tests that don't care); linkedPkgs models the package-level set
	// (nil means unknown - package gates fail open); linkedErr makes
	// Linked fail (the loop must then fail open entirely).
	linked     []string
	linkedPkgs []string
	linkedErr  error
	// embeds are the tolerated go:embed gaps Linked reports.
	embeds []UnmatchedEmbed
	// linkedPkgsFn, when set, takes priority over linkedPkgs and computes
	// the package-level set from the current attempt's applied set (the
	// import graph changes with versions).
	linkedPkgsFn func(applied map[string]string) []string

	// depGoVersions models DepGoVersions' module -> go directive map;
	// depGoVersionsErr makes it fail (the loop must fail open: empty field,
	// no loop failure). depGoVersionsFn, when set, takes priority over both
	// and computes the answer from the current attempt's applied set - lets
	// a test assert the value differs between the full converged graph and
	// the type-check gate's adopted graph.
	depGoVersions    map[string]string
	depGoVersionsErr error
	depGoVersionsFn  func(applied map[string]string) (map[string]string, error)

	// linkedStd models LinkedStd's stdlib import-path set; linkedStdErr
	// makes it fail (the loop must fail open: nil field, no loop failure).
	// linkedStdFn, when set, takes priority over both and computes the
	// answer from the current attempt's applied set, mirroring
	// depGoVersionsFn.
	linkedStd    []string
	linkedStdErr error
	linkedStdFn  func(applied map[string]string) ([]string, error)

	applied  map[string]string
	replaced map[string]ReplaceTarget // replace edits of the current apply attempt
	lastCall string
	getLog   []string
	editLog  []string
}

func (f *fakeToolchain) Linked(ctx context.Context, dir string, _ BuildTarget) (Linkage, error) {
	modules, packages, err := f.linkedSets(ctx, dir)
	if err != nil {
		return Linkage{}, err
	}
	return Linkage{Modules: modules, Packages: packages, Embeds: f.embeds}, nil
}

func (f *fakeToolchain) linkedSets(ctx context.Context, dir string) (map[string]struct{}, map[string]struct{}, error) {
	if f.linkedErr != nil {
		return nil, nil, f.linkedErr
	}
	var packages map[string]struct{}
	linkedPkgs := f.linkedPkgs
	if f.linkedPkgsFn != nil {
		linkedPkgs = f.linkedPkgsFn(f.applied)
	}
	if linkedPkgs != nil {
		packages = make(map[string]struct{}, len(linkedPkgs))
		for _, pkg := range linkedPkgs {
			packages[pkg] = struct{}{}
		}
	}
	modules := make(map[string]struct{})
	if f.linked == nil {
		// Reachability-inert default: everything currently resolved is
		// linked. Preserve lastCall - this query must not perturb the
		// fake's apply-attempt boundary detection.
		lastCall := f.lastCall
		resolved, err := f.ListModules(ctx, dir)
		f.lastCall = lastCall
		if err != nil {
			return nil, nil, err
		}
		for module := range resolved {
			modules[module] = struct{}{}
		}
		return modules, packages, nil
	}
	for _, module := range f.linked {
		modules[module] = struct{}{}
	}
	return modules, packages, nil
}

func (f *fakeToolchain) DepGoVersions(_ context.Context, _ string) (map[string]string, error) {
	if f.depGoVersionsFn != nil {
		return f.depGoVersionsFn(f.applied)
	}
	if f.depGoVersionsErr != nil {
		return nil, f.depGoVersionsErr
	}
	return f.depGoVersions, nil
}

func (f *fakeToolchain) LinkedStd(_ context.Context, _ string, _ BuildTarget) (map[string]struct{}, error) {
	linkedStd, linkedStdErr := f.linkedStd, f.linkedStdErr
	if f.linkedStdFn != nil {
		linkedStd, linkedStdErr = f.linkedStdFn(f.applied)
	}
	if linkedStdErr != nil {
		return nil, linkedStdErr
	}
	if linkedStd == nil {
		return nil, nil
	}
	std := make(map[string]struct{}, len(linkedStd))
	for _, pkg := range linkedStd {
		std[pkg] = struct{}{}
	}
	return std, nil
}

func (f *fakeToolchain) ModTidy(_ context.Context, _ string) error {
	closing := f.lastCall == "get" || f.lastCall == "replace"
	f.lastCall = "tidy"
	if !closing {
		f.applied = make(map[string]string)
		f.replaced = make(map[string]ReplaceTarget)
		return nil
	}
	if f.tidyErr != nil {
		return f.tidyErr(f.applied)
	}
	return nil
}

func (f *fakeToolchain) Replace(_ context.Context, _ string, oldPath, newPath, version string) error {
	f.lastCall = "replace"
	if f.replaced == nil {
		f.replaced = make(map[string]ReplaceTarget)
	}
	f.replaced[oldPath] = ReplaceTarget{Path: newPath, Version: version}
	f.editLog = append(f.editLog, oldPath+"="+newPath+"@"+version)
	return nil
}

// activeReplaces returns the directives in effect: pristine overlaid with
// the current attempt's edits.
func (f *fakeToolchain) activeReplaces() map[string]ReplaceTarget {
	replaces := make(map[string]ReplaceTarget, len(f.pristineReplaces)+len(f.replaced))
	maps.Copy(replaces, f.pristineReplaces)
	maps.Copy(replaces, f.replaced)
	return replaces
}

func (f *fakeToolchain) Replaces(_ context.Context, _ string) (map[string]ReplaceTarget, error) {
	return f.activeReplaces(), nil
}

func (f *fakeToolchain) Get(_ context.Context, _ string, moduleAtVersion string) error {
	if err, ok := f.failGets[moduleAtVersion]; ok && err != nil {
		f.lastCall = "getfail"
		return err
	}
	if f.getErr != nil {
		if err := f.getErr(moduleAtVersion, f.applied); err != nil {
			f.lastCall = "getfail"
			return err
		}
	}
	idx := strings.LastIndex(moduleAtVersion, "@")
	module, version := moduleAtVersion[:idx], moduleAtVersion[idx+1:]
	f.lastCall = "get"
	f.applied[module] = version
	maps.Copy(f.applied, f.getEffects[moduleAtVersion])
	f.getLog = append(f.getLog, moduleAtVersion)
	return nil
}

// baseGraph is the module graph before replace directives: base overlaid
// with this attempt's successful gets.
func (f *fakeToolchain) baseGraph() map[string]string {
	resolved := maps.Clone(f.base)
	for module, version := range f.applied {
		if current, ok := resolved[module]; !ok || semver.Compare(version, current) > 0 {
			resolved[module] = version
		}
	}
	return resolved
}

func (f *fakeToolchain) ListModules(_ context.Context, _ string) (map[string]string, error) {
	f.lastCall = "list"
	resolved := f.baseGraph()
	// Replace directives win over MVS selection, mirroring how the real
	// ListModules reports Replace.Path@Replace.Version.
	for oldPath, target := range f.activeReplaces() {
		_, present := resolved[oldPath]
		if !present && oldPath != target.Path {
			continue // replaced module not in the graph at all
		}
		if target.Version == "" {
			delete(resolved, oldPath) // local filesystem target: skipped
			continue
		}
		if oldPath != target.Path {
			delete(resolved, oldPath)
		}
		resolved[target.Path] = target.Version
	}
	return resolved, nil
}

// Requirements models the tidied go.mod require list: the base graph minus
// tidy-pruned modules, with tidy-reverted version caps applied - and
// deliberately WITHOUT replace directives reflected (a replace-pinned
// module's require line stays at the MVS floor; that require-lags-replace
// gap is the load-bearing semantics this fake exists to model).
func (f *fakeToolchain) Requirements(_ context.Context, _ string) (map[string]string, error) {
	requirements := f.baseGraph()
	for module := range f.pruned {
		delete(requirements, module)
	}
	for module, trigger := range f.pruneUnless {
		if _, ok := f.applied[trigger]; !ok {
			delete(requirements, module)
		}
	}
	for module, capVersion := range f.capped {
		if version, ok := requirements[module]; ok && semver.Compare(version, capVersion) > 0 {
			requirements[module] = capVersion
		}
	}
	return requirements, nil
}

// fakeAdvisory affects versions in [introduced, fixed); empty introduced
// means "always"; empty fixed means "no released fix". imports optionally
// models the advisory's vulnerable-package metadata
// (scan.Vulnerability.VulnerableImports); severity, when set, is carried
// onto the vulnerability and (most severe wins) its module's bump.
type fakeAdvisory struct {
	module, id, introduced, fixed string
	severity                      string
	imports                       []scan.VulnerableImport
}

type fakeScanner struct {
	advisories []fakeAdvisory
	scans      int
}

func (f *fakeScanner) ScanPackages(_ context.Context, pkgs []scan.Package) (*scan.ScanResult, error) {
	f.scans++
	result := &scan.ScanResult{}
	bumps := make(map[string]*scan.SecurityBump)
	for _, pkg := range pkgs {
		for _, adv := range f.advisories {
			if adv.module != pkg.Name {
				continue
			}
			if adv.introduced != "" && semver.Compare(pkg.Version, adv.introduced) < 0 {
				continue
			}
			if adv.fixed != "" && semver.Compare(pkg.Version, adv.fixed) >= 0 {
				continue
			}
			result.Vulnerabilities = append(result.Vulnerabilities, scan.Vulnerability{
				ID: adv.id, Module: pkg.Name, Ecosystem: "Go",
				CurrentVersion: pkg.Version, FixedVersion: adv.fixed,
				Severity: adv.severity, VulnerableImports: adv.imports,
			})
			if adv.fixed == "" {
				continue
			}
			bump := bumps[pkg.Name]
			if bump == nil {
				bump = &scan.SecurityBump{Name: pkg.Name, Ecosystem: "Go", CurrentVersion: pkg.Version, FixedVersion: adv.fixed}
				bumps[pkg.Name] = bump
			}
			if semver.Compare(adv.fixed, bump.FixedVersion) > 0 {
				bump.FixedVersion = adv.fixed
			}
			bump.VulnIDs = append(bump.VulnIDs, adv.id)
			bump.Severity = mergeSeverity(bump.Severity, adv.severity)
		}
	}
	for _, name := range sortedKeys(bumps) {
		result.SecurityBumps = append(result.SecurityBumps, *bumps[name])
	}
	return result, nil
}

func newTestModuleDir(t *testing.T) string {
	t.Helper()
	return newTestModuleDirWithGo(t, "1.21")
}

// newTestModuleDirWithGo mirrors newTestModuleDir with a caller-chosen go
// directive, for exercising tidiedGoModern's >= 1.17 threshold. The fake
// ModTidy never rewrites the fixture go.mod (unlike the real toolchain,
// which tidies with -go=<host>), so the on-disk directive stays purely
// fixture-controlled for the lifetime of the test.
func newTestModuleDirWithGo(t *testing.T, goDirective string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/test\n\ngo "+goDirective+"\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.sum"), []byte(""), 0o644))
	return dir
}

// countingHandler is a minimal slog.Handler that counts records by message,
// for warn/info-once guard assertions.
type countingHandler struct {
	mu     sync.Mutex
	counts map[string]int
}

func (h *countingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *countingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.counts == nil {
		h.counts = make(map[string]int)
	}
	h.counts[r.Message]++
	return nil
}

func (h *countingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *countingHandler) WithGroup(string) slog.Handler      { return h }

func (h *countingHandler) count(msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.counts[msg]
}

// TestRunLoop_CancelledContext confirms apply's attempt loop checks ctx at
// the top of every attempt: without this, a cancellation mid-loop could burn
// several more attempts (restore/getSatisfied succeed regardless of ctx) and
// then report a misleading "module graph did not stabilize" instead of the
// real cancellation.
func TestRunLoop_CancelledContext(t *testing.T) {
	tc := &fakeToolchain{base: map[string]string{"example.com/mod": "v0.40.0"}}
	sc := &fakeScanner{}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := RunLoop(ctx, tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/mod", Version: "v0.45.0", FromCVE: true, VulnIDs: []string{"GO-1"}},
		},
	}, Options{})

	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.NotContains(t, err.Error(), "did not stabilize",
		"a cancellation must not be reported as attempt-budget exhaustion")
}

func TestRunLoop_RaisesToFixpoint(t *testing.T) {
	// The seed fixes GO-0001, but the rescan of the raised graph reveals
	// GO-0002 (introduced after the original version), requiring a second
	// iteration - the exact x/crypto v0.45.0-vs-v0.53.0 scenario.
	tc := &fakeToolchain{base: map[string]string{"golang.org/x/crypto": "v0.40.0"}}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "golang.org/x/crypto", id: "GO-0001", fixed: "v0.45.0"},
		{module: "golang.org/x/crypto", id: "GO-0002", introduced: "v0.42.0", fixed: "v0.53.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "golang.org/x/crypto", Version: "v0.45.0", FromCVE: true, VulnIDs: []string{"GO-0001"}},
		},
		Baseline: map[string]string{"golang.org/x/crypto": "v0.40.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, 2, result.Iterations)
	assert.Equal(t, []string{"golang.org/x/crypto@v0.53.0"}, result.FinalDeps)
	assert.Empty(t, result.Residuals)
	assert.Empty(t, result.RemainingVulnIDs)
}

func TestRunLoop_IterationCap(t *testing.T) {
	// Each raised version reveals the next advisory: with MaxIterations=2
	// the loop must stop and report the unvalidated target as a residual.
	tc := &fakeToolchain{base: map[string]string{"example.com/mod": "v0.40.0"}}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/mod", id: "GO-1", fixed: "v0.45.0"},
		{module: "example.com/mod", id: "GO-2", introduced: "v0.45.0", fixed: "v0.50.0"},
		{module: "example.com/mod", id: "GO-3", introduced: "v0.50.0", fixed: "v0.55.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
	}, Options{MaxIterations: 2})

	require.NoError(t, err)
	assert.False(t, result.Converged)
	assert.Equal(t, 2, result.Iterations)
	require.NotEmpty(t, result.Residuals)
	capResidual := result.Residuals[len(result.Residuals)-1]
	assert.Equal(t, "example.com/mod", capResidual.Module)
	assert.Contains(t, capResidual.Reason, "iteration cap")
}

func TestRunLoop_DropsUnresolvableCoUpdate(t *testing.T) {
	// The consul@v1.4.4 scenario: a coherence-only candidate whose `go get`
	// fails is sacrificed, and the CVE-backed candidate still lands.
	tc := &fakeToolchain{
		base: map[string]string{
			"github.com/hashicorp/consul":    "v1.0.0",
			"github.com/hashicorp/go-getter": "v1.5.0",
		},
		failGets: map[string]error{
			"github.com/hashicorp/consul@v1.4.4": errors.New("cannot find module providing package github.com/envoyproxy/go-control-plane/pkg/util"),
		},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "github.com/hashicorp/go-getter", id: "GO-GETTER-1", fixed: "v1.7.9"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "github.com/hashicorp/consul", Version: "v1.4.4"},
			{Module: "github.com/hashicorp/go-getter", Version: "v1.7.9", FromCVE: true, VulnIDs: []string{"GO-GETTER-1"}},
		},
		Baseline: map[string]string{
			"github.com/hashicorp/consul":    "v1.0.0",
			"github.com/hashicorp/go-getter": "v1.5.0",
		},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, []string{"github.com/hashicorp/go-getter@v1.7.9"}, result.FinalDeps)
	require.Len(t, result.Dropped, 1)
	assert.Equal(t, "github.com/hashicorp/consul", result.Dropped[0].Module)
	assert.Contains(t, result.Dropped[0].Reason, "unresolvable")
	assert.Empty(t, result.Residuals)
}

func TestRunLoop_CVECandidateUnresolvable(t *testing.T) {
	// A CVE-backed fix that fails to fetch at its exact version is never
	// retried at @latest nor promoted to a replace: with no lower fix rung it
	// becomes a residual carrying the fetch error.
	tc := &fakeToolchain{
		base:     map[string]string{"example.com/broken": "v1.0.0"},
		failGets: map[string]error{"example.com/broken@v1.2.0": errors.New("410 gone")},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/broken", id: "GO-BROKEN-1", fixed: "v1.2.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/broken", Version: "v1.2.0", FromCVE: true, VulnIDs: []string{"GO-BROKEN-1"}},
		},
		Baseline: map[string]string{"example.com/broken": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.FinalDeps)
	assert.Empty(t, result.FinalReplaces)
	require.Len(t, result.Residuals, 1)
	assert.Equal(t, "v1.2.0", result.Residuals[0].FixedVersion)
	assert.Contains(t, result.Residuals[0].Reason, "fix unresolvable: 410 gone")
	assert.NotContains(t, tc.getLog, "example.com/broken@latest")
	assert.Empty(t, tc.editLog, "no replace directive is ever created")
}

func TestRunLoop_UnresolvableFixStepsDownOneRung(t *testing.T) {
	// The fix ladder: v1.3.0 (GO-B) cannot be fetched, so the candidate
	// steps down to v1.2.0 (GO-A); only GO-B becomes a residual, and the
	// rescan never re-raises to the rejected version.
	tc := &fakeToolchain{
		base:     map[string]string{"example.com/lib": "v1.0.0"},
		failGets: map[string]error{"example.com/lib@v1.3.0": errors.New("unknown revision v1.3.0")},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/lib", id: "GO-A", fixed: "v1.2.0"},
		{module: "example.com/lib", id: "GO-B", fixed: "v1.3.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{{
			Module: "example.com/lib", Version: "v1.3.0", FromCVE: true, VulnIDs: []string{"GO-A", "GO-B"},
			Rungs: []Rung{{Version: "v1.3.0", VulnIDs: []string{"GO-B"}}, {Version: "v1.2.0", VulnIDs: []string{"GO-A"}}},
		}},
		Baseline: map[string]string{"example.com/lib": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, []string{"example.com/lib@v1.2.0"}, result.FinalDeps)
	require.Len(t, result.Residuals, 1)
	assert.Equal(t, []string{"GO-B"}, result.Residuals[0].VulnIDs)
	assert.Equal(t, "v1.3.0", result.Residuals[0].FixedVersion)
	assert.Contains(t, result.Residuals[0].Reason, "fix unresolvable")
	assert.Equal(t, []string{"GO-B"}, result.RemainingVulnIDs)
	assert.NotContains(t, tc.getLog, "example.com/lib@v1.3.0", "the rejected rung is never fetched successfully")
}

func TestRunLoop_InfrastructureFailureFailsClosed(t *testing.T) {
	// A transient go tool failure (network, proxy 5xx, per-command timeout)
	// is not a verdict on the candidate: the simulation fails with
	// ErrInfrastructure instead of shedding or residualising anything.
	for _, cause := range []error{
		errors.New("go: example.com/lib@v1.2.0: Get \"https://proxy.golang.org/example.com/lib/@v/v1.2.0.mod\": dial tcp: lookup proxy.golang.org: i/o timeout"),
		errors.New("go: example.com/lib@v1.2.0: reading https://proxy.golang.org/example.com/lib/@v/v1.2.0.info: 502 Bad Gateway"),
		fmt.Errorf("%w: timed out after 2m0s: go get: signal: killed", ErrInfrastructure),
	} {
		t.Run(cause.Error()[:20], func(t *testing.T) {
			tc := &fakeToolchain{
				base:     map[string]string{"example.com/lib": "v1.0.0"},
				failGets: map[string]error{"example.com/lib@v1.2.0": cause},
			}
			sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/lib", id: "GO-A", fixed: "v1.2.0"}}}
			result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
				Modroot:  ".",
				Seeds:    []Candidate{{Module: "example.com/lib", Version: "v1.2.0", FromCVE: true, VulnIDs: []string{"GO-A"}}},
				Baseline: map[string]string{"example.com/lib": "v1.0.0"},
			}, Options{})
			require.ErrorIs(t, err, ErrInfrastructure)
			assert.Nil(t, result)
		})
	}
}

func TestAsInfra(t *testing.T) {
	cases := []struct {
		msg   string
		infra bool
	}{
		{`go: example.com/a@v1.2.0: Get "https://proxy.golang.org/...": dial tcp 142.250.1.1:443: connect: connection refused`, true},
		{`go: example.com/a@v1.2.0: Get "https://proxy.golang.org/...": net/http: TLS handshake timeout`, true},
		{`go: reading https://proxy.golang.org/example.com/a/@v/list: 503 Service Unavailable`, true},
		{`go: reading https://proxy.golang.org/example.com/a/@v/v1.2.0.zip: 500 Internal Server Error`, true},
		{`go: example.com/a@v1.2.0: read tcp 10.0.0.1:5000->1.2.3.4:443: read: connection reset by peer`, true},
		{`go: example.com/a@v1.2.0: Get "https://proxy.golang.org/...": dial tcp: lookup proxy.golang.org: no such host`, true},
		{`go: example.com/a@v1.2.0: reading https://proxy.golang.org/example.com/a/@v/v1.2.0.info: 404 Not Found`, false},
		{`go: example.com/a@v1.9.9: invalid version: unknown revision v1.9.9`, false},
		{`go: example.com/app imports example.com/a/b: ambiguous import: found package example.com/a/b in multiple modules`, false},
		{`go: example.com/a@v1.2.0 requires example.com/b@v2.0.0: reading example.com/b/go.mod at revision v2.0.0: 410 Gone`, false},
	}
	for _, tc := range cases {
		err := asInfra(errors.New(tc.msg))
		assert.Equal(t, tc.infra, err != nil, tc.msg)
		if tc.infra {
			assert.ErrorIs(t, err, ErrInfrastructure)
		}
	}
	assert.NoError(t, asInfra(nil))
	wrapped := fmt.Errorf("%w: timed out", ErrInfrastructure)
	assert.Same(t, wrapped, asInfra(wrapped))
}

func TestRunLoop_NoFixResidual(t *testing.T) {
	tc := &fakeToolchain{base: map[string]string{"example.com/unfixed": "v1.0.0"}}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/unfixed", id: "GO-NOFIX-1"}, // no released fix
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{Modroot: "."}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, 1, result.Iterations)
	require.Len(t, result.Residuals, 1)
	assert.Equal(t, "no released fix", result.Residuals[0].Reason)
	assert.Equal(t, []string{"GO-NOFIX-1"}, result.RemainingVulnIDs)
}

func TestRunLoop_MajorPathChangeResidual(t *testing.T) {
	tc := &fakeToolchain{base: map[string]string{"example.com/legacy": "v1.2.0"}}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/legacy", id: "GO-MAJOR-1", fixed: "v2.0.1"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{Modroot: "."}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	require.Len(t, result.Residuals, 1)
	assert.Contains(t, result.Residuals[0].Reason, "major version")
	assert.Equal(t, "v2.0.1", result.Residuals[0].FixedVersion)
	assert.Empty(t, result.FinalDeps)
}

func TestMajorChange(t *testing.T) {
	cases := []struct {
		module, fixed, resolved string
		major                   bool
	}{
		{"example.com/a", "v1.2.0", "v1.1.0", false},
		{"example.com/a", "v0.9.0", "v0.8.0", false},
		{"example.com/a", "v1.0.0", "v0.9.0", true}, // v0 -> v1 is a major change
		{"example.com/a", "v2.0.1", "v1.2.0", true},
		{"example.com/a/v2", "v2.3.0", "v2.1.0", false},
		{"example.com/a/v2", "v2.0.0", "v1.9.0", false}, // path already encodes v2
		{"gopkg.in/yaml.v3", "v3.0.1", "v3.0.0", false},
		{"github.com/docker/docker", "v25.0.0+incompatible", "v20.10.0+incompatible", true},
		{"example.com/a", "v1.0.0", "", false}, // not in the graph: nothing to cross
	}
	for _, tc := range cases {
		assert.Equal(t, tc.major, majorChange(tc.module, tc.fixed, tc.resolved), "%s %s -> %s", tc.module, tc.resolved, tc.fixed)
	}
}

func TestRunLoop_V0ToV1FixIsResidual(t *testing.T) {
	tc := &fakeToolchain{base: map[string]string{"example.com/young": "v0.9.0"}}
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/young", id: "GO-Y", fixed: "v1.0.1"}}}
	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{Modroot: "."}, Options{})
	require.NoError(t, err)
	require.Len(t, result.Residuals, 1)
	assert.Equal(t, "fix requires a major version change (v0.9.0 -> v1.0.1)", result.Residuals[0].Reason)
	assert.Empty(t, result.FinalDeps)
}

func TestGatedV0ToV1(t *testing.T) {
	cases := []struct {
		module, fixed, resolved string
		want                    bool
	}{
		{"example.com/a", "v1.0.1", "v0.9.0", true},
		{"example.com/a", "v1.47.0", "v0.21.0", true},
		{"example.com/a", "v0.9.1", "v0.9.0", false},    // not a major change
		{"example.com/a", "v2.0.0", "v1.9.0", false},    // v1 -> v2 stays a residual
		{"example.com/a", "v2.0.0", "v0.9.0", false},    // v0 -> v2 likewise
		{"example.com/a/v2", "v1.0.0", "v0.9.0", false}, // path major
		{"gopkg.in/yaml.v3", "v1.0.0", "v0.9.0", false}, // gopkg.in path major
		{"example.com/a", "v1.0.0+incompatible", "v0.9.0", false},
		{"example.com/a", "v1.0.0", "", false},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, gatedV0ToV1(tc.module, tc.fixed, tc.resolved), "%s %s -> %s", tc.module, tc.resolved, tc.fixed)
	}
}

func TestRunLoop_V0ToV1FixUngatedIsResidual(t *testing.T) {
	tc := &fakeChecker{fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/young": "v0.9.0"}}}
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/young", id: "GO-Y", fixed: "v1.0.1"}}}
	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{Modroot: "."}, Options{NoTypecheck: true})
	require.NoError(t, err)
	require.Len(t, result.Residuals, 1)
	assert.Contains(t, result.Residuals[0].Reason, "major version change")
	assert.Empty(t, result.FinalDeps)
	assert.Empty(t, result.MajorRaises)
}

func TestRunLoop_V0ToV1FixGatedApplied(t *testing.T) {
	tc := &fakeChecker{fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/young": "v0.9.0"}}}
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/young", id: "GO-Y", fixed: "v1.0.1"}}}
	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Baseline: map[string]string{"example.com/young": "v0.9.0"},
	}, Options{})
	require.NoError(t, err)
	assert.Empty(t, result.Residuals)
	assert.Equal(t, []string{"example.com/young@v1.0.1"}, result.FinalDeps)
	assert.Equal(t, []MajorRaise{{Module: "example.com/young", From: "v0.9.0", To: "v1.0.1", VulnIDs: []string{"GO-Y"}}}, result.MajorRaises)
}

func TestRunLoop_V0ToV1FixRelaxedOnTypecheckFailure(t *testing.T) {
	// The v1 graduation breaks the build: the gate relaxes to the v0 rung
	// (which still fixes GO-A) and the v1-only advisory is a residual.
	tc := &fakeChecker{
		fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/young": "v0.9.0"}},
		checkFn: func(resolved map[string]string) *CheckReport {
			if resolved["example.com/young"] != "v1.0.1" {
				return &CheckReport{}
			}
			return &CheckReport{
				Failed:  map[string][]string{"example.com/young/pkg": {"x.go:1:1: undefined: Old"}},
				Modules: map[string]string{"example.com/young/pkg": "example.com/young"},
				Imports: map[string][]string{"example.com/young/pkg": {}},
			}
		},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/young", id: "GO-A", fixed: "v0.9.5"},
		{module: "example.com/young", id: "GO-B", fixed: "v1.0.1"},
	}}
	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Baseline: map[string]string{"example.com/young": "v0.9.0"},
	}, Options{})
	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/young@v0.9.5"}, result.FinalDeps)
	assert.Empty(t, result.MajorRaises)
	require.Len(t, result.Residuals, 1)
	assert.Equal(t, []string{"GO-B"}, result.Residuals[0].VulnIDs)
	assert.Contains(t, result.Residuals[0].Reason, "breaks type-check")
}

func TestRunLoop_BaselineNoopsDropped(t *testing.T) {
	tc := &fakeToolchain{base: map[string]string{
		"example.com/aaa": "v2.2.0",
		"example.com/bbb": "v0.4.0",
	}}
	sc := &fakeScanner{}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/aaa", Version: "v2.2.0", FromCVE: true}, // baseline already there
			{Module: "example.com/bbb", Version: "v0.5.0", FromCVE: true},
		},
		Baseline: map[string]string{
			"example.com/aaa": "v2.2.0",
			"example.com/bbb": "v0.4.0",
		},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/bbb@v0.5.0"}, result.FinalDeps)
	require.Len(t, result.Dropped, 1)
	assert.Contains(t, result.Dropped[0].Reason, "redundant: matches or regresses upstream")
	assert.True(t, result.Dropped[0].Redundant)
}

func TestRunLoop_AdvisoryLessSeedAboveUpstreamKept(t *testing.T) {
	// An existing spec pin with no advisory (e.g. a behavioural pin like
	// kube-openapi for json/v2) is not redundant while it sits above
	// upstream: it must survive even though the CVE-backed set resolves
	// cleanly without it.
	tc := &fakeToolchain{base: map[string]string{
		"example.com/pin":  "v1.0.0",
		"example.com/vuln": "v1.9.0",
	}}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/vuln", id: "GO-VULN-1", fixed: "v2.0.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/pin", Version: "v1.5.0"},
			{Module: "example.com/vuln", Version: "v2.0.0", FromCVE: true, VulnIDs: []string{"GO-VULN-1"}},
		},
		Baseline: map[string]string{
			"example.com/pin":  "v1.0.0",
			"example.com/vuln": "v1.9.0",
		},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.ElementsMatch(t, []string{"example.com/pin@v1.5.0", "example.com/vuln@v2.0.0"}, result.FinalDeps)
	assert.Empty(t, result.Dropped)
}

func TestRunLoop_AdvisoryLessSeedOnUnlinkedModuleKept(t *testing.T) {
	// Linkage decides the fate of a CVE-backed fix, not of an advisory-less
	// spec pin: an unlinked pin stays (only redundancy or the gate remove it).
	tc := &fakeToolchain{
		base:   map[string]string{"example.com/linked": "v1.0.0", "example.com/pin": "v1.0.0"},
		linked: []string{"example.com/linked"},
	}

	result, err := RunLoop(t.Context(), tc, &fakeScanner{}, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds:   []Candidate{{Module: "example.com/pin", Version: "v1.5.0"}},
		Baseline: map[string]string{
			"example.com/linked": "v1.0.0",
			"example.com/pin":    "v1.0.0",
		},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/pin@v1.5.0"}, result.FinalDeps)
	assert.Empty(t, result.Dropped)
}

func TestRunLoop_ConfirmationKeepsProtectivePins(t *testing.T) {
	// The pin sits at its own fix version, so it is kept.
	tc := &fakeToolchain{base: map[string]string{
		"example.com/pin":  "v1.0.0",
		"example.com/vuln": "v1.9.0",
	}}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/vuln", id: "GO-VULN-1", fixed: "v2.0.0"},
		{module: "example.com/pin", id: "GO-PIN-1", fixed: "v1.5.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/pin", Version: "v1.5.0"},
			{Module: "example.com/vuln", Version: "v2.0.0", FromCVE: true, VulnIDs: []string{"GO-VULN-1"}},
		},
		Baseline: map[string]string{
			"example.com/pin":  "v1.0.0",
			"example.com/vuln": "v1.9.0",
		},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.ElementsMatch(t, []string{"example.com/pin@v1.5.0", "example.com/vuln@v2.0.0"}, result.FinalDeps)
	assert.Empty(t, result.Dropped)
	assert.Empty(t, result.Residuals)
}

// TestTypecheckGate_AdoptRecomputesCapabilities: when the gate adopts its
// repaired set (exporter pinned), MaxDepGoVersion/StdPackages computed from
// the converged set must be refreshed against the adopted graph - not left
// describing the converged one. The adopted answer is deliberately NOT a subset of the
// converged one (it loses "fmt" and gains "net/http").
func TestTypecheckGate_AdoptRecomputesCapabilities(t *testing.T) {
	base := &fakeToolchain{base: map[string]string{
		"example.com/api":      "v0.19.0",
		"example.com/exporter": "v0.19.0",
	}}
	base.depGoVersionsFn = func(applied map[string]string) (map[string]string, error) {
		if _, pinned := applied["example.com/exporter"]; pinned {
			return map[string]string{"example.com/exporter": "1.26"}, nil
		}
		return map[string]string{"example.com/api": "1.24"}, nil
	}
	base.linkedStdFn = func(applied map[string]string) ([]string, error) {
		if _, pinned := applied["example.com/exporter"]; pinned {
			return []string{"net/http"}, nil
		}
		return []string{"fmt"}, nil
	}
	tc := otelLikeChecker(base, []string{"v0.19.0", "v0.20.0", "v0.21.0", "v0.22.0"})
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/api", id: "GO-1", fixed: "v0.21.0"}}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Seeds:    []Candidate{{Module: "example.com/api", Version: "v0.21.0", FromCVE: true, VulnIDs: []string{"GO-1"}}},
		Baseline: map[string]string{"example.com/api": "v0.19.0", "example.com/exporter": "v0.19.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/api@v0.21.0", "example.com/exporter@v0.21.0"}, result.FinalDeps)
	assert.Equal(t, "1.26", result.MaxDepGoVersion)
	assert.Equal(t, map[string]struct{}{"net/http": {}}, result.StdPackages)
}

const genprotoAmbiguityErr = `go mod tidy: exit status 1: 	google.golang.org/grpc/status imports
	google.golang.org/genproto/googleapis/rpc/status: ambiguous import: found package google.golang.org/genproto/googleapis/rpc/status in multiple modules:
	google.golang.org/genproto v0.0.0-20221024183307-1bc688fe9f3e (/home/u/go/pkg/mod/google.golang.org/genproto@v0.0.0-20221024183307-1bc688fe9f3e/googleapis/rpc/status)
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260226221140-a57be14db171 (/home/u/go/pkg/mod/google.golang.org/genproto/googleapis/rpc@v0.0.0-20260226221140-a57be14db171/status)`

func TestAmbiguousImports(t *testing.T) {
	assert.Equal(t, []ambiguity{{
		monolith: "google.golang.org/genproto", from: "v0.0.0-20221024183307-1bc688fe9f3e",
		split: "google.golang.org/genproto/googleapis/rpc", splitVersion: "v0.0.0-20260226221140-a57be14db171",
	}}, ambiguousImports(genprotoAmbiguityErr))
	assert.Empty(t, ambiguousImports("go mod tidy: some unrelated failure"))
}

// fakeLister adds the version lookups the ambiguous-import remedy walks with
// (versionLister) to a fakeToolchain.
type fakeLister struct {
	*fakeToolchain
	queries  map[string]string            // "module@query" -> resolved version
	versions map[string][]string          // module -> released versions, ascending
	requires map[string]map[string]string // "module@version" -> its go.mod requires
	err      error                        // every lookup fails with it
}

func (f *fakeLister) ResolveQuery(_ context.Context, _, module, query string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	if v, ok := f.queries[module+"@"+query]; ok {
		return v, nil
	}
	return "", errors.New("unknown revision " + query)
}

func (f *fakeLister) ModuleVersions(_ context.Context, _, module string) ([]string, error) {
	return f.versions[module], f.err
}

func (f *fakeLister) ModuleRequires(_ context.Context, _, module, version string) (map[string]string, error) {
	return f.requires[module+"@"+version], f.err
}

func TestAmbiguityRemedy(t *testing.T) {
	split := ambiguity{monolith: "example.com/m", from: "v1.0.0", split: "example.com/m/sub", splitVersion: "v1.1.0"}
	lister := &fakeLister{
		fakeToolchain: &fakeToolchain{},
		queries:       map[string]string{"google.golang.org/genproto@a57be14db171": "v0.0.0-20260226221140-a57be14db171"},
		versions:      map[string][]string{"example.com/m": {"v0.9.0", "v1.0.0", "v1.1.0-rc.1", "v1.1.0", "v1.2.0", "v1.3.0", "v2.0.0"}},
		requires:      map[string]map[string]string{"example.com/m@v1.2.0": {"example.com/m/sub": "v1.0.0"}},
	}
	l := &loop{tc: lister, req: ModrootRequest{Modroot: "."}}

	// Pseudo-version split module: the monolith at the split module's commit.
	assert.Equal(t, "v0.0.0-20260226221140-a57be14db171", l.ambiguityRemedy(t.Context(), ambiguousImports(genprotoAmbiguityErr)[0]))
	// Tagged split module: the first release requiring it (the carve-out),
	// skipping pre-releases, never crossing a major.
	assert.Equal(t, "v1.2.0", l.ambiguityRemedy(t.Context(), split))
	// No release requires it: the next release (a recurrence advances again).
	lister.requires = nil
	assert.Equal(t, "v1.1.0", l.ambiguityRemedy(t.Context(), split))
	// Nothing above the current version in the same major.
	assert.Empty(t, l.ambiguityRemedy(t.Context(), ambiguity{monolith: "example.com/m", from: "v1.3.0", split: "example.com/m/sub", splitVersion: "v1.1.0"}))
	// A toolchain without version lookups finds nothing.
	assert.Empty(t, (&loop{tc: &fakeToolchain{}}).ambiguityRemedy(t.Context(), split))
	// An infrastructure failure is recorded, never a silent "no remedy".
	lister.err = errors.New("dial tcp: lookup proxy.golang.org: no such host")
	assert.Empty(t, l.ambiguityRemedy(t.Context(), split))
	assert.ErrorIs(t, l.infraErr, ErrInfrastructure)
}

// genprotoLister serves the genproto monolith at genprotoAmbiguityErr's
// split-module commit.
func genprotoLister(tc *fakeToolchain) *fakeLister {
	return &fakeLister{fakeToolchain: tc, queries: map[string]string{
		"google.golang.org/genproto@a57be14db171": "v0.0.0-20260226221140-a57be14db171",
	}}
}

func TestRunLoop_RepairsAmbiguousImport(t *testing.T) {
	// Bumping grpc trips the genproto monolith-vs-split ambiguity on tidy;
	// the loop must advance the monolith to the split module's commit (the
	// minimal version without the package - never @latest) and keep the
	// CVE-backed grpc bump.
	tc := &fakeToolchain{
		base: map[string]string{
			"google.golang.org/grpc":     "v1.40.0",
			"google.golang.org/genproto": "v0.0.0-20221024183307-1bc688fe9f3e",
		},
	}
	tc.tidyErr = func(applied map[string]string) error {
		if applied["google.golang.org/grpc"] != "" && applied["google.golang.org/genproto"] == "" {
			return errors.New(genprotoAmbiguityErr)
		}
		return nil
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "google.golang.org/grpc", id: "GO-GRPC-1", fixed: "v1.56.3"},
	}}

	result, err := RunLoop(t.Context(), genprotoLister(tc), sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "google.golang.org/grpc", Version: "v1.56.3", FromCVE: true, VulnIDs: []string{"GO-GRPC-1"}},
		},
		Baseline: map[string]string{
			"google.golang.org/grpc":     "v1.40.0",
			"google.golang.org/genproto": "v0.0.0-20221024183307-1bc688fe9f3e",
		},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.ElementsMatch(t, []string{
		"google.golang.org/grpc@v1.56.3",
		"google.golang.org/genproto@v0.0.0-20260226221140-a57be14db171",
	}, result.FinalDeps)
	assert.Empty(t, result.Residuals)
}

func TestRunLoop_RepairsAmbiguousImportAtGetTime(t *testing.T) {
	// The grpc case from terraform-provider-template: `go get grpc@vX`
	// itself trips the genproto ambiguity. The remedy must be added without
	// penalizing grpc and applied BEFORE it on the retry.
	tc := &fakeToolchain{
		base: map[string]string{
			"google.golang.org/grpc":     "v1.40.0",
			"google.golang.org/genproto": "v0.0.0-20221024183307-1bc688fe9f3e",
		},
	}
	tc.getErr = func(moduleAtVersion string, applied map[string]string) error {
		if moduleAtVersion == "google.golang.org/grpc@v1.79.3" && applied["google.golang.org/genproto"] == "" {
			return errors.New(genprotoAmbiguityErr)
		}
		return nil
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "google.golang.org/grpc", id: "GO-GRPC-1", fixed: "v1.79.3"},
	}}

	result, err := RunLoop(t.Context(), genprotoLister(tc), sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "google.golang.org/grpc", Version: "v1.79.3", FromCVE: true, VulnIDs: []string{"GO-GRPC-1"}},
		},
		Baseline: map[string]string{
			"google.golang.org/grpc":     "v1.40.0",
			"google.golang.org/genproto": "v0.0.0-20221024183307-1bc688fe9f3e",
		},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.ElementsMatch(t, []string{
		"google.golang.org/grpc@v1.79.3",
		"google.golang.org/genproto@v0.0.0-20260226221140-a57be14db171",
	}, result.FinalDeps)
	assert.Empty(t, result.Residuals)
	assert.Empty(t, result.Dropped)
}

func TestRunLoop_ShedsCVECandidateWhenGraphWontTidy(t *testing.T) {
	// A tidy failure with nothing repairable and no coherence candidates
	// left must shed the CVE-backed candidate and report it as residual -
	// never fail the simulation outright.
	tc := &fakeToolchain{
		base: map[string]string{"example.com/hard": "v1.0.0"},
	}
	tc.tidyErr = func(applied map[string]string) error {
		if applied["example.com/hard"] != "" {
			return errors.New("go: incompatible module graph")
		}
		return nil
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/hard", id: "GO-HARD-1", fixed: "v1.5.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/hard", Version: "v1.5.0", FromCVE: true, VulnIDs: []string{"GO-HARD-1"}},
		},
		Baseline: map[string]string{"example.com/hard": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.FinalDeps)
	require.NotEmpty(t, result.Residuals)
	assert.Equal(t, "example.com/hard", result.Residuals[0].Module)
	assert.Contains(t, result.Residuals[0].Reason, "breaks module graph")
	assert.Equal(t, []string{"GO-HARD-1"}, result.RemainingVulnIDs)
}

func TestRunLoop_DropsTidyPrunedModules(t *testing.T) {
	// The glog case: nothing imports the module after the other bumps, so
	// `go mod tidy` prunes it - and melange's gobump errors on a deps entry
	// absent from the tidied go.mod. The entry must be dropped.
	// glog is in the pristine graph (so pre-apply reachability keeps it -
	// the fake treats every resolved module as linked) but go mod tidy
	// prunes it after the apply; matching Baseline below.
	tc := &fakeToolchain{
		base: map[string]string{
			"example.com/kept":       "v1.0.0",
			"github.com/golang/glog": "v0.0.0-20160126235308-23def4e6c14b",
		},
		pruned: map[string]bool{"github.com/golang/glog": true},
	}
	sc := &fakeScanner{}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "github.com/golang/glog", Version: "v1.2.4", FromCVE: true, VulnIDs: []string{"GO-GLOG-1"}},
			{Module: "example.com/kept", Version: "v1.1.0", FromCVE: true},
		},
		Baseline: map[string]string{
			"github.com/golang/glog": "v0.0.0-20160126235308-23def4e6c14b",
			"example.com/kept":       "v1.0.0",
		},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, []string{"example.com/kept@v1.1.0"}, result.FinalDeps)
	require.Len(t, result.Dropped, 1)
	assert.Equal(t, "github.com/golang/glog", result.Dropped[0].Module)
	assert.Contains(t, result.Dropped[0].Reason, "pruned by go mod tidy")
	assert.Empty(t, result.Residuals)
}

func TestRunLoop_RevertedCVEPinIsResidual(t *testing.T) {
	// The x/crypto case: `go get` accepts the pin but the final tidy
	// reverts it below the requested version. The pin is shed and its
	// advisory is a residual - never promoted to a replace directive.
	tc := &fakeToolchain{
		base:   map[string]string{"golang.org/x/crypto": "v0.51.0", "example.com/kept": "v1.0.0"},
		capped: map[string]string{"golang.org/x/crypto": "v0.51.0"},
	}
	sc := &fakeScanner{}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "golang.org/x/crypto", Version: "v0.52.0", FromCVE: true, VulnIDs: []string{"GO-CRYPTO-1"}},
			{Module: "example.com/kept", Version: "v1.1.0", FromCVE: true},
		},
		Baseline: map[string]string{
			"golang.org/x/crypto": "v0.51.0",
			"example.com/kept":    "v1.0.0",
		},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, []string{"example.com/kept@v1.1.0"}, result.FinalDeps)
	assert.Empty(t, result.FinalReplaces)
	assert.Equal(t, []string{"example.com/kept"}, result.CVEBackedModules)
	require.Len(t, result.Residuals, 1)
	assert.Equal(t, "golang.org/x/crypto", result.Residuals[0].Module)
	assert.Equal(t, "fix not sustained: go mod tidy reverts the pin to v0.51.0", result.Residuals[0].Reason)
	assert.Empty(t, tc.editLog, "no replace directive is ever created")
}

func TestRunLoop_ImpliedFloorDroppedInsteadOfSteppingDown(t *testing.T) {
	// The x/net case: a low x/sys floor listed after x/net is applied with a
	// downgrading `go get` that drags x/net below its pin. x/net@v0.62.0's own
	// go.mod requires a newer x/sys, so the floor is implied: it is dropped
	// and x/net keeps its version instead of stepping down.
	const net, sys = "golang.org/x/net", "golang.org/x/sys"
	tc := &fakeLister{
		fakeToolchain: &fakeToolchain{
			base: map[string]string{net: "v0.40.0", sys: "v0.30.0"},
			getEffects: map[string]map[string]string{
				sys + "@v0.45.0": {net: "v0.45.0"}, // the downgrade
			},
		},
		requires: map[string]map[string]string{net + "@v0.62.0": {sys: "v0.49.0"}},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: net, id: "GO-NET-1", fixed: "v0.62.0"},
		// x/sys's advisory is deliberately left out: the fake cannot model
		// omnibump's real `go get` drag. A consistent fake graph (x/net's
		// requirement on x/sys applied) trips the gobump engine's skip guard, and
		// an inconsistent one makes the rescan re-raise x/sys and cycle. x/sys's
		// advisory coverage is exercised by
		// TestRunLoop_ImpliedFloorNotLostWhenImplierSteppedDown instead.
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: net, Version: "v0.62.0", FromCVE: true, VulnIDs: []string{"GO-NET-1"}, Rungs: []Rung{
				{Version: "v0.62.0", VulnIDs: []string{"GO-NET-1"}}, {Version: "v0.60.0"},
			}},
			{Module: sys, Version: "v0.45.0", FromCVE: true, VulnIDs: []string{"GO-SYS-1"}},
		},
		Baseline: map[string]string{net: "v0.40.0", sys: "v0.30.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, []string{net + "@v0.62.0"}, result.FinalDeps)
	assert.Empty(t, result.Residuals)
	var reasons []string
	for _, d := range result.Dropped {
		reasons = append(reasons, d.Module+": "+d.Reason)
	}
	assert.Contains(t, reasons, sys+": redundant: implied by "+net+"@v0.62.0")
}

// A gate round that relaxes the implier can re-surface an implied-dropped
// sibling's advisory; reviveRelinked must bring it back (once), withdrawing
// its drop record. A unit test of the revive step itself: the gobump-model
// fake cannot drag a sibling below its pin (the skip guard blocks it), so no
// end-to-end gate scenario can produce this state.
func TestReviveRelinked_ImpliedSibling(t *testing.T) {
	const sys = "golang.org/x/sys"
	l := &loop{req: ModrootRequest{Modroot: "."}, byModule: map[string]*candState{}}
	c := &candState{Module: sys, Version: "v0.45.0", FromCVE: true}
	l.byModule[sys] = c
	l.cands = []*candState{c}
	l.drop(c, "redundant: implied by golang.org/x/net@v0.62.0")
	c.residualized, c.impliedBy = false, true

	assert.True(t, l.reviveRelinked(t.Context(), []raise{{module: sys, version: "v0.45.0"}}))
	assert.False(t, c.isDropped())
	assert.False(t, c.impliedBy)
	assert.Empty(t, l.dropped, "the provisional drop record is withdrawn")
	assert.True(t, l.noImply[sys], "never implied-dropped again")
	assert.False(t, l.reviveRelinked(t.Context(), []raise{{module: sys, version: "v0.45.0"}}), "revived at most once")
}

func TestRunLoop_ImpliedDropDoesNotCycle(t *testing.T) {
	// The inconsistent fake graph (x/net's requirement on x/sys is not applied,
	// so the rescan still sees the x/sys floor's advisory after the implied
	// drop): x/sys is re-raised, and must not be implied-dropped again. The
	// loop converges, x/net's shortfall falls through to the step-down path,
	// and neither advisory is silently lost.
	const net, sys = "golang.org/x/net", "golang.org/x/sys"
	tc := &fakeLister{
		fakeToolchain: &fakeToolchain{
			base: map[string]string{net: "v0.40.0", sys: "v0.30.0"},
			getEffects: map[string]map[string]string{
				sys + "@v0.45.0": {net: "v0.45.0"}, // the downgrade
			},
		},
		requires: map[string]map[string]string{net + "@v0.62.0": {sys: "v0.49.0"}},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: net, id: "GO-NET-1", fixed: "v0.62.0"},
		{module: sys, id: "GO-SYS-1", fixed: "v0.45.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: net, Version: "v0.62.0", FromCVE: true, VulnIDs: []string{"GO-NET-1"}, Rungs: []Rung{
				{Version: "v0.62.0", VulnIDs: []string{"GO-NET-1"}}, {Version: "v0.60.0"},
			}},
			{Module: sys, Version: "v0.45.0", FromCVE: true, VulnIDs: []string{"GO-SYS-1"}},
		},
		Baseline: map[string]string{net: "v0.40.0", sys: "v0.30.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Contains(t, result.FinalDeps, sys+"@v0.45.0", "x/sys's fix is kept")
	netHandled := slices.ContainsFunc(result.Residuals, func(r Residual) bool { return r.Module == net }) ||
		slices.ContainsFunc(result.FinalDeps, func(d string) bool { return strings.HasPrefix(d, net+"@") })
	assert.True(t, netHandled, "x/net is either written or an explicit residual, never lost")
	for _, d := range result.Dropped {
		assert.NotEqual(t, sys, d.Module, "no stale implied-drop record for x/sys")
	}
}

func TestRunLoop_ImpliedFloorNotLostWhenImplierSteppedDown(t *testing.T) {
	// x/net is also held below its pin for an unrelated reason (tidy caps it).
	// The x/sys floor is dropped as implied by x/net@v0.62.0, but x/net then
	// steps down to a version that no longer implies it: the floor's fix must
	// be re-raised, never silently lost.
	const net, sys = "golang.org/x/net", "golang.org/x/sys"
	tc := &fakeLister{
		fakeToolchain: &fakeToolchain{
			base:   map[string]string{net: "v0.40.0", sys: "v0.30.0"},
			capped: map[string]string{net: "v0.61.0"},
		},
		requires: map[string]map[string]string{net + "@v0.62.0": {sys: "v0.49.0"}},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: net, id: "GO-NET-1", fixed: "v0.62.0"},
		{module: net, id: "GO-NET-0", fixed: "v0.60.0"},
		{module: sys, id: "GO-SYS-1", fixed: "v0.45.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: net, Version: "v0.62.0", FromCVE: true, VulnIDs: []string{"GO-NET-1", "GO-NET-0"}, Rungs: []Rung{
				{Version: "v0.62.0", VulnIDs: []string{"GO-NET-1"}}, {Version: "v0.60.0", VulnIDs: []string{"GO-NET-0"}},
			}},
			{Module: sys, Version: "v0.45.0", FromCVE: true, VulnIDs: []string{"GO-SYS-1"}},
		},
		Baseline: map[string]string{net: "v0.40.0", sys: "v0.30.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Contains(t, result.FinalDeps, sys+"@v0.45.0", "the floor's fix is re-raised, not lost")
	for _, d := range result.Dropped {
		assert.NotEqual(t, sys, d.Module, "the provisional drop record is withdrawn on re-raise")
	}
	for _, r := range result.Residuals {
		assert.NotEqual(t, sys, r.Module)
	}
}

// impliedFloorTidyFixture: a CVE pin seeded before a low x/sys floor whose
// `go get` downgrades the graph so that the closing tidy fails, with the
// failure naming the pin (blame order alone would shed the pin). requires is
// the pin's own go.mod requirements.
func impliedFloorTidyFixture(t *testing.T, requires map[string]map[string]string) *ModrootResult {
	t.Helper()
	const pin, sys = "example.com/pin", "golang.org/x/sys"
	tc := &fakeLister{
		fakeToolchain: &fakeToolchain{base: map[string]string{pin: "v1.0.0", sys: "v0.30.0"}},
		requires:      requires,
	}
	tc.tidyErr = func(applied map[string]string) error {
		if applied[sys] == "v0.45.0" {
			return errors.New("go: " + pin + "/client imports example.com/meta: ambiguous import: found package example.com/meta in multiple modules")
		}
		return nil
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: pin, id: "GO-PIN-1", fixed: "v1.5.0"}}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: pin, Version: "v1.5.0", FromCVE: true, VulnIDs: []string{"GO-PIN-1"}},
			{Module: sys, Version: "v0.45.0", FromCVE: true, VulnIDs: []string{"GO-SYS-1"}},
		},
		Baseline: map[string]string{pin: "v1.0.0", sys: "v0.30.0"},
	}, Options{})
	require.NoError(t, err)
	assert.True(t, result.Converged)
	return result
}

func TestRunLoop_TidyFailureDropsImpliedFloorFirst(t *testing.T) {
	const pin, sys = "example.com/pin", "golang.org/x/sys"
	result := impliedFloorTidyFixture(t, map[string]map[string]string{pin + "@v1.5.0": {sys: "v0.49.0"}})

	assert.Equal(t, []string{pin + "@v1.5.0"}, result.FinalDeps, "the CVE pin survives")
	assert.Empty(t, result.Residuals)
	require.Len(t, result.Dropped, 1)
	assert.Equal(t, sys, result.Dropped[0].Module)
	assert.True(t, result.Dropped[0].Redundant)
	assert.Equal(t, "redundant: implied by "+pin+"@v1.5.0", result.Dropped[0].Reason)
}

func TestRunLoop_TidyFailureUnimpliedFloorShedsAsBefore(t *testing.T) {
	// The pin's go.mod does not imply the floor: the old ladder runs and
	// sheds the named pin; the floor (still breaking tidy) follows. The pin
	// alone tidies, so its revival trial keeps it; the floor stays residual.
	const pin, sys = "example.com/pin", "golang.org/x/sys"
	result := impliedFloorTidyFixture(t, nil)

	assert.Equal(t, []string{pin + "@v1.5.0"}, result.FinalDeps)
	require.Len(t, result.Dropped, 1)
	assert.Equal(t, sys, result.Dropped[0].Module)
	assert.False(t, result.Dropped[0].Redundant)
	assert.Contains(t, result.Dropped[0].Reason, "removed to restore resolvability")
	assert.Equal(t, []string{sys}, residualModules(result))
	assert.Equal(t, []string{"GO-SYS-1"}, result.RemainingVulnIDs)
}

// tidyShedFixture seeds three CVE pins and fails the closing tidy whenever
// breaks(applied) holds, with an error naming none of them (blame falls back
// to the last candidate).
func tidyShedFixture(t *testing.T, breaks func(applied map[string]string) bool) *ModrootResult {
	t.Helper()
	const a, b, c = "example.com/a", "example.com/b", "example.com/c"
	tc := &fakeToolchain{base: map[string]string{a: "v1.0.0", b: "v1.0.0", c: "v1.0.0"}}
	tc.tidyErr = func(applied map[string]string) error {
		if breaks(applied) {
			return errors.New("go: example.com/test imports example.com/unrelated: missing go.sum entry")
		}
		return nil
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: a, id: "GO-A-1", fixed: "v1.1.0"},
		{module: b, id: "GO-B-1", fixed: "v1.1.0"},
		{module: c, id: "GO-C-1", fixed: "v1.1.0"},
	}}
	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: c, Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-C-1"}},
			{Module: a, Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-A-1"}},
			{Module: b, Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-B-1"}},
		},
		Baseline: map[string]string{a: "v1.0.0", b: "v1.0.0", c: "v1.0.0"},
	}, Options{})
	require.NoError(t, err)
	assert.True(t, result.Converged)
	return result
}

func residualModules(result *ModrootResult) []string {
	var modules []string
	for _, r := range result.Residuals {
		modules = append(modules, r.Module)
	}
	return modules
}

func TestRunLoop_TidyShedInnocentsRevived(t *testing.T) {
	// Only c breaks tidy, but blame order sheds b and a first: once the
	// graph tidies they are retried and kept; c stays shed.
	result := tidyShedFixture(t, func(applied map[string]string) bool { return applied["example.com/c"] != "" })

	assert.ElementsMatch(t, []string{"example.com/a@v1.1.0", "example.com/b@v1.1.0"}, result.FinalDeps)
	assert.Equal(t, []string{"example.com/c"}, residualModules(result))
	assert.Contains(t, result.Residuals[0].Reason, "fix breaks module graph")
	require.Len(t, result.Dropped, 1)
	assert.Equal(t, "example.com/c", result.Dropped[0].Module)
}

func TestRunLoop_TidyShedPairKeepsEarlierDeterministically(t *testing.T) {
	// a and b break tidy only together: b (last) is shed, a's survival
	// holds, and b's revival trial fails, on every run.
	for range 2 {
		result := tidyShedFixture(t, func(applied map[string]string) bool {
			return applied["example.com/a"] != "" && applied["example.com/b"] != ""
		})
		assert.ElementsMatch(t, []string{"example.com/a@v1.1.0", "example.com/c@v1.1.0"}, result.FinalDeps)
		assert.Equal(t, []string{"example.com/b"}, residualModules(result))
	}
}

func TestBuildResult_DropsPersistentResidualsFixedInFinalGraph(t *testing.T) {
	l := &loop{
		req: ModrootRequest{Modroot: "."},
		persistentResiduals: []Residual{
			{Module: "example.com/above", FixedVersion: "v1.5.0", VulnIDs: []string{"GO-ABOVE-1"}},
			{Module: "example.com/at", FixedVersion: "v1.5.0", VulnIDs: []string{"GO-AT-1"}},
			{Module: "example.com/below", FixedVersion: "v1.5.0", VulnIDs: []string{"GO-BELOW-1"}},
			{Module: "example.com/nofix", VulnIDs: []string{"GO-NOFIX-1"}},
		},
		// Scan residuals are the rescan's own verdict: never filtered here.
		scanResiduals: []Residual{
			{Module: "example.com/scanned", FixedVersion: "v1.0.0", ResolvedVersion: "v2.0.0", VulnIDs: []string{"GO-SCAN-1"}},
		},
	}
	result := &ModrootResult{}
	l.buildResult(t.Context(), map[string]string{
		"example.com/above": "v1.6.0", "example.com/at": "v1.5.0",
		"example.com/below": "v1.4.0", "example.com/nofix": "v1.9.0",
	}, result)

	var modules []string
	for _, r := range result.Residuals {
		modules = append(modules, r.Module)
	}
	assert.ElementsMatch(t, []string{"example.com/below", "example.com/nofix", "example.com/scanned"}, modules)
	assert.Equal(t, []string{"GO-BELOW-1", "GO-NOFIX-1", "GO-SCAN-1"}, result.RemainingVulnIDs)
}

func TestRunLoop_RevertedCoherencePinStillShed(t *testing.T) {
	// A tidy-reverted pin with no CVE backing is shed with no residual.
	tc := &fakeToolchain{
		base:   map[string]string{"example.com/pin": "v1.0.0", "example.com/kept": "v1.0.0"},
		capped: map[string]string{"example.com/pin": "v1.0.0"},
	}
	sc := &fakeScanner{}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/pin", Version: "v1.5.0"},
			{Module: "example.com/kept", Version: "v1.1.0", FromCVE: true},
		},
		Baseline: map[string]string{
			"example.com/pin":  "v1.0.0",
			"example.com/kept": "v1.0.0",
		},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, []string{"example.com/kept@v1.1.0"}, result.FinalDeps)
	assert.Empty(t, result.FinalReplaces)
	require.NotEmpty(t, result.Dropped)
	assert.Contains(t, result.Dropped[0].Reason, "reverts the pin")
	assert.Empty(t, result.Residuals)
}

func TestRunLoop_OrderingPreserved(t *testing.T) {
	// Seed order (analyzeBumps' indirect -> direct -> new) must be preserved
	// in FinalDeps; raised candidates append after.
	tc := &fakeToolchain{base: map[string]string{
		"example.com/zzz": "v1.0.0",
		"example.com/aaa": "v1.0.0",
		"example.com/mmm": "v1.0.0",
	}}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/mmm", id: "GO-M-1", introduced: "v1.0.5", fixed: "v1.3.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/zzz", Version: "v1.1.0", FromCVE: true},
			{Module: "example.com/aaa", Version: "v1.1.0", FromCVE: true},
			{Module: "example.com/mmm", Version: "v1.1.0", FromCVE: true},
		},
		Baseline: map[string]string{
			"example.com/zzz": "v1.0.0",
			"example.com/aaa": "v1.0.0",
			"example.com/mmm": "v1.0.0",
		},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{
		"example.com/zzz@v1.1.0",
		"example.com/aaa@v1.1.0",
		"example.com/mmm@v1.3.0", // raised in place, order kept
	}, result.FinalDeps)
}

func TestRunLoop_SeedReplacePreservedAndRaised(t *testing.T) {
	// A user-authored fork redirect enters as a replace seed; an advisory on
	// the replacement module must raise the directive, never issue a
	// `go get` for it.
	tc := &fakeToolchain{
		base: map[string]string{"github.com/old/mod": "v1.0.0"},
		pristineReplaces: map[string]ReplaceTarget{
			"github.com/old/mod": {Path: "github.com/fork/mod", Version: "v1.2.0"},
		},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "github.com/fork/mod", id: "GO-FORK-1", fixed: "v1.5.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "github.com/fork/mod", Version: "v1.2.0", Replace: true, ReplaceOld: "github.com/old/mod"},
		},
		Baseline: map[string]string{"github.com/fork/mod": "v1.2.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.FinalDeps)
	assert.Equal(t, []string{"github.com/old/mod=github.com/fork/mod@v1.5.0"}, result.FinalReplaces)
	for _, get := range tc.getLog {
		assert.NotContains(t, get, "github.com/fork/mod", "replace-pinned module must never be fetched via go get")
	}
	assert.Empty(t, result.Residuals)
}

// TestRunLoop_SeedReplaceForModuleAbsentFromGoModSurvives: a replace pin for
// a module in NO require line (purely transitive - never a direct or
// indirect require, only reachable through the module graph) must still
// survive checkReplaceCandidate and land in FinalReplaces. Unlike a deps
// entry, a replace directive is never checked against Requirements; it
// only has to survive tidy.
// This mirrors omnibump's AUTO-954 (current release): absentReplacePins re-adds
// replace-type deps missing from a sub-module's go.mod because the
// directive (unlike a bare require) survives go mod tidy.
func TestRunLoop_SeedReplaceForModuleAbsentFromGoModSurvives(t *testing.T) {
	tc := &fakeToolchain{
		base: map[string]string{"example.com/app": "v1.0.0"},
		// Reachability runs BEFORE the first apply (dropUnreachable checks
		// the pre-replace graph), so a module with no other footprint needs
		// an explicit linked entry or it would be shed as unlinked before
		// the replace ever gets a chance to add it - a different mechanism
		// than the one this test targets.
		linked: []string{"example.com/app", "example.com/transitive"},
	}
	sc := &fakeScanner{}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/transitive", Version: "v2.0.0", Replace: true, ReplaceOld: "example.com/transitive"},
		},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.FinalDeps)
	assert.Equal(t, []string{"example.com/transitive=example.com/transitive@v2.0.0"}, result.FinalReplaces)
	assert.Empty(t, result.Dropped, `absent-from-go.mod must not be treated as "pruned" or "not sustained"`)
	assert.Empty(t, result.Residuals)
	for _, get := range tc.getLog {
		assert.NotContains(t, get, "example.com/transitive", "replace-pinned module must never be fetched via go get")
	}
}

func TestRunLoop_DepsSeedSupersededByReplaceSeed(t *testing.T) {
	// One channel per module: a deps seed for a module already claimed by a
	// replace seed is superseded (gobump's replace overrides the deps entry
	// anyway), merging its advisory backing into the directive.
	tc := &fakeToolchain{
		base: map[string]string{"example.com/mod": "v1.0.0"},
	}
	sc := &fakeScanner{}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/mod", Version: "v1.5.0", Replace: true},
			{Module: "example.com/mod", Version: "v1.4.0", FromCVE: true, VulnIDs: []string{"GO-MOD-1"}},
		},
		Baseline: map[string]string{"example.com/mod": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.FinalDeps)
	assert.Equal(t, []string{"example.com/mod=example.com/mod@v1.5.0"}, result.FinalReplaces)
	assert.Contains(t, result.CVEBackedModules, "example.com/mod")
	require.NotEmpty(t, result.Dropped)
	assert.Contains(t, result.Dropped[0].Reason, "superseded by replaces entry")
}

func TestRunLoop_UpstreamReplacePinIsHoldBackResidual(t *testing.T) {
	// A CVE fix for a module the upstream go.mod replace-pins is held back:
	// the build's bump step cannot move it and choam never writes a replace
	// of its own, so the advisory is a residual naming the hold-back - no
	// get, no edit.
	tc := &fakeToolchain{
		base: map[string]string{"example.com/mod": "v1.0.0"},
		pristineReplaces: map[string]ReplaceTarget{
			"example.com/mod": {Path: "example.com/mod", Version: "v1.1.0"},
		},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/mod", id: "GO-MOD-1", fixed: "v1.5.0"}}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/mod", Version: "v1.5.0", FromCVE: true, VulnIDs: []string{"GO-MOD-1"}},
		},
		Baseline: map[string]string{"example.com/mod": "v1.1.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.FinalDeps)
	assert.Empty(t, result.FinalReplaces)
	require.Len(t, result.Residuals, 1)
	assert.Equal(t, "upstream go.mod replace-pins example.com/mod (hold-back)", result.Residuals[0].Reason)
	assert.Equal(t, "v1.1.0", result.Residuals[0].ResolvedVersion)
	assert.Equal(t, []string{"GO-MOD-1"}, result.RemainingVulnIDs)
	assert.Empty(t, tc.getLog, "no go get for a replace-pinned module")
	assert.Empty(t, tc.editLog, "no replace directive is ever created")
}

func TestRunLoop_LocalPathReplacePinIsResidual(t *testing.T) {
	// A CVE fix for a module replace-pinned to a local path cannot be
	// applied at all - honest residual, never an edit.
	tc := &fakeToolchain{
		base: map[string]string{"example.com/vendored": "v1.0.0"},
		pristineReplaces: map[string]ReplaceTarget{
			"example.com/vendored": {Path: "./local", Version: ""},
		},
	}
	sc := &fakeScanner{}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/vendored", Version: "v1.5.0", FromCVE: true, VulnIDs: []string{"GO-VEND-1"}},
		},
		Baseline: map[string]string{"example.com/vendored": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.FinalDeps)
	assert.Empty(t, result.FinalReplaces)
	assert.Empty(t, tc.editLog)
	require.NotEmpty(t, result.Residuals)
	assert.Contains(t, result.Residuals[0].Reason, "local path")
	assert.Equal(t, []string{"GO-VEND-1"}, result.RemainingVulnIDs)
}

// TestRunLoop_UnreachableSeedDroppedNoResidual: a CVE-backed seed whose
// module is not linked into any build artifact must be shed - with the
// distinct not-linked drop reason and, unlike every other CVE-backed drop,
// NO residual (the advisory affects nothing that ships).
func TestRunLoop_UnreachableSeedDroppedNoResidual(t *testing.T) {
	tc := &fakeToolchain{
		base:   map[string]string{"example.com/linked": "v1.0.0", "example.com/testonly": "v1.0.0"},
		linked: []string{"example.com/linked"},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/testonly", id: "GO-9001", fixed: "v1.5.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/testonly", Version: "v1.5.0", FromCVE: true, VulnIDs: []string{"GO-9001"}},
		},
		Baseline: map[string]string{"example.com/testonly": "v1.0.0"},
		Packages: []string{"."},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.FinalDeps, "unreachable seed must not survive")
	assert.Empty(t, result.Residuals, "an unreachable advisory is neither fixed nor residual")
	assert.Empty(t, result.RemainingVulnIDs)

	require.Len(t, result.Dropped, 1)
	assert.Equal(t, "example.com/testonly", result.Dropped[0].Module)
	assert.Contains(t, result.Dropped[0].Reason, "not linked into build artifacts (packages: .)")

	require.NotNil(t, result.Linked)
	assert.Contains(t, result.Linked, "example.com/linked")
}

// TestRunLoop_UnreachableAdvisoryNeverScanned: scan input is pre-filtered to
// linked modules, so an advisory on an unlinked graph module is never raised
// and never becomes a residual.
func TestRunLoop_UnreachableAdvisoryNeverScanned(t *testing.T) {
	tc := &fakeToolchain{
		base:   map[string]string{"example.com/linked": "v1.0.0", "example.com/testonly": "v1.0.0"},
		linked: []string{"example.com/linked"},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/testonly", id: "GO-9002", fixed: "v2.0.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{Modroot: "."}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, 1, result.Iterations, "nothing to raise - one iteration")
	assert.Empty(t, result.FinalDeps)
	assert.Empty(t, result.Residuals)
	assert.Empty(t, result.Dropped)
}

// TestRunLoop_ReachabilityFailureFailsOpen: when LinkedModules errors, the
// loop must behave exactly as it did before reachability existed - the
// vulnerable module is raised and validated, nothing is dropped as unlinked.
func TestRunLoop_ReachabilityFailureFailsOpen(t *testing.T) {
	tc := &fakeToolchain{
		base:      map[string]string{"example.com/mod": "v1.0.0"},
		linkedErr: errors.New("go list: build constraints exclude all Go files"),
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/mod", id: "GO-9003", fixed: "v1.2.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Baseline: map[string]string{"example.com/mod": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, []string{"example.com/mod@v1.2.0"}, result.FinalDeps)
	assert.Empty(t, result.Dropped)
	assert.Nil(t, result.Linked, "failed reachability reports no linked set")
	assert.Equal(t, "go list: build constraints exclude all Go files", result.LinkageError, "the cause is reported")
	assert.Empty(t, result.UnmatchedEmbeds)
}

// TestRunLoop_ReportsUnmatchedEmbeds: the final Linked query's tolerated
// embed gaps reach the result; reachability stays known.
func TestRunLoop_ReportsUnmatchedEmbeds(t *testing.T) {
	embeds := []UnmatchedEmbed{{Package: "example.com/app", Pattern: "gen/*.txt"}}
	tc := &fakeToolchain{base: map[string]string{"example.com/mod": "v1.0.0"}, embeds: embeds}
	result, err := RunLoop(t.Context(), tc, &fakeScanner{}, newTestModuleDir(t), ModrootRequest{Modroot: "."}, Options{})
	require.NoError(t, err)
	assert.Equal(t, embeds, result.UnmatchedEmbeds)
	assert.Empty(t, result.LinkageError)
	assert.NotNil(t, result.Linked)
}

// TestRunLoop_ReachableModuleStillRaised: regression guard - with an
// explicit (non-nil) linked set containing the module, behavior is
// unchanged from the pre-reachability loop.
func TestRunLoop_ReachableModuleStillRaised(t *testing.T) {
	tc := &fakeToolchain{
		base:   map[string]string{"example.com/mod": "v1.0.0"},
		linked: []string{"example.com/mod"},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/mod", id: "GO-9004", fixed: "v1.3.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Baseline: map[string]string{"example.com/mod": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, []string{"example.com/mod@v1.3.0"}, result.FinalDeps)
	assert.Equal(t, []string{"example.com/mod"}, result.CVEBackedModules)
	assert.Empty(t, result.Dropped)
}

// TestRunLoop_PackageUnreachableSeedDroppedPreApply: the x/sys/windows
// shape - the module IS linked (via another package) but the seed advisory's
// vulnerable packages are not in the artifact's import graph. The seed must
// be shed BEFORE the first apply (a doomed candidate must never perturb the
// graph) with the package-level reason and NO residual.
func TestRunLoop_PackageUnreachableSeedDroppedPreApply(t *testing.T) {
	tc := &fakeToolchain{
		base:       map[string]string{"golang.org/x/sys": "v0.39.0"},
		linked:     []string{"golang.org/x/sys"},
		linkedPkgs: []string{"golang.org/x/sys/unix"},
	}
	sc := &fakeScanner{}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "golang.org/x/sys", Version: "v0.44.0", FromCVE: true, VulnIDs: []string{"GO-2026-5024"}},
		},
		Baseline:    map[string]string{"golang.org/x/sys": "v0.39.0"},
		VulnImports: map[string][]scan.VulnerableImport{"GO-2026-5024": {{Path: "golang.org/x/sys/windows"}}},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.FinalDeps)
	assert.Empty(t, result.Residuals, "a package-unreachable advisory is neither fixed nor residual")
	assert.Empty(t, tc.getLog, "the doomed seed must never be applied")

	require.Len(t, result.Dropped, 1)
	assert.Contains(t, result.Dropped[0].Reason, "vulnerable package(s) not linked into build artifacts")
}

// TestRunLoop_PackageUnreachableRescanFindingNotRaised: a rescan finding
// whose own OSV metadata places the vulnerable code in an unlinked package
// must be neither raised nor a residual.
func TestRunLoop_PackageUnreachableRescanFindingNotRaised(t *testing.T) {
	tc := &fakeToolchain{
		base:       map[string]string{"golang.org/x/sys": "v0.39.0"},
		linked:     []string{"golang.org/x/sys"},
		linkedPkgs: []string{"golang.org/x/sys/unix"},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "golang.org/x/sys", id: "GO-2026-5024", fixed: "v0.44.0",
			imports: []scan.VulnerableImport{{Path: "golang.org/x/sys/windows", GOOS: []string{"windows"}}}},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{Modroot: "."}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, 1, result.Iterations, "nothing raised - single iteration")
	assert.Empty(t, result.FinalDeps)
	assert.Empty(t, result.Residuals)
	assert.Empty(t, result.Dropped)
}

// TestRunLoop_PackageReachableFindingStillRaised: regression guard - a
// finding whose vulnerable package IS linked behaves exactly as before.
func TestRunLoop_PackageReachableFindingStillRaised(t *testing.T) {
	tc := &fakeToolchain{
		base:       map[string]string{"golang.org/x/sys": "v0.39.0"},
		linked:     []string{"golang.org/x/sys"},
		linkedPkgs: []string{"golang.org/x/sys/unix"},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "golang.org/x/sys", id: "GO-UNIX-1", fixed: "v0.44.0",
			imports: []scan.VulnerableImport{{Path: "golang.org/x/sys/unix"}}},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Baseline: map[string]string{"golang.org/x/sys": "v0.39.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, []string{"golang.org/x/sys@v0.44.0"}, result.FinalDeps)
}

// TestRunLoop_MaxDepGoVersion: the max is computed across every module in the
// fake's DepGoVersions map, mixing bare-minor and patch forms.
func TestRunLoop_MaxDepGoVersion(t *testing.T) {
	tc := &fakeToolchain{
		base: map[string]string{"example.com/mod": "v1.0.0"},
		depGoVersions: map[string]string{
			"example.com/mod":   "1.24",
			"example.com/other": "1.25.2",
		},
	}
	sc := &fakeScanner{}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, "1.25.2", result.MaxDepGoVersion)
}

// TestRunLoop_MaxDepGoVersionFailsOpen: a DepGoVersions error leaves the
// field empty without failing the loop.
func TestRunLoop_MaxDepGoVersionFailsOpen(t *testing.T) {
	tc := &fakeToolchain{
		base:             map[string]string{"example.com/mod": "v1.0.0"},
		depGoVersionsErr: errors.New("go list -m -json all: boom"),
	}
	sc := &fakeScanner{}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.MaxDepGoVersion)
}

// TestRunLoop_StdPackages: the fake's linked stdlib set is propagated as-is.
func TestRunLoop_StdPackages(t *testing.T) {
	tc := &fakeToolchain{
		base:      map[string]string{"example.com/mod": "v1.0.0"},
		linkedStd: []string{"fmt", "os"},
	}
	sc := &fakeScanner{}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, map[string]struct{}{"fmt": {}, "os": {}}, result.StdPackages)
}

// TestRunLoop_StdPackagesFailsOpen: a LinkedStd error leaves the field nil
// without failing the loop.
func TestRunLoop_StdPackagesFailsOpen(t *testing.T) {
	tc := &fakeToolchain{
		base:         map[string]string{"example.com/mod": "v1.0.0"},
		linkedStdErr: errors.New("go list -deps: boom"),
	}
	sc := &fakeScanner{}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Nil(t, result.StdPackages)
}

// TestRunLoop_PackageGateFailsOpen: without package metadata (no
// VulnImports, no linkedPkgs) behavior is identical to module-level only.
func TestRunLoop_PackageGateFailsOpen(t *testing.T) {
	tc := &fakeToolchain{
		base:   map[string]string{"golang.org/x/sys": "v0.39.0"},
		linked: []string{"golang.org/x/sys"},
		// linkedPkgs nil: package graph unknown - gates must fail open.
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "golang.org/x/sys", id: "GO-2026-5024", fixed: "v0.44.0",
			imports: []scan.VulnerableImport{{Path: "golang.org/x/sys/windows"}}},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Baseline: map[string]string{"golang.org/x/sys": "v0.39.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"golang.org/x/sys@v0.44.0"}, result.FinalDeps, "unknown package graph must not filter")
}

// TestRunLoop_SkipGuardPreventsDowngrade models the crossplane-2.0
// sigstore-go/timestamp-authority cascade: getting sigstore-go@v1.2.0
// transitively raises timestamp-authority past its own candidate version, so
// the timestamp-authority get - which a real go toolchain would execute as a
// DOWNGRADE dragging sigstore-go back to a vulnerable version - must be
// skipped (gobump parity) and the implied entry dropped from FinalDeps
// entirely, with both advisory sets counted as fixed.
func TestRunLoop_SkipGuardPreventsDowngrade(t *testing.T) {
	const (
		sigstoreGo = "github.com/sigstore/sigstore-go"
		tsa        = "github.com/sigstore/timestamp-authority/v2"
	)
	tc := &fakeToolchain{
		base: map[string]string{sigstoreGo: "v1.1.4", tsa: "v2.0.6"},
		getEffects: map[string]map[string]string{
			sigstoreGo + "@v1.2.0": {tsa: "v2.1.2"},
			tsa + "@v2.1.0":        {sigstoreGo: "v1.1.4"}, // the downgrade, were it ever executed
		},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: sigstoreGo, id: "GO-SIG-1", fixed: "v1.2.0"},
		{module: tsa, id: "GO-TSA-1", fixed: "v2.1.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: sigstoreGo, Version: "v1.2.0", FromCVE: true, VulnIDs: []string{"GO-SIG-1"}},
			{Module: tsa, Version: "v2.1.0", FromCVE: true, VulnIDs: []string{"GO-TSA-1"}},
		},
		Baseline: map[string]string{sigstoreGo: "v1.1.4", tsa: "v2.0.6"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	// (The minimisation trial without sigstore-go does get tsa@v2.1.0; that
	// trial's go.mod differs, so it proves nothing about the main apply.)
	assert.Equal(t, []string{sigstoreGo + "@v1.2.0"}, result.FinalDeps, "implied entry must not be written")
	assert.Equal(t, []string{sigstoreGo}, result.CVEBackedModules)
	assert.Equal(t, "v2.1.2", result.Resolved[tsa], "transitively carried above its own candidate")
	assert.Empty(t, result.Residuals, "both advisories are fixed by the surviving entry")
	assert.Empty(t, result.RemainingVulnIDs)
	var reasons []string
	for _, d := range result.Dropped {
		if d.Module == tsa {
			reasons = append(reasons, d.Reason)
		}
	}
	require.Len(t, reasons, 1)
	assert.Contains(t, reasons[0], "redundant: implied by")
}

// TestRunLoop_SkipGuardEqualVersionStillGets: the guard is strict-exceed
// (gobump parity) - a require raised to exactly the candidate version still
// gets; the entry is then implied by a (go.mod identical without it) and
// removed as redundant.
func TestRunLoop_SkipGuardEqualVersionStillGets(t *testing.T) {
	tc := &fakeToolchain{
		base: map[string]string{"example.com/a": "v1.0.0", "example.com/b": "v1.0.0"},
		getEffects: map[string]map[string]string{
			"example.com/a@v2.0.0": {"example.com/b": "v2.0.0"},
		},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/a", id: "GO-A-1", fixed: "v2.0.0"},
		{module: "example.com/b", id: "GO-B-1", fixed: "v2.0.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/a", Version: "v2.0.0", FromCVE: true, VulnIDs: []string{"GO-A-1"}},
			{Module: "example.com/b", Version: "v2.0.0", FromCVE: true, VulnIDs: []string{"GO-B-1"}},
		},
		Baseline: map[string]string{"example.com/a": "v1.0.0", "example.com/b": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Contains(t, tc.getLog, "example.com/b@v2.0.0", "equal require must still get")
	assert.Equal(t, []string{"example.com/a@v2.0.0"}, result.FinalDeps)
	assert.Empty(t, result.Residuals)
}

// TestRunLoop_LoadBearingRaisedEntryKept: an entry whose module another
// entry's closure raises past it, but whose own get had load-bearing side
// effects (its closure fixed a third, non-candidate module), is kept - the
// final go.mod differs without it.
func TestRunLoop_LoadBearingRaisedEntryKept(t *testing.T) {
	tc := &fakeToolchain{
		base: map[string]string{
			"example.com/a": "v1.0.0",
			"example.com/b": "v1.0.0",
			"example.com/d": "v1.0.0",
		},
		getEffects: map[string]map[string]string{
			"example.com/b@v1.4.0": {"example.com/d": "v2.0.0"},
			"example.com/a@v2.0.0": {"example.com/b": "v1.5.0"},
		},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/a", id: "GO-A-1", fixed: "v2.0.0"},
		{module: "example.com/b", id: "GO-B-1", fixed: "v1.4.0"},
		{module: "example.com/d", id: "GO-D-1", fixed: "v2.0.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		// b first: its get executes (and fixes d) before a's closure raises b
		// past its own candidate version.
		Seeds: []Candidate{
			{Module: "example.com/b", Version: "v1.4.0", FromCVE: true, VulnIDs: []string{"GO-B-1"}},
			{Module: "example.com/a", Version: "v2.0.0", FromCVE: true, VulnIDs: []string{"GO-A-1"}},
		},
		Baseline: map[string]string{"example.com/a": "v1.0.0", "example.com/b": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.ElementsMatch(t, []string{"example.com/a@v2.0.0", "example.com/b@v1.4.0"}, result.FinalDeps,
		"the suspect is load-bearing and must be kept")
	for _, d := range result.Dropped {
		assert.False(t, d.Redundant, "%s dropped: %s", d.Module, d.Reason)
	}
	assert.Empty(t, result.Residuals)
	assert.Equal(t, "v2.0.0", result.Resolved["example.com/d"])
}

// TestRunLoop_AbandonedFixResidualNotSilentlyVanished: a CVE candidate
// dropped on the residual-free "pruned: not required" path, whose module is
// nonetheless still in the resolved graph at a vulnerable version, must
// surface as a residual - never vanish (and never count as fixed).
func TestRunLoop_AbandonedFixResidualNotSilentlyVanished(t *testing.T) {
	tc := &fakeToolchain{
		base:   map[string]string{"example.com/ghost": "v1.0.0"},
		pruned: map[string]bool{"example.com/ghost": true},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/ghost", id: "GO-G-1", fixed: "v1.5.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/ghost", Version: "v1.5.0", FromCVE: true, VulnIDs: []string{"GO-G-1"}},
		},
		Baseline: map[string]string{"example.com/ghost": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.FinalDeps)
	require.Len(t, result.Residuals, 1)
	residual := result.Residuals[0]
	assert.Equal(t, "example.com/ghost", residual.Module)
	assert.Equal(t, "v1.0.0", residual.ResolvedVersion)
	assert.Equal(t, []string{"GO-G-1"}, residual.VulnIDs)
	assert.Contains(t, residual.Reason, "fix abandoned")
	assert.Contains(t, residual.Reason, "pruned by go mod tidy")
	assert.Contains(t, residual.Reason, "advisory persists at v1.0.0")
	assert.Contains(t, result.RemainingVulnIDs, "GO-G-1")
}

// TestRunLoop_IntroducedFixableAdvisoryRaisedAndFixed: an advisory that
// applies only to the bumped-to version and HAS a fix is raised and applied
// by the fixpoint loop - nothing residual, nothing to classify.
func TestRunLoop_IntroducedFixableAdvisoryRaisedAndFixed(t *testing.T) {
	tc := &fakeToolchain{base: map[string]string{"example.com/step": "v1.0.0"}}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/step", id: "GO-S-1", fixed: "v1.5.0"},
		{module: "example.com/step", id: "GO-S-2", introduced: "v1.4.0", fixed: "v1.8.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/step", Version: "v1.5.0", FromCVE: true, VulnIDs: []string{"GO-S-1"}},
		},
		Baseline:        map[string]string{"example.com/step": "v1.0.0"},
		BaselineVulnIDs: map[string]struct{}{"GO-S-1": {}},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, 2, result.Iterations)
	assert.Equal(t, []string{"example.com/step@v1.8.0"}, result.FinalDeps)
	assert.Empty(t, result.Residuals)
}

// TestRunLoop_IntroducedUnfixableAdvisoryClassified: an advisory that applies
// only to the bumped-to version with NO released fix is accepted (the fix
// forward is still right) but classified and reported as introduced.
func TestRunLoop_IntroducedUnfixableAdvisoryClassified(t *testing.T) {
	tc := &fakeToolchain{base: map[string]string{"example.com/fwd": "v1.0.0"}}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/fwd", id: "GO-OLD-1", fixed: "v2.0.0"},
		{module: "example.com/fwd", id: "GO-NEW-1", introduced: "v2.0.0"}, // no released fix
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/fwd", Version: "v2.0.0", FromCVE: true, VulnIDs: []string{"GO-OLD-1"}},
		},
		Baseline:        map[string]string{"example.com/fwd": "v1.0.0"},
		BaselineVulnIDs: map[string]struct{}{"GO-OLD-1": {}},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, []string{"example.com/fwd@v2.0.0"}, result.FinalDeps, "the forward fix still applies")
	require.Len(t, result.Residuals, 1)
	residual := result.Residuals[0]
	assert.True(t, residual.Introduced)
	assert.Equal(t, []string{"GO-NEW-1"}, residual.VulnIDs)
	assert.Contains(t, residual.Reason, "introduced by bump to v2.0.0")
	assert.Contains(t, residual.Reason, "not present at baseline")
	assert.Contains(t, residual.Reason, "no released fix")
}

// TestRunLoop_NilBaselineSkipsClassification: without BaselineVulnIDs the
// classification is disabled entirely (fail open) - existing callers see
// unchanged residuals.
func TestRunLoop_NilBaselineSkipsClassification(t *testing.T) {
	tc := &fakeToolchain{base: map[string]string{"example.com/fwd": "v1.0.0"}}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/fwd", id: "GO-OLD-1", fixed: "v2.0.0"},
		{module: "example.com/fwd", id: "GO-NEW-1", introduced: "v2.0.0"}, // no released fix
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/fwd", Version: "v2.0.0", FromCVE: true, VulnIDs: []string{"GO-OLD-1"}},
		},
		Baseline: map[string]string{"example.com/fwd": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	require.Len(t, result.Residuals, 1)
	assert.False(t, result.Residuals[0].Introduced)
	assert.Equal(t, "no released fix", result.Residuals[0].Reason)
}

// TestRunLoop_DegradedReachability_UnrequiredModuleNotResidual: the flux
// mirror. Precise reachability is unavailable (linkedErr), but the tidied
// go.mod's go directive qualifies (>= 1.17, the default fixture), so the
// degraded module-level signal takes over: graphonly is pruned by tidy
// (never required) and must be reported as UNLINKED (via UnrequiredModules
// and an empty Residuals set), never as a residual. The api fix breaks the
// lagging exporter, so the type-check gate adopts a repaired set via
// trialApply/scanTargets - proving the MANDATORY filtering (Step 2): without
// it, the unfiltered trial rescan would see graphonly's advisory as newly
// introduced and surface a residual.
func TestRunLoop_DegradedReachability_UnrequiredModuleNotResidual(t *testing.T) {
	tc := otelLikeChecker(&fakeToolchain{
		base: map[string]string{
			"example.com/api":       "v0.19.0",
			"example.com/exporter":  "v0.19.0",
			"example.com/graphonly": "v1.0.0",
		},
		pruned:    map[string]bool{"example.com/graphonly": true},
		linkedErr: errors.New("go list -deps: build constraints exclude all Go files"),
	}, []string{"v0.19.0", "v0.20.0", "v0.21.0", "v0.22.0"})
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/api", id: "GO-1", fixed: "v0.21.0"},
		{module: "example.com/graphonly", id: "GO-GRAPH-1", fixed: "v2.0.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/api", Version: "v0.21.0", FromCVE: true, VulnIDs: []string{"GO-1"}},
			{Module: "example.com/graphonly", Version: "v2.0.0", FromCVE: true, VulnIDs: []string{"GO-GRAPH-1"}},
		},
		Baseline: map[string]string{
			"example.com/api":       "v0.19.0",
			"example.com/exporter":  "v0.19.0",
			"example.com/graphonly": "v1.0.0",
		},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Nil(t, result.Linked, "precise reachability unavailable")
	assert.Equal(t, []string{"example.com/api@v0.21.0", "example.com/exporter@v0.21.0"}, result.FinalDeps,
		"graphonly must not survive: pruned and unlinkable; the gate repaired exporter")
	assert.Empty(t, result.Residuals, "an unrequired-and-unlinkable module is neither fixed nor residual")

	var graphonlyDropped bool
	for _, d := range result.Dropped {
		if d.Module == "example.com/graphonly" {
			graphonlyDropped = true
			assert.Contains(t, d.Reason, "pruned by go mod tidy: not required by the tidied go.mod")
		}
	}
	assert.True(t, graphonlyDropped, "graphonly must be recorded as dropped")

	require.NotNil(t, result.UnrequiredModules)
	assert.Equal(t, map[string]struct{}{"example.com/graphonly": {}}, result.UnrequiredModules)
}

// TestRunLoop_DegradedReachability_NoFixNotResidual: mirrors the "no
// released fix" case - without the degraded filter, graphonly would surface
// a "no released fix" residual purely because it's still in the resolved
// build list; the degraded signal must exclude it from the rescan entirely
// (it's provably never linked) so no residual is ever synthesized.
func TestRunLoop_DegradedReachability_NoFixNotResidual(t *testing.T) {
	tc := &fakeToolchain{
		base: map[string]string{
			"example.com/other":     "v1.0.0",
			"example.com/graphonly": "v1.0.0",
		},
		pruned:    map[string]bool{"example.com/graphonly": true},
		linkedErr: errors.New("go list -deps: build constraints exclude all Go files"),
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/graphonly", id: "GO-GRAPH-2"}, // no released fix
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.Residuals, "graphonly's advisory must never be scanned in degraded mode")
	require.NotNil(t, result.UnrequiredModules)
	assert.Contains(t, result.UnrequiredModules, "example.com/graphonly")
}

// TestRunLoop_DegradedReachability_OldGoDirectiveDisablesSignal: the go
// directive guard. A pre-1.17 tidied go.mod cannot be trusted to cover the
// full import closure in its require block, so the degraded signal must stay
// off entirely and behavior reverts to the OLD (pre-degraded-signal)
// outcome: the abandoned fix surfaces as a residual, exactly like
// TestRunLoop_AbandonedFixResidualNotSilentlyVanished.
func TestRunLoop_DegradedReachability_OldGoDirectiveDisablesSignal(t *testing.T) {
	tc := &fakeToolchain{
		base:      map[string]string{"example.com/ghost": "v1.0.0"},
		pruned:    map[string]bool{"example.com/ghost": true},
		linkedErr: errors.New("go list -deps: build constraints exclude all Go files"),
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/ghost", id: "GO-G-1", fixed: "v1.5.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDirWithGo(t, "1.16"), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/ghost", Version: "v1.5.0", FromCVE: true, VulnIDs: []string{"GO-G-1"}},
		},
		Baseline: map[string]string{"example.com/ghost": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.FinalDeps)
	require.Len(t, result.Residuals, 1)
	residual := result.Residuals[0]
	assert.Equal(t, "example.com/ghost", residual.Module)
	assert.Equal(t, "v1.0.0", residual.ResolvedVersion)
	assert.Contains(t, residual.Reason, "fix abandoned")
	assert.Contains(t, residual.Reason, "pruned by go mod tidy: not required by the tidied go.mod")
	assert.Contains(t, residual.Reason, "advisory persists at v1.0.0")
	assert.Nil(t, result.UnrequiredModules, "a pre-1.17 tidied go.mod must disable the degraded signal")
}

// TestRunLoop_DegradedReachability_ReplaceResolvedNotUnrequired: the
// replace-resolved edge case. The require block names the OLD (replaced)
// path; the resolved graph and the advisory both name the NEW (replacement)
// path. degradedUnlinked must fail open through the replace identity - the
// module is genuinely required (under its old name) and must neither land
// in UnrequiredModules nor get an info-classification; the advisory is
// reported as the upstream replace's hold-back residual.
func TestRunLoop_DegradedReachability_ReplaceResolvedNotUnrequired(t *testing.T) {
	tc := &fakeToolchain{
		base: map[string]string{"example.com/old": "v1.0.0"},
		pristineReplaces: map[string]ReplaceTarget{
			"example.com/old": {Path: "example.com/new", Version: "v1.0.0"},
		},
		linkedErr: errors.New("go list -deps: build constraints exclude all Go files"),
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/new", id: "GO-NEW-1", fixed: "v1.5.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/new", Version: "v1.5.0", FromCVE: true, VulnIDs: []string{"GO-NEW-1"}},
		},
		Baseline: map[string]string{"example.com/new": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Empty(t, result.FinalReplaces)
	require.Len(t, result.Residuals, 1)
	assert.Equal(t, "upstream go.mod replace-pins example.com/old (hold-back)", result.Residuals[0].Reason)

	require.NotNil(t, result.UnrequiredModules)
	assert.NotContains(t, result.UnrequiredModules, "example.com/new",
		"the replace's old path is required, so the new path must not be classified unrequired")
}

// TestRunLoop_DegradedReachability_PrecisePathUnaffected: regression guard -
// with precise reachability available (linked non-nil), UnrequiredModules
// must stay nil and existing pruned-module residual behavior is byte-for-
// byte identical to TestRunLoop_AbandonedFixResidualNotSilentlyVanished.
func TestRunLoop_DegradedReachability_PrecisePathUnaffected(t *testing.T) {
	tc := &fakeToolchain{
		base:   map[string]string{"example.com/ghost": "v1.0.0"},
		pruned: map[string]bool{"example.com/ghost": true},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/ghost", id: "GO-G-1", fixed: "v1.5.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/ghost", Version: "v1.5.0", FromCVE: true, VulnIDs: []string{"GO-G-1"}},
		},
		Baseline: map[string]string{"example.com/ghost": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	require.NotNil(t, result.Linked, "this fixture's default fake behavior reports precise reachability")
	assert.Nil(t, result.UnrequiredModules, "precise reachability must disable the degraded signal")
	require.Len(t, result.Residuals, 1)
	assert.Contains(t, result.Residuals[0].Reason, "fix abandoned")
}

// TestRunLoop_CtxLoggerAttributesRecords confirms RunLoop's log records
// carry whatever logger the caller stashed on ctx (see internal/logging),
// not just slog.Default() - the mechanism the per-file bump run relies on to
// attribute this loop's warnings back to a melange spec file.
func TestRunLoop_CtxLoggerAttributesRecords(t *testing.T) {
	tc := &fakeToolchain{
		base:      map[string]string{"example.com/mod": "v1.0.0"},
		linkedErr: errors.New("go list: build constraints exclude all Go files"),
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/mod", id: "GO-9003", fixed: "v1.2.0"},
	}}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil)).With("file", "x.yaml")
	ctx := logging.Into(t.Context(), logger)

	_, err := RunLoop(ctx, tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Baseline: map[string]string{"example.com/mod": "v1.0.0"},
	}, Options{})
	require.NoError(t, err)

	out := buf.String()
	require.NotEmpty(t, out, "the failed-reachability fixture must produce log output")
	for line := range strings.SplitSeq(strings.TrimRight(out, "\n"), "\n") {
		assert.Contains(t, line, "file=x.yaml", "every record must carry the ctx-supplied attribute")
	}
}

// TestRunLoop_DegradedReachability_LinkedStdWarnOnce: the linked-stdlib
// lookup can fire twice per RunLoop call (once post-fixpoint, once more from
// adoptTrial when the type-check gate adopts its repaired set) - the warning
// must log only once. A failing LinkedStd stands in for a fake capability
// function.
func TestRunLoop_DegradedReachability_LinkedStdWarnOnce(t *testing.T) {
	tc := otelLikeChecker(&fakeToolchain{
		base: map[string]string{
			"example.com/api":      "v0.19.0",
			"example.com/exporter": "v0.19.0",
		},
		linkedStdErr: errors.New("go list -deps: boom"),
	}, []string{"v0.19.0", "v0.20.0", "v0.21.0", "v0.22.0"})
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/api", id: "GO-1", fixed: "v0.21.0"},
	}}

	handler := &countingHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(handler))
	t.Cleanup(func() { slog.SetDefault(prev) })

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Seeds:    []Candidate{{Module: "example.com/api", Version: "v0.21.0", FromCVE: true, VulnIDs: []string{"GO-1"}}},
		Baseline: map[string]string{"example.com/api": "v0.19.0", "example.com/exporter": "v0.19.0"},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Contains(t, result.FinalDeps, "example.com/exporter@v0.21.0", "the gate must adopt a repaired set for adoptTrial to fire")
	assert.Equal(t, 1, handler.count("linked stdlib package lookup unavailable"),
		"the warning must be logged exactly once despite two lookup attempts")
}

// TestRunLoop_DegradedReachability_TrialUsesTrialRequirements: the
// trialApply/scanTargets wiring is load-bearing (Step 2's "MANDATORY" call
// site) - proven here by a fixture where the trial's requirements genuinely
// differ from the main loop's, unlike every other degraded fixture (which
// uses the fake's STATIC `pruned` set). `pruneUnless` ties graphonly's
// presence in Requirements() to whether exporter's `go get` ran THIS attempt:
//
//   - Main loop: only the api fix is applied, so graphonly is pruned
//     (unrequired) and excluded from the rescan.
//   - The type-check gate's repair pins exporter; the adopt trial therefore
//     requires graphonly, still at its vulnerable base version. The trial's
//     own requirements must make the rescan scan it and surface the advisory
//     as a residual.
//
// Mutating trialApply's scanTargets call to pass l.requirements/l.replaces
// (the main loop's STALE requirements) instead of tr.requirements/
// tr.replaces would see graphonly as unrequired in the trial too and hide the
// advisory.
func TestRunLoop_DegradedReachability_TrialUsesTrialRequirements(t *testing.T) {
	tc := otelLikeChecker(&fakeToolchain{
		base: map[string]string{
			"example.com/api":       "v0.19.0",
			"example.com/exporter":  "v0.19.0",
			"example.com/graphonly": "v1.0.0",
		},
		pruneUnless: map[string]string{"example.com/graphonly": "example.com/exporter"},
		linkedErr:   errors.New("go list -deps: build constraints exclude all Go files"),
	}, []string{"v0.19.0", "v0.20.0", "v0.21.0", "v0.22.0"})
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/api", id: "GO-1", fixed: "v0.21.0"},
		{module: "example.com/graphonly", id: "GO-GRAPH-3", fixed: "v2.0.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds:   []Candidate{{Module: "example.com/api", Version: "v0.21.0", FromCVE: true, VulnIDs: []string{"GO-1"}}},
		Baseline: map[string]string{
			"example.com/api":       "v0.19.0",
			"example.com/exporter":  "v0.19.0",
			"example.com/graphonly": "v1.0.0",
		},
	}, Options{})

	require.NoError(t, err)
	assert.Nil(t, result.Linked, "precise reachability unavailable")
	assert.Contains(t, result.FinalDeps, "example.com/exporter@v0.21.0", "the gate must adopt a repaired set")
	require.Len(t, result.Residuals, 1, "graphonly is required in the adopted graph: its advisory must surface")
	assert.Equal(t, "example.com/graphonly", result.Residuals[0].Module)
	assert.NotContains(t, result.UnrequiredModules, "example.com/graphonly",
		"the adopted (trial) graph requires graphonly")
}

// TestRunLoop_DegradedReachability_SelfReplaceKeyFailsOpen: degradedUnlinked's
// first replace check (`replaces[module]` - a direct KEY hit) covers a
// self-replace (`replace m => m vX`, OldPath == Module): the module appears
// as a replace key AND is absent from the require block (a user-authored
// self-pin the tidied go.mod never lists in require - distinct from
// ReplaceResolvedNotUnrequired's old-path-required branch, which covers an
// old != new replace instead). Must fail open (never classified unrequired).
func TestRunLoop_DegradedReachability_SelfReplaceKeyFailsOpen(t *testing.T) {
	tc := &fakeToolchain{
		base: map[string]string{
			"example.com/other":   "v1.0.0",
			"example.com/selfpin": "v1.0.0",
		},
		pruned:    map[string]bool{"example.com/selfpin": true},
		linkedErr: errors.New("go list -deps: build constraints exclude all Go files"),
	}
	sc := &fakeScanner{}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/selfpin", Version: "v1.0.0", Replace: true, ReplaceOld: "example.com/selfpin"},
		},
	}, Options{})

	require.NoError(t, err)
	assert.True(t, result.Converged)
	assert.Equal(t, []string{"example.com/selfpin=example.com/selfpin@v1.0.0"}, result.FinalReplaces,
		"the self-replace must survive: checkReplaceCandidate never demands it be required")

	require.NotNil(t, result.UnrequiredModules)
	assert.NotContains(t, result.UnrequiredModules, "example.com/selfpin",
		"a module present as a replace KEY must fail open, not be classified unrequired")
}

// fakeChecker adds the optional Checker seam to fakeToolchain, enabling
// the type-check gate: checkFn derives the report from the module graph the
// current apply produced (archFn, when set, also gets the arch and takes
// precedence); versions/requires model `go list -m -versions` and
// per-version go.mod require blocks ("module@version" keys).
type fakeChecker struct {
	*fakeToolchain
	checkFn  func(resolved map[string]string) *CheckReport
	archFn   func(arch string, resolved map[string]string) *CheckReport
	versions map[string][]string
	requires map[string]map[string]string
	// checks counts first-target-arch type-checks (one per trial);
	// archChecks every arch's.
	checks     int
	archChecks map[string]int
	mu         sync.Mutex
}

func (f *fakeChecker) Typecheck(ctx context.Context, dir string, target BuildTarget, arch string) (*CheckReport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if arch == TargetArches(target.Arches)[0] {
		f.checks++
	}
	if f.archChecks == nil {
		f.archChecks = make(map[string]int)
	}
	f.archChecks[arch]++
	lastCall := f.lastCall
	resolved, err := f.ListModules(ctx, dir)
	f.lastCall = lastCall
	if err != nil {
		return nil, err
	}
	switch {
	case f.archFn != nil:
		return f.archFn(arch, resolved), nil
	case f.checkFn != nil:
		return f.checkFn(resolved), nil
	}
	return &CheckReport{}, nil
}

// onArch restricts a checkFn's failures to one arch (other arches see the
// same graph with nothing failing).
func onArch(only string, fn func(map[string]string) *CheckReport) func(string, map[string]string) *CheckReport {
	return func(arch string, resolved map[string]string) *CheckReport {
		report := fn(resolved)
		if arch != only {
			report.Failed = nil
		}
		return report
	}
}

func (f *fakeChecker) ModuleVersions(_ context.Context, _, module string) ([]string, error) {
	return f.versions[module], nil
}

// RequiredBy derives `go mod graph` requirers from requires: every
// resolved module@version with a requires entry.
func (f *fakeChecker) RequiredBy(ctx context.Context, dir string) (map[string]map[string]string, error) {
	lastCall := f.lastCall
	resolved, err := f.ListModules(ctx, dir)
	f.lastCall = lastCall
	if err != nil {
		return nil, err
	}
	requiredBy := make(map[string]map[string]string)
	for module, version := range resolved {
		for dep, need := range f.requires[module+"@"+version] {
			if requiredBy[dep] == nil {
				requiredBy[dep] = make(map[string]string)
			}
			requiredBy[dep][module] = need
		}
	}
	return requiredBy, nil
}

func (f *fakeChecker) ModuleRequires(_ context.Context, _, module, version string) (map[string]string, error) {
	requires, ok := f.requires[module+"@"+version]
	if !ok {
		return nil, errors.New("unknown module version")
	}
	return requires, nil
}

// otelLikeChecker models the opentofu break: example.com/exporter (an
// otlploghttp stand-in) type-checks only against an example.com/api (otel/log)
// at or below what its own go.mod requires - raising api to v0.21.0 removes
// API exporter < v0.21.0 uses, while MVS happily resolves the graph.
func otelLikeChecker(tc *fakeToolchain, exporterVersions []string) *fakeChecker {
	requires := map[string]map[string]string{"example.com/api@v0.21.0": {}}
	for _, v := range []string{"v0.18.0", "v0.19.0", "v0.20.0", "v0.21.0", "v0.22.0"} {
		requires["example.com/exporter@"+v] = map[string]string{"example.com/api": v}
	}
	requires["example.com/exporter@v0.18.0"] = map[string]string{"example.com/api": "v0.19.0"}
	return &fakeChecker{
		fakeToolchain: tc,
		versions:      map[string][]string{"example.com/exporter": exporterVersions},
		requires:      requires,
		checkFn: func(resolved map[string]string) *CheckReport {
			report := &CheckReport{
				Failed: map[string][]string{},
				Modules: map[string]string{
					"example.com/test":          "",
					"example.com/exporter/otlp": "example.com/exporter",
					"example.com/api/log":       "example.com/api",
				},
				Imports: map[string][]string{"example.com/exporter/otlp": {"example.com/api/log"}},
			}
			if semver.Compare(resolved["example.com/api"], "v0.21.0") >= 0 &&
				semver.Compare(resolved["example.com/exporter"], "v0.21.0") < 0 {
				report.Failed["example.com/exporter/otlp"] = []string{
					"/modcache/example.com/exporter@" + resolved["example.com/exporter"] + "/log.go:5:17: undefined: api.KeyValue",
				}
			}
			return report
		},
	}
}

func TestTypecheckGate_FullSetPasses(t *testing.T) {
	tc := &fakeChecker{fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/x": "v1.0.0"}}}
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/x", id: "GO-1", fixed: "v1.1.0"}}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Seeds:    []Candidate{{Module: "example.com/x", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-1"}}},
		Baseline: map[string]string{"example.com/x": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/x@v1.1.0"}, result.FinalDeps)
	assert.Empty(t, result.Residuals)
	assert.Equal(t, 2, tc.checks, "one baseline type-check plus one full-set type-check")
}

func TestTypecheckGate_NoTypecheckSkipsGate(t *testing.T) {
	tc := &fakeChecker{fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/x": "v1.0.0"}}}
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/x", id: "GO-1", fixed: "v1.1.0"}}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds:   []Candidate{{Module: "example.com/x", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-1"}}},
	}, Options{NoTypecheck: true})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/x@v1.1.0"}, result.FinalDeps)
	assert.Zero(t, tc.checks)
}

func TestTypecheckGate_BaselineFailuresExcluded(t *testing.T) {
	// A package already broken in the pristine checkout (host noise, e.g.
	// a missing C library) must not count against the bump.
	tc := &fakeChecker{
		fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/x": "v1.0.0"}},
		checkFn: func(map[string]string) *CheckReport {
			return &CheckReport{
				Failed:  map[string][]string{"example.com/test/cgo": {"cgo.go:3:8: could not import C"}},
				Modules: map[string]string{"example.com/test/cgo": "", "example.com/x": "example.com/x"},
				Imports: map[string][]string{"example.com/test/cgo": {"example.com/x"}},
			}
		},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/x", id: "GO-1", fixed: "v1.1.0"}}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Seeds:    []Candidate{{Module: "example.com/x", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-1"}}},
		Baseline: map[string]string{"example.com/x": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/x@v1.1.0"}, result.FinalDeps)
	assert.Empty(t, result.Residuals)
	assert.Empty(t, result.Dropped)
	assert.Equal(t, 2, tc.checks, "baseline failure excluded: the full set passes first time")
}

func TestTypecheckGate_CoherenceRemedy(t *testing.T) {
	// The opentofu reference failure: the api fix tidies cleanly but breaks
	// the lagging exporter; the gate raises exporter to the MINIMAL version
	// whose go.mod requires the raised api (v0.21.0, not v0.22.0).
	tc := otelLikeChecker(&fakeToolchain{base: map[string]string{
		"example.com/api":      "v0.19.0",
		"example.com/exporter": "v0.19.0",
	}}, []string{"v0.19.0", "v0.20.0", "v0.21.0", "v0.22.0"})
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/api", id: "GO-1", fixed: "v0.21.0"}}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/api", Version: "v0.21.0", FromCVE: true, VulnIDs: []string{"GO-1"}, Severity: "HIGH"},
		},
		Baseline: map[string]string{"example.com/api": "v0.19.0", "example.com/exporter": "v0.19.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/api@v0.21.0", "example.com/exporter@v0.21.0"}, result.FinalDeps)
	assert.Equal(t, []string{"example.com/api"}, result.CVEBackedModules, "a coherence raise is not a security fix")
	assert.Empty(t, result.Residuals)
	assert.Equal(t, "v0.21.0", result.Resolved["example.com/exporter"])
	assert.Equal(t, 3, tc.checks, "baseline, failing full set, coherent set")
}

func TestTypecheckGate_ExistingEntryIsAFloor(t *testing.T) {
	// An existing deps entry (exporter@v0.19.0, itself a fix) must be
	// raisable by coherence, in place - never frozen, never duplicated.
	tc := otelLikeChecker(&fakeToolchain{base: map[string]string{
		"example.com/api":      "v0.19.0",
		"example.com/exporter": "v0.18.0",
	}}, []string{"v0.18.0", "v0.19.0", "v0.20.0", "v0.21.0"})
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/api", id: "GO-1", fixed: "v0.21.0"},
		{module: "example.com/exporter", id: "GO-2", fixed: "v0.19.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/exporter", Version: "v0.19.0", FromCVE: true, VulnIDs: []string{"GO-2"}},
			{Module: "example.com/api", Version: "v0.21.0", FromCVE: true, VulnIDs: []string{"GO-1"}},
		},
		Baseline: map[string]string{"example.com/api": "v0.19.0", "example.com/exporter": "v0.18.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/exporter@v0.21.0", "example.com/api@v0.21.0"}, result.FinalDeps)
	assert.ElementsMatch(t, []string{"example.com/exporter", "example.com/api"}, result.CVEBackedModules)
	assert.Empty(t, result.Residuals)
}

func TestTypecheckGate_RelaxSeverityOrderAndResidualReason(t *testing.T) {
	// a and b each type-check alone but not together, and no repair can help
	// (the conflict is in main-module code). Both are implicated; the LOW
	// fix is relaxed (dropped: it has one rung) even though the CRITICAL
	// one was seeded later; the loser is reported as a "breaks type-check"
	// residual.
	tc := &fakeChecker{
		fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/a": "v1.0.0", "example.com/b": "v1.0.0"}},
		requires:      map[string]map[string]string{},
		checkFn: func(resolved map[string]string) *CheckReport {
			report := &CheckReport{
				Failed:  map[string][]string{},
				Modules: map[string]string{"example.com/test": "", "example.com/a": "example.com/a", "example.com/b": "example.com/b"},
				Imports: map[string][]string{"example.com/test": {"example.com/a", "example.com/b"}},
			}
			if resolved["example.com/a"] == "v1.1.0" && resolved["example.com/b"] == "v1.1.0" {
				report.Failed["example.com/test"] = []string{"/src/test/main.go:7:2: a.X and b.X conflict"}
			}
			return report
		},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/a", id: "GO-A", fixed: "v1.1.0"},
		{module: "example.com/b", id: "GO-B", fixed: "v1.1.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/a", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-A"}, Severity: "LOW"},
			{Module: "example.com/b", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-B"}, Severity: "CRITICAL"},
		},
		Baseline: map[string]string{"example.com/a": "v1.0.0", "example.com/b": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/b@v1.1.0"}, result.FinalDeps)
	require.Len(t, result.Residuals, 1)
	residual := result.Residuals[0]
	assert.Equal(t, "example.com/a", residual.Module)
	assert.Equal(t, "v1.0.0", residual.ResolvedVersion)
	assert.Equal(t, "v1.1.0", residual.FixedVersion)
	assert.Equal(t, []string{"GO-A"}, residual.VulnIDs)
	assert.Equal(t, "breaks type-check: example.com/test: main.go:7:2: a.X and b.X conflict", residual.Reason)
	assert.Contains(t, result.Dropped, DroppedCandidate{
		Module: "example.com/a", Version: "v1.1.0",
		Reason: "breaks type-check: example.com/test: main.go:7:2: a.X and b.X conflict",
	})
}

// TestTypecheckGate_RelinkedAfterGateRevivesFix is the jenkins-operator
// oauth2 shape: o's vulnerable package (o/jws) is linked in the pristine
// graph and only drops out of the import graph once k is raised (k@v1.1.0 no
// longer imports it), so the full bump set sheds o's fix as unlinked. The
// type-check gate then rejects k and the final graph links o/jws again. The
// final rescan - the authoritative reachability judgement, made on the graph
// that ships - finds GO-O applicable, so o's fix is revived and gated in
// another round rather than left residual: the outcome must not depend on
// which higher pins (k) the input carried, or a second run (without them)
// would write something different.
func TestTypecheckGate_RelinkedAfterGateRevivesFix(t *testing.T) {
	jws := scan.VulnerableImport{Path: "example.com/o/jws"}
	tc := &fakeChecker{
		fakeToolchain: &fakeToolchain{
			base: map[string]string{"example.com/k": "v1.0.0", "example.com/o": "v1.0.0"},
			linkedPkgsFn: func(applied map[string]string) []string {
				if semver.Compare(applied["example.com/k"], "v1.1.0") >= 0 {
					return []string{"example.com/k"}
				}
				return []string{"example.com/k", jws.Path}
			},
		},
		checkFn: brokenAbove("example.com/k", "v1.1.0"),
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/k", id: "GO-K", fixed: "v1.1.0"},
		{module: "example.com/o", id: "GO-O", fixed: "v1.1.0", imports: []scan.VulnerableImport{jws}},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/k", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-K"}},
			{Module: "example.com/o", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-O"}},
		},
		VulnImports: map[string][]scan.VulnerableImport{"GO-O": {{Path: jws.Path}}},
		Baseline:    map[string]string{"example.com/k": "v1.0.0", "example.com/o": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Contains(t, result.LinkedPackages, jws.Path, "the final graph links the vulnerable package")
	assert.Equal(t, []string{"example.com/o@v1.1.0"}, result.FinalDeps, "o's fix is revived and validated")
	assert.Equal(t, []string{"GO-K"}, result.RemainingVulnIDs, "only the rejected k fix stays residual")
	for _, d := range result.Dropped {
		assert.NotEqual(t, "example.com/o", d.Module, "the stale unlinked drop is withdrawn: %+v", d)
	}
}

// brokenAbove is a checkFn whose module's own package fails to type-check
// at or above version.
func brokenAbove(module, version string) func(map[string]string) *CheckReport {
	return func(resolved map[string]string) *CheckReport {
		report := &CheckReport{Failed: map[string][]string{}, Modules: map[string]string{module: module}}
		if semver.Compare(resolved[module], version) >= 0 {
			report.Failed[module] = []string{"/modcache/" + module + "@" + resolved[module] + "/x.go:1:2: broken"}
		}
		return report
	}
}

func TestTypecheckGate_StepsDownFixRungs(t *testing.T) {
	// x has three fix rungs; v1.3.0 and v1.2.0 do not type-check. The gate
	// steps down one rung at a time to v1.1.0 (never to baseline), and only
	// the advisories fixed solely above it remain, citing the rejection.
	tc := &fakeChecker{
		fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/x": "v1.0.0"}},
		checkFn:       brokenAbove("example.com/x", "v1.2.0"),
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/x", id: "GO-HIGH", fixed: "v1.1.0", severity: "HIGH"},
		{module: "example.com/x", id: "GO-MED", fixed: "v1.2.0", severity: "MEDIUM"},
		{module: "example.com/x", id: "GO-LOW", fixed: "v1.3.0", severity: "LOW"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{{
			Module: "example.com/x", Version: "v1.3.0", FromCVE: true, VulnIDs: []string{"GO-HIGH", "GO-LOW", "GO-MED"}, Severity: "HIGH",
			Rungs: FixRungs(sc.mustScan(t, "example.com/x", "v1.0.0"), "example.com/x", nil),
		}},
		Baseline: map[string]string{"example.com/x": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/x@v1.1.0"}, result.FinalDeps)
	assert.Equal(t, "v1.1.0", result.Resolved["example.com/x"])
	require.Len(t, result.Residuals, 1)
	assert.ElementsMatch(t, []string{"GO-LOW", "GO-MED"}, result.Residuals[0].VulnIDs)
	assert.Equal(t, "breaks type-check: example.com/x: x.go:1:2: broken", result.Residuals[0].Reason)
	assert.Empty(t, result.Dropped, "relaxed, not dropped")
	assert.Equal(t, 4, tc.checks, "baseline plus one trial per rung")
}

// stepsDownSeed is TestTypecheckGate_StepsDownFixRungs' x: fix rungs
// v1.1.0 (HIGH), v1.2.0 (MEDIUM), v1.3.0 (LOW), seeded at the top.
func stepsDownSeed(t *testing.T) (*fakeScanner, ModrootRequest) {
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/x", id: "GO-HIGH", fixed: "v1.1.0", severity: "HIGH"},
		{module: "example.com/x", id: "GO-MED", fixed: "v1.2.0", severity: "MEDIUM"},
		{module: "example.com/x", id: "GO-LOW", fixed: "v1.3.0", severity: "LOW"},
	}}
	return sc, ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{{
			Module: "example.com/x", Version: "v1.3.0", FromCVE: true, VulnIDs: []string{"GO-HIGH", "GO-LOW", "GO-MED"}, Severity: "HIGH",
			Rungs: FixRungs(sc.mustScan(t, "example.com/x", "v1.0.0"), "example.com/x", nil),
		}},
		Baseline: map[string]string{"example.com/x": "v1.0.0"},
	}
}

func TestTypecheckGate_ArchSpecificBreakStepsDown(t *testing.T) {
	// As StepsDownFixRungs, but v1.2.0+ breaks only the arm64 build: every
	// trial checks both arches, so the gate relaxes x exactly as for an
	// amd64 break, and the residual names the arch.
	tc := &fakeChecker{
		fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/x": "v1.0.0"}},
		archFn:        onArch("arm64", brokenAbove("example.com/x", "v1.2.0")),
	}
	sc, req := stepsDownSeed(t)

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), req, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/x@v1.1.0"}, result.FinalDeps)
	require.Len(t, result.Residuals, 1)
	assert.ElementsMatch(t, []string{"GO-LOW", "GO-MED"}, result.Residuals[0].VulnIDs)
	assert.Equal(t, "breaks type-check: GOARCH=arm64: example.com/x: x.go:1:2: broken", result.Residuals[0].Reason)
	assert.Equal(t, map[string]int{"amd64": 4, "arm64": 4}, tc.archChecks, "baseline plus one trial per rung, each on both arches")
}

func TestTypecheckGate_SingleArchIgnoresOtherArchBreak(t *testing.T) {
	// The same arm64-only break with an x86_64-only target: arm64 is never
	// checked, and the top rung passes.
	tc := &fakeChecker{
		fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/x": "v1.0.0"}},
		archFn:        onArch("arm64", brokenAbove("example.com/x", "v1.2.0")),
	}
	sc, req := stepsDownSeed(t)
	req.Arches = []string{"amd64"}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), req, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/x@v1.3.0"}, result.FinalDeps)
	assert.Empty(t, result.Residuals)
	assert.Equal(t, map[string]int{"amd64": 2}, tc.archChecks, "baseline plus the full set, amd64 only")
}

func TestTypecheckGate_ArchSpecificBreakRepaired(t *testing.T) {
	// CoherenceRemedy with the lockstep break visible only on arm64: the
	// gate derives the same co-update repair from the arm64 failure.
	tc := otelLikeChecker(&fakeToolchain{base: map[string]string{
		"example.com/api":      "v0.19.0",
		"example.com/exporter": "v0.19.0",
	}}, []string{"v0.19.0", "v0.20.0", "v0.21.0", "v0.22.0"})
	tc.archFn, tc.checkFn = onArch("arm64", tc.checkFn), nil
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/api", id: "GO-1", fixed: "v0.21.0"}}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Seeds:    []Candidate{{Module: "example.com/api", Version: "v0.21.0", FromCVE: true, VulnIDs: []string{"GO-1"}, Severity: "HIGH"}},
		Baseline: map[string]string{"example.com/api": "v0.19.0", "example.com/exporter": "v0.19.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/api@v0.21.0", "example.com/exporter@v0.21.0"}, result.FinalDeps)
	assert.Empty(t, result.Residuals)
	assert.Equal(t, map[string]int{"amd64": 3, "arm64": 3}, tc.archChecks, "baseline, failing full set, coherent set")
}

func TestTypecheckGate_BaselineIsPerArch(t *testing.T) {
	// q already fails on arm64 only and p on amd64 only (pristine): q is
	// excluded on arm64 (counted once as unchecked, its arch named), but p's
	// amd64 baseline does not mask a new arm64 failure of p once x is
	// bumped - x has one rung, so it is dropped.
	tc := &fakeChecker{
		fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/x": "v1.0.0"}},
		archFn: func(arch string, resolved map[string]string) *CheckReport {
			report := &CheckReport{
				Failed:  map[string][]string{},
				Modules: map[string]string{"example.com/test/p": "", "example.com/test/q": "", "example.com/x": "example.com/x"},
				Imports: map[string][]string{"example.com/test/p": {"example.com/x"}},
			}
			switch arch {
			case "arm64":
				report.Failed["example.com/test/q"] = []string{"q.go:1:2: generated"}
				if resolved["example.com/x"] == "v1.1.0" {
					report.Failed["example.com/test/p"] = []string{"p.go:1:2: undefined: x.Old"}
				}
			case "amd64":
				report.Failed["example.com/test/p"] = []string{"p_amd64.go:1:2: generated"}
			}
			return report
		},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/x", id: "GO-1", fixed: "v1.1.0"}}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Seeds:    []Candidate{{Module: "example.com/x", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-1"}}},
		Baseline: map[string]string{"example.com/x": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Empty(t, result.FinalDeps)
	require.Len(t, result.Dropped, 1)
	assert.Equal(t, "breaks type-check: GOARCH=arm64: example.com/test/p: p.go:1:2: undefined: x.Old", result.Dropped[0].Reason)
	assert.Equal(t, 2, result.GateUnchecked, "p (amd64) and q (arm64), each counted once")
	assert.Equal(t, "example.com/test/p: p_amd64.go:1:2: generated", result.GateUncheckedFirst)
}

func TestMergeArchReports(t *testing.T) {
	arches := []string{"amd64", "arm64", "riscv64"}
	reports := []*CheckReport{
		{Failed: map[string][]string{"both": {"amd64 line"}}, Modules: map[string]string{"both": "m", "a": "ma"}},
		{
			Failed:  map[string][]string{"both": {"arm64 line"}, "late": {"late arm64", "second"}, "known": {"x"}},
			Modules: map[string]string{"both": "other", "late": "ml"},
			Imports: map[string][]string{"late": {"a"}},
		},
		{Failed: map[string][]string{"late": {"late riscv64"}}},
	}
	merged := mergeArchReports(arches, reports, map[string]map[string]struct{}{"arm64": {"known": {}}})
	assert.Equal(t, map[string][]string{
		"both": {"amd64 line"},
		"late": {"GOARCH=arm64,riscv64: late arm64", "second"},
	}, merged.Failed, "first arch's lines; arch named unless the first target arch fails it; baseline per arch")
	assert.Equal(t, map[string]string{"both": "m", "a": "ma", "late": "ml"}, merged.Modules)
	assert.Equal(t, map[string][]string{"late": {"a"}}, merged.Imports)
	assert.Equal(t, []string{"late arm64", "second"}, reports[1].Failed["late"], "inputs are not mutated")
	assert.Equal(t, "GOARCH=arm64,riscv64: late: late arm64", firstCheckError(map[string][]string{"late": merged.Failed["late"]}))
}

// mustScan returns the fake's findings for module@version.
func (f *fakeScanner) mustScan(t *testing.T, module, version string) []scan.Vulnerability {
	t.Helper()
	result, err := f.ScanPackages(t.Context(), []scan.Package{{Name: module, Version: version, Ecosystem: "Go"}})
	require.NoError(t, err)
	f.scans--
	return result.Vulnerabilities
}

func TestTypecheckGate_RelaxesImplicatedBeforeLessSevere(t *testing.T) {
	// b's own package breaks at its fix; a (LOW, otherwise first to go) is
	// not implicated and must survive. b has one rung, so it is dropped.
	tc := &fakeChecker{
		fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/a": "v1.0.0", "example.com/b": "v1.0.0"}},
		checkFn:       brokenAbove("example.com/b", "v1.1.0"),
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/a", id: "GO-A", fixed: "v1.1.0", severity: "LOW"},
		{module: "example.com/b", id: "GO-B", fixed: "v1.1.0", severity: "CRITICAL"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/a", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-A"}, Severity: "LOW"},
			{Module: "example.com/b", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-B"}, Severity: "CRITICAL"},
		},
		Baseline: map[string]string{"example.com/a": "v1.0.0", "example.com/b": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/a@v1.1.0"}, result.FinalDeps)
	require.Len(t, result.Residuals, 1)
	assert.Equal(t, "example.com/b", result.Residuals[0].Module)
	assert.Equal(t, []string{"GO-B"}, result.Residuals[0].VulnIDs)
}

func TestTypecheckGate_RepairsVictimThatIsAlsoImplicated(t *testing.T) {
	// The otlploghttp shape: the exporter is a CVE candidate whose own fix
	// version requires api above baseline (so it is implicated in the api
	// raise) AND the module that breaks. It must be repaired in place to the
	// coherent version, not skipped or relaxed.
	tc := otelLikeChecker(&fakeToolchain{base: map[string]string{
		"example.com/api":      "v0.18.0",
		"example.com/exporter": "v0.18.0",
	}}, []string{"v0.18.0", "v0.19.0", "v0.20.0", "v0.21.0", "v0.22.0"})
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/api", id: "GO-1", fixed: "v0.21.0"},
		{module: "example.com/exporter", id: "GO-2", fixed: "v0.19.0"},
	}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/exporter", Version: "v0.19.0", FromCVE: true, VulnIDs: []string{"GO-2"}},
			{Module: "example.com/api", Version: "v0.21.0", FromCVE: true, VulnIDs: []string{"GO-1"}},
		},
		Baseline: map[string]string{"example.com/api": "v0.18.0", "example.com/exporter": "v0.18.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/exporter@v0.21.0", "example.com/api@v0.21.0"}, result.FinalDeps)
	assert.Empty(t, result.Residuals)
	assert.Empty(t, result.Dropped)
	assert.Equal(t, 3, tc.checks, "baseline, failing set, repaired set")
}

func TestTypecheckGate_FailsClosed(t *testing.T) {
	seeds := []Candidate{{Module: "example.com/x", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-1"}}}
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/x", id: "GO-1", fixed: "v1.1.0"}}}
	tooNew := fmt.Errorf("toolchain go 1.99.0 is newer than choam's go/types (go1.26.4): %w", ErrToolchainTooNew)
	for _, tt := range []struct {
		name   string
		failAt int   // type-check call that fails (1 = baseline)
		err    error // nil: a generic tool failure
	}{
		{"baseline unavailable", 1, nil},
		{"trial tool failure", 2, nil},
		{"baseline toolchain too new", 1, tooNew},
		{"trial toolchain too new", 2, tooNew},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tc := &failingChecker{fakeChecker: &fakeChecker{fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/x": "v1.0.0"}}}, failAt: tt.failAt, err: tt.err}
			_, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{Modroot: ".", Seeds: seeds}, Options{})
			require.ErrorIs(t, err, ErrTypecheckGate)
			if tt.err != nil {
				require.ErrorIs(t, err, ErrToolchainTooNew, "the sentinel survives the gate's wrapping")
			}
			if tt.failAt == 1 {
				assert.Zero(t, tc.archChecks["arm64"], "arches run in order: a failing first arch stops the rest")
			}
		})
	}

}

// failingChecker fails the failAt-th Typecheck call with err (a generic tool
// failure when nil).
type failingChecker struct {
	*fakeChecker
	failAt int
	err    error
}

func (f *failingChecker) Typecheck(ctx context.Context, dir string, target BuildTarget, arch string) (*CheckReport, error) {
	f.mu.Lock()
	fail := arch == TargetArches(target.Arches)[0] && f.checks+1 == f.failAt
	if fail {
		f.checks++
	}
	f.mu.Unlock()
	if fail && f.err != nil {
		return nil, f.err
	}
	if fail {
		return nil, errors.New("go list: exit status 2")
	}
	return f.fakeChecker.Typecheck(ctx, dir, target, arch)
}

func TestTypecheckGate_CancellationPropagates(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	tc := &fakeChecker{
		fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/x": "v1.0.0"}},
		checkFn: func(map[string]string) *CheckReport {
			cancel()
			return &CheckReport{}
		},
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/x", id: "GO-1", fixed: "v1.1.0"}}}

	_, err := RunLoop(ctx, tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds:   []Candidate{{Module: "example.com/x", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-1"}}},
	}, Options{})

	require.ErrorIs(t, err, context.Canceled)
}

// TestLogTrial_RecordShape pins the trial/repair trace records: pins with
// roles, a capped resolved diff against baseline, failing owners and the
// first type-check errors, repair decisions - and nothing at all (no
// formatting) when Debug is disabled.
func TestLogTrial_RecordShape(t *testing.T) {
	baseline := map[string]string{"example.com/gone": "v1.0.0"}
	resolved := map[string]string{}
	for i := range maxTrialLogDiff + 5 {
		module := "example.com/m" + string(rune('a'+i))
		baseline[module] = "v1.0.0"
		resolved[module] = "v1.1.0"
	}
	l := &loop{req: ModrootRequest{Modroot: "."}, baselineResolved: baseline}
	pins := []*candState{
		{Module: "example.com/cve", Version: "v1.1.0", FromCVE: true, seed: true},
		{Module: "example.com/seed", Version: "v1.0.0", seed: true},
		{Module: "example.com/rem", Version: "v0.0.0-20260226221140-a57be14db171", remedy: true},
		{Module: "example.com/coh", Version: "v0.2.0", repair: true},
		{Module: "example.com/new", Version: "v2.0.0", Replace: true, ReplaceOld: "example.com/old"},
	}
	st := &trialOutcome{
		report:   &CheckReport{Modules: map[string]string{"example.com/x/p": "example.com/x", "example.com/app": ""}},
		resolved: resolved,
		failures: map[string][]string{
			"example.com/x/p": {"/cache/example.com/x@v1/p.go:1:2: undefined: Foo"},
			"example.com/app": {"/src/main.go:3:4: broken"},
		},
	}

	trace := &traceCapture{}
	ctx := logging.Into(t.Context(), slog.New(trace))
	l.logTrial(ctx, trialLog{purpose: "gate: relaxed", subject: "example.com/cve", pins: pins, resolved: resolved, checked: st})
	l.logTrial(ctx, trialLog{purpose: "gate: converged set", pins: pins[:1], reject: "go: boom\nmore"})
	l.logTrial(ctx, trialLog{purpose: "gate: converged set", pins: pins[:1], resolved: resolved, raises: []raise{{module: "example.com/r", version: "v1.2.0"}}, residuals: 2})
	l.logRepair(ctx, repairLog{module: "example.com/s", from: "v0.1.0", to: "v0.2.0", source: "version walk",
		outgrown: map[string]string{"example.com/api": "v0.2.0"}})
	l.logRepair(ctx, repairLog{module: "example.com/s", from: "v0.1.0", skip: "no coherent version"})

	require.Len(t, trace.records, 5)
	gate := trace.records[0].attrs
	assert.Equal(t, trialLogMsg, trace.records[0].msg)
	assert.Equal(t, []string{
		"example.com/cve@v1.1.0(cve)", "example.com/seed@v1.0.0(seed)", "example.com/rem@v0.0.0-20260226221140-a57be14db171(remedy)",
		"example.com/coh@v0.2.0(coherence)", "example.com/old=example.com/new@v2.0.0(raise)",
	}, gate["pins"])
	assert.Equal(t, "example.com/cve", gate["subject"])
	diff := gate["resolved_diff"].([]string)
	require.Len(t, diff, maxTrialLogDiff+1)
	assert.Equal(t, "example.com/ma v1.0.0->v1.1.0", diff[0])
	assert.Equal(t, "+6 more", diff[maxTrialLogDiff], "30 raised modules plus one removed, capped")
	assert.Equal(t, "breaks type-check", gate["outcome"])
	assert.Equal(t, int64(2), gate["failing"])
	assert.Equal(t, []string{"(main)", "example.com/x"}, gate["failing_owners"])
	assert.Equal(t, []string{"example.com/app: main.go:3:4: broken", "example.com/x/p: p.go:1:2: undefined: Foo"}, gate["errors"])

	assert.Equal(t, "rejected", trace.records[1].attrs["outcome"])
	assert.Equal(t, "go: boom", trace.records[1].attrs["reject"])
	assert.Equal(t, []string{"example.com/r@v1.2.0"}, trace.records[2].attrs["raises"])
	assert.Equal(t, int64(2), trace.records[2].attrs["residuals"])

	assert.Equal(t, repairLogMsg, trace.records[3].msg)
	assert.Equal(t, "raise", trace.records[3].attrs["decision"])
	assert.Equal(t, []string{"example.com/api@v0.2.0"}, trace.records[3].attrs["outgrown"])
	assert.Equal(t, "v0.2.0", trace.records[3].attrs["to"])
	assert.Equal(t, "skip", trace.records[4].attrs["decision"])
	assert.Equal(t, "no coherent version", trace.records[4].attrs["reason"])

	var buf bytes.Buffer
	quiet := logging.Into(t.Context(), slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	l.logTrial(quiet, trialLog{purpose: "gate: relaxed", pins: pins, resolved: resolved, checked: st})
	l.logRepair(quiet, repairLog{module: "example.com/s", skip: "x"})
	assert.Empty(t, buf.String(), "trace records are Debug-only")
}

// impliesFixture: a@v2.0.0's closure raises b to v2.0.0 (and, when mutual,
// b@v2.0.0's raises a); both carry an advisory fixed at v2.0.0.
func impliesFixture(mutual bool) (*fakeChecker, *fakeScanner) {
	effects := map[string]map[string]string{"example.com/a@v2.0.0": {"example.com/b": "v2.0.0"}}
	requires := map[string]map[string]string{
		"example.com/a@v2.0.0": {"example.com/b": "v2.0.0"},
		"example.com/b@v2.0.0": {},
	}
	if mutual {
		effects["example.com/b@v2.0.0"] = map[string]string{"example.com/a": "v2.0.0"}
		requires["example.com/b@v2.0.0"] = map[string]string{"example.com/a": "v2.0.0"}
	}
	tc := &fakeChecker{
		fakeToolchain: &fakeToolchain{
			base:       map[string]string{"example.com/a": "v1.0.0", "example.com/b": "v1.0.0"},
			getEffects: effects,
		},
		requires: requires,
	}
	sc := &fakeScanner{advisories: []fakeAdvisory{
		{module: "example.com/a", id: "GO-A-1", fixed: "v2.0.0", severity: "HIGH"},
		{module: "example.com/b", id: "GO-B-1", fixed: "v2.0.0", severity: "HIGH"},
	}}
	return tc, sc
}

func impliesRequest(seeds ...string) ModrootRequest {
	req := ModrootRequest{
		Modroot:  ".",
		Baseline: map[string]string{"example.com/a": "v1.0.0", "example.com/b": "v1.0.0"},
	}
	for _, module := range seeds {
		req.Seeds = append(req.Seeds, Candidate{Module: module, Version: "v2.0.0", FromCVE: true,
			VulnIDs: []string{"GO-" + strings.ToUpper(module[len(module)-1:]) + "-1"}, Severity: "HIGH"})
	}
	return req
}

// TestMinimise_BelowBaselineRemoved: an entry older than upstream is removed
// as matching/regressing upstream, without a trial.
func TestMinimise_BelowBaselineRemoved(t *testing.T) {
	tc := &fakeToolchain{base: map[string]string{"example.com/old": "v1.2.0", "example.com/x": "v1.0.0"}}
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/x", id: "GO-X-1", fixed: "v1.1.0"}}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot: ".",
		Seeds: []Candidate{
			{Module: "example.com/old", Version: "v1.0.0", FromCVE: true, VulnIDs: []string{"GO-OLD-1"}},
			{Module: "example.com/x", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-X-1"}},
		},
		Baseline: map[string]string{"example.com/old": "v1.2.0", "example.com/x": "v1.0.0"},
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/x@v1.1.0"}, result.FinalDeps)
	require.Len(t, result.Dropped, 1)
	assert.True(t, result.Dropped[0].Redundant)
	assert.Contains(t, result.Dropped[0].Reason, "go.mod already at newer v1.2.0")
}

// TestMinimise_ImpliedPinRemoved: b is implied by a (a's go.mod requires it),
// so it is removed - its advisory stays fixed, the removal names a - and a
// second run on the output removes nothing and adds nothing.
func TestMinimise_ImpliedPinRemoved(t *testing.T) {
	tc, sc := impliesFixture(false)
	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), impliesRequest("example.com/a", "example.com/b"), Options{NoTypecheck: true})

	require.NoError(t, err)
	assert.Equal(t, []string{"example.com/a@v2.0.0"}, result.FinalDeps)
	assert.Equal(t, "v2.0.0", result.Resolved["example.com/b"])
	assert.Empty(t, result.Residuals)
	require.Len(t, result.Dropped, 1)
	assert.Equal(t, "example.com/b", result.Dropped[0].Module)
	assert.True(t, result.Dropped[0].Redundant)
	assert.Contains(t, result.Dropped[0].Reason, "implied by example.com/a@v2.0.0")

	tc, sc = impliesFixture(false)
	again, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), impliesRequest("example.com/a"), Options{NoTypecheck: true})
	require.NoError(t, err)
	assert.Equal(t, result.FinalDeps, again.FinalDeps, "idempotent")
	assert.Empty(t, again.Dropped)
}

// TestMinimise_MutuallyImplyingKeepsOne: of two entries implying each other
// exactly one survives, the same one whatever the seed order.
func TestMinimise_MutuallyImplyingKeepsOne(t *testing.T) {
	for _, seeds := range [][]string{{"example.com/a", "example.com/b"}, {"example.com/b", "example.com/a"}} {
		tc, sc := impliesFixture(true)
		result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), impliesRequest(seeds...), Options{NoTypecheck: true})
		require.NoError(t, err)
		assert.Equal(t, []string{"example.com/b@v2.0.0"}, result.FinalDeps, "seeds %v", seeds)
		assert.Empty(t, result.Residuals)
	}
}

// TestMinimise_EffectiveEntriesKept: entries that each change the final
// go.mod are kept.
func TestMinimise_EffectiveEntriesKept(t *testing.T) {
	tc, sc := impliesFixture(false)
	tc.getEffects = nil
	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), impliesRequest("example.com/a", "example.com/b"), Options{NoTypecheck: true})

	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"example.com/a@v2.0.0", "example.com/b@v2.0.0"}, result.FinalDeps)
	assert.Empty(t, result.Dropped)
}

// TestMinimise_UserReplaces: user-authored replaces pass through, except a
// self-replace (old == new) at or below the baseline-resolved version, which
// pins nothing upstream does not already select and is retired as redundant.
func TestMinimise_UserReplaces(t *testing.T) {
	run := func(t *testing.T, seed Candidate) *ModrootResult {
		tc := &fakeToolchain{base: map[string]string{"example.com/x": "v1.1.0"}, linked: []string{"example.com/x", "example.com/fork"}}
		result, err := RunLoop(t.Context(), tc, &fakeScanner{}, newTestModuleDir(t), ModrootRequest{
			Modroot:  ".",
			Seeds:    []Candidate{seed},
			Baseline: map[string]string{"example.com/x": "v1.1.0"},
		}, Options{})
		require.NoError(t, err)
		return result
	}
	t.Run("self-replace at baseline retired", func(t *testing.T) {
		result := run(t, Candidate{Module: "example.com/x", Version: "v1.1.0", Replace: true})
		assert.Empty(t, result.FinalReplaces)
		require.Len(t, result.Dropped, 1)
		assert.True(t, result.Dropped[0].Redundant)
		assert.Contains(t, result.Dropped[0].Reason, "self-replace at or below the baseline-resolved v1.1.0")
	})
	t.Run("self-replace above baseline kept", func(t *testing.T) {
		result := run(t, Candidate{Module: "example.com/x", Version: "v1.2.0", Replace: true})
		assert.Equal(t, []string{"example.com/x=example.com/x@v1.2.0"}, result.FinalReplaces)
		assert.Empty(t, result.Dropped)
	})
	t.Run("fork redirect kept", func(t *testing.T) {
		result := run(t, Candidate{Module: "example.com/fork", Version: "v1.0.0", Replace: true, ReplaceOld: "example.com/x"})
		assert.Equal(t, []string{"example.com/x=example.com/fork@v1.0.0"}, result.FinalReplaces)
		assert.Empty(t, result.Dropped)
	})
}

// TestMinimise_BudgetExhaustionKeepsSet: when the simulation budget runs out
// during minimisation the remaining entries are kept and the run succeeds.
func TestMinimise_BudgetExhaustionKeepsSet(t *testing.T) {
	tc, sc := impliesFixture(false)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	withoutB := false // this attempt got a but not (yet) b
	tc.getErr = func(moduleAtVersion string, _ map[string]string) error {
		withoutB = strings.HasPrefix(moduleAtVersion, "example.com/a@")
		return nil
	}
	tc.tidyErr = func(map[string]string) error {
		if withoutB {
			<-ctx.Done() // the trial without the implied entry outlives the budget
		}
		return nil
	}
	result, err := RunLoop(ctx, tc, sc, newTestModuleDir(t), impliesRequest("example.com/a", "example.com/b"), Options{NoTypecheck: true})

	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"example.com/a@v2.0.0", "example.com/b@v2.0.0"}, result.FinalDeps)
	assert.Empty(t, result.Dropped)
}

// tidyCounter counts go mod tidy runs. Without tidies the fake never resets
// its applied set, so it accumulates across attempts (and trials): only
// tidy counts and the resolved graph are meaningful.
type tidyCounter struct {
	*fakeToolchain
	tidies int
}

func (c *tidyCounter) Get(ctx context.Context, dir, moduleAtVersion string) error {
	if c.applied == nil {
		c.applied = make(map[string]string)
	}
	return c.fakeToolchain.Get(ctx, dir, moduleAtVersion)
}

func (c *tidyCounter) ModTidy(ctx context.Context, dir string) error {
	c.tidies++
	return c.fakeToolchain.ModTidy(ctx, dir)
}

// TestGobumpEngine_NoTidyRunsNoTidy: a `tidy: false` go/bump step
// (gobump --tidy=false) runs no go mod tidy before or after the gets.
func TestGobumpEngine_NoTidyRunsNoTidy(t *testing.T) {
	tc := &tidyCounter{fakeToolchain: &fakeToolchain{base: map[string]string{"example.com/x": "v1.0.0"}}}
	sc := &fakeScanner{advisories: []fakeAdvisory{{module: "example.com/x", id: "GO-1", fixed: "v1.1.0"}}}

	result, err := RunLoop(t.Context(), tc, sc, newTestModuleDir(t), ModrootRequest{
		Modroot:  ".",
		Seeds:    []Candidate{{Module: "example.com/x", Version: "v1.1.0", FromCVE: true, VulnIDs: []string{"GO-1"}}},
		Baseline: map[string]string{"example.com/x": "v1.0.0"},
		NoTidy:   true,
	}, Options{})

	require.NoError(t, err)
	assert.Equal(t, "v1.1.0", result.Resolved["example.com/x"])
	assert.Zero(t, tc.tidies)
}

// TestScanFindings_HygieneSplit: a module's security target is the highest
// fix among its LINKED advisories; unlinked advisories fixed only above it
// are hygiene targets (never raises or residuals), unless the module's fix
// is held back.
func TestScanFindings_HygieneSplit(t *testing.T) {
	const mod = "example.com/m"
	linkedImp := []scan.VulnerableImport{{Path: mod + "/used"}}
	unlinkedImp := []scan.VulnerableImport{{Path: mod + "/unused"}}
	scanOf := func(advisories ...fakeAdvisory) *scan.ScanResult {
		result, err := (&fakeScanner{advisories: advisories}).ScanPackages(t.Context(), []scan.Package{{Name: mod, Version: "v1.0.0"}})
		require.NoError(t, err)
		return result
	}
	newLoop := func() *loop {
		return &loop{byModule: map[string]*candState{}, linkedPackages: map[string]struct{}{mod + "/used": {}}}
	}
	resolved := map[string]string{mod: "v1.0.0"}

	t.Run("mixed", func(t *testing.T) {
		raises, residuals, hygiene := newLoop().scanFindings(scanOf(
			fakeAdvisory{module: mod, id: "GO-L", fixed: "v1.1.0", severity: "HIGH", imports: linkedImp},
			fakeAdvisory{module: mod, id: "GO-U", fixed: "v1.2.0", severity: "LOW", imports: unlinkedImp},
		), resolved)
		require.Len(t, raises, 1)
		assert.Equal(t, "v1.1.0", raises[0].version, "the security target stops at the linked fix")
		assert.Equal(t, []string{"GO-L"}, raises[0].vulnIDs)
		assert.Empty(t, residuals)
		require.Len(t, hygiene, 1)
		assert.Equal(t, raise{module: mod, version: "v1.2.0", vulnIDs: []string{"GO-U"}, severity: "LOW",
			rungs: []Rung{{Version: "v1.2.0", VulnIDs: []string{"GO-U"}, Severity: "LOW"}}}, hygiene[0])
	})
	t.Run("unlinked fixed by the security target", func(t *testing.T) {
		raises, _, hygiene := newLoop().scanFindings(scanOf(
			fakeAdvisory{module: mod, id: "GO-L", fixed: "v1.2.0", severity: "HIGH", imports: linkedImp},
			fakeAdvisory{module: mod, id: "GO-U", fixed: "v1.1.0", severity: "LOW", imports: unlinkedImp},
		), resolved)
		require.Len(t, raises, 1)
		assert.Equal(t, "v1.2.0", raises[0].version)
		assert.Empty(t, hygiene)
	})
	t.Run("all unlinked", func(t *testing.T) {
		raises, residuals, hygiene := newLoop().scanFindings(scanOf(
			fakeAdvisory{module: mod, id: "GO-U", fixed: "v1.2.0", severity: "LOW", imports: unlinkedImp},
		), resolved)
		assert.Empty(t, raises)
		assert.Empty(t, residuals)
		require.Len(t, hygiene, 1)
		assert.Equal(t, "v1.2.0", hygiene[0].version)
	})
	t.Run("held back", func(t *testing.T) {
		l := newLoop()
		l.pristineReplaces = map[string]ReplaceTarget{mod: {Path: mod, Version: "v1.0.0"}}
		_, _, hygiene := l.scanFindings(scanOf(
			fakeAdvisory{module: mod, id: "GO-U", fixed: "v1.2.0", severity: "LOW", imports: unlinkedImp},
		), resolved)
		assert.Empty(t, hygiene)
	})
}

// TestScanFindings_SharedIDAcrossModules: CVE-first IDs let two modules'
// findings share one ID; the advisory applies when any of them is linked,
// whichever order the scan lists them in.
func TestScanFindings_SharedIDAcrossModules(t *testing.T) {
	const a, b = "example.com/a", "example.com/b"
	linked := scan.Vulnerability{ID: "CVE-1", Module: a, FixedVersion: "v1.1.0", VulnerableImports: []scan.VulnerableImport{{Path: a + "/used"}}}
	unlinked := scan.Vulnerability{ID: "CVE-1", Module: b, VulnerableImports: []scan.VulnerableImport{{Path: b + "/unused"}}}
	for _, order := range [][]scan.Vulnerability{{linked, unlinked}, {unlinked, linked}} {
		l := &loop{byModule: map[string]*candState{}, linkedPackages: map[string]struct{}{a + "/used": {}}}
		raises, _, hygiene := l.scanFindings(&scan.ScanResult{
			Vulnerabilities: order,
			SecurityBumps:   []scan.SecurityBump{{Name: a, Ecosystem: "Go", CurrentVersion: "v1.0.0", FixedVersion: "v1.1.0", VulnIDs: []string{"CVE-1"}}},
		}, map[string]string{a: "v1.0.0", b: "v1.0.0"})
		require.Len(t, raises, 1, "order %s first", order[0].Module)
		assert.Equal(t, "v1.1.0", raises[0].version)
		assert.Empty(t, hygiene)
	}
}

// TestSeedVulnPackagesLinked pins the seed-side semantics over
// scan.ImportsLinked: unknown graph, no IDs and unknown IDs fail open; any
// linked advisory keeps the seed; a GOOS-excluded entry never counts.
func TestSeedVulnPackagesLinked(t *testing.T) {
	linked := map[string]struct{}{"golang.org/x/sys/unix": {}}
	l := &loop{linkedPackages: linked, req: ModrootRequest{VulnImports: map[string][]scan.VulnerableImport{
		"GO-UNIX":            {{Path: "golang.org/x/sys/unix"}},
		"GO-WINDOWS":         {{Path: "golang.org/x/sys/windows"}},
		"GO-EXCLUDED-LINKED": {{Path: "golang.org/x/sys/unix", GOOS: []string{"windows"}}},
		"GO-PATHLESS-LINUX":  {{GOOS: []string{"linux"}}, {Path: "golang.org/x/sys/windows"}},
	}}}

	assert.True(t, l.seedVulnPackagesLinked(nil), "no IDs")
	assert.True(t, l.seedVulnPackagesLinked([]string{"GO-UNKNOWN"}), "no import metadata")
	assert.True(t, l.seedVulnPackagesLinked([]string{"GO-UNIX"}))
	assert.False(t, l.seedVulnPackagesLinked([]string{"GO-WINDOWS"}))
	assert.True(t, l.seedVulnPackagesLinked([]string{"GO-WINDOWS", "GO-UNIX"}), "any linked advisory")
	assert.False(t, l.seedVulnPackagesLinked([]string{"GO-EXCLUDED-LINKED"}), "GOOS-excluded entry ignored")
	assert.True(t, l.seedVulnPackagesLinked([]string{"GO-PATHLESS-LINUX"}), "pathless linux entry = whole module")

	l.linkedPackages = nil
	assert.True(t, l.seedVulnPackagesLinked([]string{"GO-WINDOWS"}), "unknown graph")
}
