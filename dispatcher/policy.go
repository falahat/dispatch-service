package dispatcher

import (
	"math/rand"
	"slices"

	"github.com/falahat/dispatch-service/internal/wire"
)

// Policy defaults, per contracts/schemas/wire.schema.json #/$defs/policy.
const (
	defaultMaxAttempts  = 3
	defaultBackoffClass = wire.BackoffStandard
	defaultPriority     = 5
	defaultReleaseCap   = 5
	// transientReleaseCap bounds INFRASTRUCTURE releases (see transientRelease). Far
	// above defaultReleaseCap because the condition is not the job's fault, but finite
	// so a release loop always terminates visibly instead of spinning forever.
	transientReleaseCap = 100
)

// ResolvedPolicy is a job's policy with every default applied — the concrete
// rules the dispatcher enforces. `on_drift` is deliberately absent: staleness
// is reconciler (app) policy, never evaluated here (WIRE.md).
type ResolvedPolicy struct {
	MaxAttempts         int
	BackoffClass        wire.BackoffClass
	ErrorClassOverrides map[wire.ErrorClass]string
	ExpectedWallS       int // 0 = unset
	Priority            int
	ReleaseCap          int
	PreferNodes         []string
	MinRAMMB            int // 0 = unset
}

// ResolvePolicy fills defaults over an optional wire policy.
func ResolvePolicy(p *wire.Policy) ResolvedPolicy {
	r := ResolvedPolicy{
		MaxAttempts:  defaultMaxAttempts,
		BackoffClass: defaultBackoffClass,
		Priority:     defaultPriority,
		ReleaseCap:   defaultReleaseCap,
	}
	if p == nil {
		return r
	}
	if p.MaxAttempts != nil {
		r.MaxAttempts = *p.MaxAttempts
	}
	if p.BackoffClass != nil {
		r.BackoffClass = *p.BackoffClass
	}
	if p.ErrorClassOverrides != nil {
		r.ErrorClassOverrides = p.ErrorClassOverrides
	}
	if p.ExpectedWallS != nil {
		r.ExpectedWallS = *p.ExpectedWallS
	}
	if p.Priority != nil {
		r.Priority = *p.Priority
	}
	if p.ReleaseCap != nil {
		r.ReleaseCap = *p.ReleaseCap
	}
	if len(p.PreferNodes) > 0 {
		r.PreferNodes = slices.Clone(p.PreferNodes)
	}
	if p.MinRAMMB != nil {
		r.MinRAMMB = *p.MinRAMMB
	}
	return r
}

// transientRelease is the release-side twin of defaultRetriable: which "couldn't
// start / couldn't ship" reasons are INFRASTRUCTURE conditions that clear on their
// own, rather than a verdict about this job.
//
// The Fail path has always routed through IsRetriable, but Release had no taxonomy
// at all: every reason incremented the same poison counter and dead-lettered at
// ReleaseCap (5). With the 1s..32s pacing that is well under a minute, so a CAS blip
// or an auth plane briefly returning 403 permanently failed perfectly healthy jobs —
// and ReleaseShipping additionally discarded a FINISHED GPU computation because its
// upload hit a network hiccup. None of those are the job's fault or deterministic.
//
// integrity and wrong_hardware stay terminal: they ARE verdicts about this job on
// this runner, and retrying them only burns the fleet.
var transientRelease = map[wire.ReleaseReason]bool{
	wire.ReleaseCASUnreachable: true,  // CAS/auth plane down or busy — clears on its own
	wire.ReleaseShipping:       true,  // output upload blip — the compute is already done
	wire.ReleaseInterrupted:    true,  // the runner stopped, or its compute was down
	wire.ReleaseCASMiss:        false, // input genuinely evicted; needs re-staging
	wire.ReleaseIntegrity:      false, // the bytes are wrong
	wire.ReleaseWrongHardware:  false, // this runner cannot serve it
}

// IsTransientRelease reports whether a release reason is infrastructure noise that
// should back off and requeue WITHOUT consuming the terminal poison budget.
func IsTransientRelease(reason wire.ReleaseReason) bool {
	return transientRelease[reason]
}

// ReleaseCapFor is how many releases are tolerated before a job dead-letters.
//
// A transient condition must not livelock forever — a broken or hostile runner could
// release in a loop — so it stays BOUNDED, just generously, and it fails closed to a
// visible terminal state. With the 1s..32s pacing this ceiling is roughly an hour of
// retrying: long enough to outlast a plane restart or a CAS outage, while still
// guaranteeing the job stops rather than spinning silently forever.
func (r ResolvedPolicy) ReleaseCapFor(reason wire.ReleaseReason) int {
	if IsTransientRelease(reason) {
		return transientReleaseCap
	}
	return r.ReleaseCap
}

// defaultRetriable is the built-in error-class disposition. Transient classes
// retry (bounded by max_attempts / the poison cap); deterministic failures are
// terminal — retrying them just burns a GPU. A per-job override flips any class.
var defaultRetriable = map[wire.ErrorClass]bool{
	wire.ClassOOM:       true, // retry smaller (batch_scale hint)
	wire.ClassTimeout:   true,
	wire.ClassRateLimit: true,
	wire.ClassNetwork:   true,
	wire.ClassUnknown:   true,  // give it a bounded chance
	wire.ClassBadInput:  false, // deterministic
	wire.ClassIntegrity: false, // deterministic
	wire.ClassFatal:     false, // deterministic
}

// IsRetriable reports whether a failure class should be retried under this
// policy. A per-job override takes precedence over the default.
func (r ResolvedPolicy) IsRetriable(class wire.ErrorClass) bool {
	if r.ErrorClassOverrides != nil {
		if v, ok := r.ErrorClassOverrides[class]; ok {
			return v == "retriable"
		}
	}
	return defaultRetriable[class]
}

// backoffParams is base/cap in ms per class.
type backoffParams struct{ baseMS, capMS int64 }

var backoffTable = map[wire.BackoffClass]backoffParams{
	wire.BackoffQuick:    {baseMS: 1_000, capMS: 30_000},
	wire.BackoffStandard: {baseMS: 5_000, capMS: 300_000},
	wire.BackoffLong:     {baseMS: 30_000, capMS: 3_600_000},
}

// Backoff returns the delay in ms before the given (1-based) attempt may be
// re-claimed: exponential in the attempt with equal jitter (half fixed, half
// random), capped per class. rng is injected for deterministic tests.
func (r ResolvedPolicy) Backoff(attempt int, rng *rand.Rand) int64 {
	p, ok := backoffTable[r.BackoffClass]
	if !ok {
		p = backoffTable[wire.BackoffStandard]
	}
	if attempt < 1 {
		attempt = 1
	}
	shift := attempt - 1
	if shift > 20 { // guard against overflow on absurd attempt counts
		shift = 20
	}
	raw := p.baseMS << shift
	if raw > p.capMS || raw <= 0 {
		raw = p.capMS
	}
	half := raw / 2
	jitter := int64(0)
	if half > 0 && rng != nil {
		jitter = rng.Int63n(half)
	}
	return half + jitter
}
