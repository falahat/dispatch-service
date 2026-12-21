package dispatcher

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/falahat/dispatch-service/internal/wire"
)

// Enqueue creates jobs idempotently. The whole batch is one transaction: either
// every job is placed or (on a budget reservation failure for a priced job) the
// batch is rejected with error{budget}, leaving no partial state. Idempotency:
// an existing LIVE job with the same job_key yields its job_id with created=false
// and all other fields ignored; terminal jobs do not block key re-use.
func (d *Dispatcher) Enqueue(req wire.Enqueue) (wire.EnqueueResult, *wire.Error) {
	if len(req.Jobs) == 0 || len(req.Jobs) > 256 {
		return wire.EnqueueResult{}, &wire.Error{Code: wire.CodeInvalid, Message: "enqueue: 1..256 jobs required"}
	}
	var out wire.EnqueueResult
	var budgetErr *wire.Error

	err := d.store.writeTx(func(tx *sql.Tx) error {
		now := d.now()
		for _, ej := range req.Jobs {
			if err := validateEnqueueJob(ej); err != nil {
				budgetErr = &wire.Error{Code: wire.CodeInvalid, Message: err.Error()}
				return errAbortBatch
			}
			encoded, _ := json.Marshal(ej)
			fingerprint := fmt.Sprintf("%x", sha256.Sum256(encoded))
			if ej.SubmissionKey != "" {
				var jobID, previous string
				err := tx.QueryRow(`SELECT job_id,fingerprint FROM submissions WHERE submission_key=?`, ej.SubmissionKey).Scan(&jobID, &previous)
				if err == nil {
					if previous != fingerprint {
						budgetErr = &wire.Error{Code: wire.CodeConflict, Message: "submission_key already names a different request"}
						return errAbortBatch
					}
					out.Results = append(out.Results, wire.EnqueueResultItem{JobKey: ej.JobKey, JobID: jobID})
					continue
				}
				if err != sql.ErrNoRows {
					return err
				}
			}
			// Idempotency: is there a live job for this key?
			existing, err := liveJobIDForKey(tx, ej.JobKey)
			if err != nil {
				return err
			}
			if existing != "" {
				if err := saveSubmission(tx, ej.SubmissionKey, fingerprint, existing); err != nil {
					return err
				}
				item := wire.EnqueueResultItem{JobKey: ej.JobKey, JobID: existing, Created: false}
				out.Results = append(out.Results, item)
				continue
			}

			pol := ResolvePolicy(ej.Policy)
			if d.cfg.Lane(ej.Lane).SingleAttempt {
				pol.MaxAttempts, pol.ReleaseCap = 1, 1
			}
			cost, err := parseUSD(ej.CostEstimateUSD)
			if err != nil {
				budgetErr = &wire.Error{Code: wire.CodeInvalid, Message: "enqueue: " + err.Error()}
				return errAbortBatch
			}

			state := "QUEUED"
			if cost > 0 {
				ok, err := reserveBudget(tx, cost)
				if err != nil {
					return err
				}
				if !ok {
					budgetErr = &wire.Error{Code: wire.CodeBudget, Message: fmt.Sprintf("enqueue: budget reservation failed for job_key %q ($%s)", ej.JobKey, cost.String())}
					return errAbortBatch
				}
				state = "AWAITING_APPROVAL"
			}

			jobID := d.ids.JobID(now)
			if err := insertJob(tx, jobID, ej, pol, cost, state, now); err != nil {
				return err
			}
			if ej.Policy != nil && ej.Policy.GPU != nil {
				if err := insertGPUNeed(tx, jobID, resolveGPUNeed(*ej.Policy.GPU)); err != nil {
					return err
				}
			}
			if ej.Policy != nil && ej.Policy.Node != nil {
				if err := insertJobNode(tx, jobID, *ej.Policy.Node); err != nil {
					return err
				}
			}
			if err := saveSubmission(tx, ej.SubmissionKey, fingerprint, jobID); err != nil {
				return err
			}
			if err := insertAttempt(tx, jobID, 0, "", "", "enqueue", "", state, now, now); err != nil {
				return err
			}
			item := wire.EnqueueResultItem{JobKey: ej.JobKey, JobID: jobID, Created: true}
			out.Results = append(out.Results, item)
		}
		return nil
	})

	if errors.Is(err, errAbortBatch) {
		return wire.EnqueueResult{}, budgetErr
	}
	if err != nil {
		return wire.EnqueueResult{}, &wire.Error{Code: wire.CodeInternal, Message: "enqueue: " + err.Error()}
	}
	// New QUEUED work may exist; wake any blocked lease long-polls.
	d.wakeLeases()
	return out, nil
}

var errAbortBatch = errors.New("abort batch")

func validateEnqueueJob(ej wire.EnqueueJob) error {
	if len(ej.SubmissionKey) > 256 {
		return fmt.Errorf("enqueue: submission_key length invalid")
	}
	if len(ej.JobKey) < 1 || len(ej.JobKey) > 256 {
		return fmt.Errorf("enqueue: job_key length invalid")
	}
	if !laneRe.MatchString(ej.Lane) {
		return fmt.Errorf("enqueue: invalid lane %q", ej.Lane)
	}
	if err := ej.InvocationAddress.Validate(); err != nil {
		return fmt.Errorf("enqueue: %w", err)
	}
	if ej.Policy != nil {
		if err := validatePolicy(ej.Policy); err != nil {
			return err
		}
	}
	return nil
}

func saveSubmission(tx *sql.Tx, key, fingerprint, jobID string) error {
	if key == "" {
		return nil
	}
	_, err := tx.Exec(`INSERT INTO submissions(submission_key,fingerprint,job_id) VALUES(?,?,?)`, key, fingerprint, jobID)
	return err
}

func validatePolicy(p *wire.Policy) error {
	if p.MaxAttempts != nil && (*p.MaxAttempts < 1 || *p.MaxAttempts > 20) {
		return errors.New("enqueue: max_attempts out of range")
	}
	if p.Priority != nil && (*p.Priority < 0 || *p.Priority > 9) {
		return errors.New("enqueue: priority out of range")
	}
	if p.ReleaseCap != nil && (*p.ReleaseCap < 1 || *p.ReleaseCap > 20) {
		return errors.New("enqueue: release_cap out of range")
	}
	if p.BackoffClass != nil {
		switch *p.BackoffClass {
		case wire.BackoffQuick, wire.BackoffStandard, wire.BackoffLong:
		default:
			return errors.New("enqueue: invalid backoff_class")
		}
	}
	if p.Node != nil {
		if err := validateNode(*p.Node); err != nil {
			return err
		}
	}
	if len(p.PreferNodes) > 8 {
		return errors.New("enqueue: at most 8 prefer_nodes allowed")
	}
	for _, n := range p.PreferNodes {
		if err := validateNode(n); err != nil {
			return errors.New("enqueue: invalid policy.prefer_nodes entry")
		}
	}
	if p.MinRAMMB != nil && (*p.MinRAMMB < 1 || *p.MinRAMMB > 4194304) {
		return errors.New("enqueue: min_ram_mb out of range")
	}
	if p.GPU != nil {
		return validateGPUNeed(p.GPU)
	}
	return nil
}

// liveJobIDForKey returns the job_id of the live (non-terminal) job for key, or
// "" if none.
func liveJobIDForKey(tx *sql.Tx, key string) (string, error) {
	var id string
	err := tx.QueryRow(
		`SELECT job_id FROM jobs WHERE job_key=? AND state NOT IN ('SUCCEEDED','FAILED','REJECTED','CANCELLED')`,
		key).Scan(&id)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return id, nil
}

func insertJob(tx *sql.Tx, jobID string, ej wire.EnqueueJob, pol ResolvedPolicy, cost Money, state string, now int64) error {
	overrides := "{}"
	if pol.ErrorClassOverrides != nil {
		b, _ := json.Marshal(pol.ErrorClassOverrides)
		overrides = string(b)
	}
	preferNodes := ""
	if len(pol.PreferNodes) > 0 {
		b, _ := json.Marshal(pol.PreferNodes)
		preferNodes = string(b)
	}
	// attempt starts at 1: it is the current try number (states.json increments
	// it on fail/lease_expired, never at claim), so a job has had `attempt`
	// tries and max_attempts caps them.
	_, err := tx.Exec(
		`INSERT INTO jobs(job_id, job_key, lane, invocation_address, state, attempt, release_count,
			priority, max_attempts, backoff_class, release_cap, expected_wall_s, error_class_overrides,
			min_ram_mb, prefer_nodes_json, cost_cents, next_attempt_at, created_ts, updated_ts)
		 VALUES(?,?,?,?,?,1,0,?,?,?,?,?,?,?,?,?,?,?,?)`,
		jobID, ej.JobKey, ej.Lane, string(ej.InvocationAddress), state,
		pol.Priority, pol.MaxAttempts, string(pol.BackoffClass), pol.ReleaseCap, pol.ExpectedWallS, overrides,
		pol.MinRAMMB, preferNodes, int64(cost), now, now, now)
	return err
}

// reserveBudget attempts to reserve cost against the remaining budget. Returns
// (false, nil) when the cap is insufficient (fail-closed at $0 default).
func reserveBudget(tx *sql.Tx, cost Money) (bool, error) {
	var cap, reserved, spent int64
	if err := tx.QueryRow(`SELECT cap_cents, reserved_cents, spent_cents FROM budget WHERE id=1`).Scan(&cap, &reserved, &spent); err != nil {
		return false, err
	}
	if reserved+spent+int64(cost) > cap {
		return false, nil
	}
	_, err := tx.Exec(`UPDATE budget SET reserved_cents=reserved_cents+? WHERE id=1`, int64(cost))
	return err == nil, err
}

// releaseReservation returns a reservation to the pool (reject/cancel/terminal-without-spend).
func releaseReservation(tx *sql.Tx, cost Money) error {
	if cost <= 0 {
		return nil
	}
	_, err := tx.Exec(`UPDATE budget SET reserved_cents=MAX(0, reserved_cents-?) WHERE id=1`, int64(cost))
	return err
}

// laneRate is the lane's metered price in cents per hour (0 = unmetered). The
// config is validated at boot, so the parse cannot fail here.
func (d *Dispatcher) laneRate(lane string) Money {
	rate, _ := parseUSD(d.cfg.Lane(lane).CostUSDPerHour)
	return rate
}

// meterAttempt books the compute an attempt used on a metered lane: its server
// wall time (claim to now) times the lane rate, rounded to the nearest cent. It
// goes straight to spent: the machine ran whether or not the job succeeded, and
// the cap's reservations never covered it. Retried attempts accumulate.
func (d *Dispatcher) meterAttempt(tx *sql.Tx, job Job, leaseID string, now int64) error {
	rate := d.laneRate(job.Lane)
	if rate == 0 {
		return nil
	}
	var claimed int64
	if err := tx.QueryRow(
		`SELECT started_ts FROM attempts WHERE job_id=? AND lease_id=? AND outcome='claimed'`,
		job.JobID, leaseID).Scan(&claimed); err != nil {
		return err
	}
	const msPerHour = 3600 * 1000
	elapsed := max(int64(0), now-claimed)
	cost := (elapsed*int64(rate) + msPerHour/2) / msPerHour
	if _, err := tx.Exec(`UPDATE jobs SET metered_cents=metered_cents+? WHERE job_id=?`, cost, job.JobID); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE budget SET spent_cents=spent_cents+? WHERE id=1`, cost)
	return err
}

// commitSpend moves a reservation to spent (a priced job SUCCEEDED).
func commitSpend(tx *sql.Tx, cost Money) error {
	if cost <= 0 {
		return nil
	}
	_, err := tx.Exec(`UPDATE budget SET reserved_cents=MAX(0, reserved_cents-?), spent_cents=spent_cents+? WHERE id=1`, int64(cost), int64(cost))
	return err
}
