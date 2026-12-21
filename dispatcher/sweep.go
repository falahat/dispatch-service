package dispatcher

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/falahat/dispatch-service/internal/artifact"
	"github.com/falahat/dispatch-service/internal/wire"
)

// retentionBatch bounds how many terminal jobs one sweep prunes, so a large
// backlog drains over several passes without holding a long write lock.
const retentionBatch = 500

// Sweep runs the timer pass: expired leases are recovered. A silent death is
// presumed a crash, so lease_expired burns an attempt (attempt+1) — this is what
// catches crash-loops via the poison cap.
func (d *Dispatcher) Sweep() (wire.SweepResult, error) {
	var out wire.SweepResult
	err := d.store.writeTx(func(tx *sql.Tx) error {
		now := d.now()
		rows, err := tx.Query(
			`SELECT `+jobColumns+` FROM jobs WHERE state='RUNNING' AND lease_deadline_ts IS NOT NULL AND lease_deadline_ts < ?`,
			now)
		if err != nil {
			return err
		}
		var expired []Job
		for rows.Next() {
			j, err := scanJob(rows)
			if err != nil {
				rows.Close()
				return err
			}
			expired = append(expired, j)
		}
		rows.Close()

		for _, j := range expired {
			if err := insertAttempt(tx, j.JobID, j.Attempt, j.LeaseRunnerID, j.LeaseID, "lease_expired", "", "deadline", 0, now); err != nil {
				return err
			}
			if !j.CancelRequested && j.Attempt < j.Policy.MaxAttempts { // a cancelled job never runs again
				newAttempt := j.Attempt + 1
				nextAt := now + d.jitter(j.Policy, newAttempt)
				if _, err := tx.Exec(
					`UPDATE jobs SET state='QUEUED', attempt=?, next_attempt_at=?,
						lease_id=NULL, lease_deadline_ts=NULL, lease_runner_id=NULL, updated_ts=?
					 WHERE job_id=? AND lease_id=?`,
					newAttempt, nextAt, now, j.JobID, j.LeaseID); err != nil {
					return err
				}
				out.Recovered++
			} else {
				if _, err := tx.Exec(
					`UPDATE jobs SET state='FAILED', reason='lease_expired', lease_id=NULL, lease_deadline_ts=NULL, lease_runner_id=NULL, updated_ts=?
					 WHERE job_id=? AND lease_id=?`,
					now, j.JobID, j.LeaseID); err != nil {
					return err
				}
				if err := releaseReservation(tx, j.CostCents); err != nil {
					return err
				}
				out.Expired++
			}
		}

		// Retention: prune terminal jobs (and their attempts) older than the window.
		// Off by default (JobRetentionDays 0 = keep forever); touches only this
		// re-derivable queue history, never domain data.
		pruned, err := d.pruneRetiredJobs(tx, now)
		if err != nil {
			return err
		}
		out.Pruned = pruned

		// Informational: terminal jobs have released their CAS pins.
		if err := tx.QueryRow(
			`SELECT COUNT(*) FROM jobs WHERE state IN ('SUCCEEDED','FAILED','REJECTED','CANCELLED')`).Scan(&out.GCCandidates); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return wire.SweepResult{}, err
	}
	if out.Recovered > 0 || out.Expired > 0 {
		d.wakeLeases()
	}
	return out, nil
}

// renewRunningLeases gives every running lease a full TTL from now. It runs as
// the dispatcher starts (decision D12): while the dispatcher was down no runner
// could renew, so a lease that lapsed then says nothing about its runner. A
// runner that is really gone still loses its lease one TTL later, in the sweep.
func (d *Dispatcher) renewRunningLeases() error {
	deadline := d.now() + int64(d.cfg.LeaseTTLS)*1000
	return d.store.writeTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE jobs SET lease_deadline_ts=? WHERE state='RUNNING' AND lease_deadline_ts < ?`, deadline, deadline)
		return err
	})
}

// RunSweeper runs the periodic sweep until ctx is cancelled.
func (d *Dispatcher) RunSweeper(ctx context.Context) {
	interval := time.Duration(d.cfg.SweepIntervalS) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = d.Sweep()
		}
	}
}

// pruneRetiredJobs deletes a bounded batch of terminal jobs (and their attempt
// rows) whose last update is older than the retention window. JobRetentionDays 0
// keeps everything (no TTL — the default). Terminal = SUCCEEDED/FAILED/REJECTED/
// CANCELLED only — never PERSISTING (still awaiting the app's ack) or any live
// state, and never any domain data (transcripts / analysis results live in the
// app's own store, not here). One bounded batch per sweep drains a large backlog
// over several passes without holding a long write lock.
func (d *Dispatcher) pruneRetiredJobs(tx *sql.Tx, now int64) (int, error) {
	if d.cfg.JobRetentionDays <= 0 {
		return 0, nil
	}
	cutoff := now - int64(d.cfg.JobRetentionDays)*86_400_000
	rows, err := tx.Query(
		`SELECT job_id FROM jobs
		 WHERE state IN ('SUCCEEDED','FAILED','REJECTED','CANCELLED') AND updated_ts < ?
		 ORDER BY updated_ts LIMIT ?`, cutoff, retentionBatch)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		if _, err := tx.Exec(`DELETE FROM attempts WHERE job_id=?`, id); err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`DELETE FROM jobs WHERE job_id=?`, id); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// PinnedAddresses returns the set of CAS addresses currently pinned by the
// dispatcher's live state: the invocation_address of every non-terminal job,
// plus every output address in a PERSISTING action result. The external GC
// deletes anything in the CAS not in this set (older than the orphan TTL). This
// is the pin view the retention contract (CAS.md) names.
func (d *Dispatcher) PinnedAddresses() (map[artifact.Address]bool, error) {
	pinned := map[artifact.Address]bool{}
	rows, err := d.store.db.Query(
		`SELECT invocation_address, state, result_json FROM jobs
		 WHERE state NOT IN ('SUCCEEDED','FAILED','REJECTED','CANCELLED')`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var inv, state string
		var result sql.NullString
		if err := rows.Scan(&inv, &state, &result); err != nil {
			rows.Close()
			return nil, err
		}
		pinned[artifact.Address(inv)] = true
		if state == "PERSISTING" && result.Valid && result.String != "" {
			var ar artifact.ActionResult
			if json.Unmarshal([]byte(result.String), &ar) == nil {
				for _, o := range ar.Outputs {
					pinned[o.Address] = true
				}
			}
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	logs, err := d.store.db.Query(`SELECT DISTINCT address FROM job_logs`)
	if err != nil {
		return nil, err
	}
	defer logs.Close()
	for logs.Next() {
		var address artifact.Address
		if err := logs.Scan(&address); err != nil {
			return nil, err
		}
		pinned[address] = true
	}
	return pinned, logs.Err()
}

// PinnedAddressesTransitive returns the transitive set of CAS addresses pinned
// by the dispatcher's live state: every non-terminal job's invocation/v0 plus
// its inputs (and manifest/v0 children), every PERSISTING action result's
// outputs (and manifest/v0 children), job log chunks, and named refs. Fails
// closed if fetch or decoding fails so GC never deletes live inputs.
func (d *Dispatcher) PinnedAddressesTransitive(fetch func(artifact.Address) ([]byte, error)) (map[artifact.Address]bool, error) {
	if fetch == nil {
		return nil, errors.New("sweep: fetch callback required")
	}
	type liveRow struct {
		inv    artifact.Address
		state  string
		result string
	}
	var live []liveRow
	rows, err := d.store.db.Query(
		`SELECT invocation_address, state, result_json FROM jobs
		 WHERE state NOT IN ('SUCCEEDED','FAILED','REJECTED','CANCELLED')`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var inv, state string
		var result sql.NullString
		if err := rows.Scan(&inv, &state, &result); err != nil {
			rows.Close()
			return nil, err
		}
		live = append(live, liveRow{inv: artifact.Address(inv), state: state, result: result.String})
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}

	pinned := map[artifact.Address]bool{}
	logs, err := d.store.db.Query(`SELECT DISTINCT address FROM job_logs`)
	if err != nil {
		return nil, err
	}
	for logs.Next() {
		var address artifact.Address
		if err := logs.Scan(&address); err != nil {
			logs.Close()
			return nil, err
		}
		pinned[address] = true
	}
	err = logs.Err()
	logs.Close()
	if err != nil {
		return nil, err
	}

	type refRow struct {
		digest    artifact.Address
		mediaType string
	}
	var refs []refRow
	refRows, err := d.store.db.Query(`SELECT DISTINCT digest, media_type FROM refs`)
	if err != nil {
		return nil, err
	}
	for refRows.Next() {
		var r refRow
		if err := refRows.Scan(&r.digest, &r.mediaType); err != nil {
			refRows.Close()
			return nil, err
		}
		if r.digest != "" {
			refs = append(refs, r)
		}
	}
	err = refRows.Err()
	refRows.Close()
	if err != nil {
		return nil, err
	}

	visitedInv := map[artifact.Address]bool{}
	visitedManifest := map[artifact.Address]bool{}
	pinManifestBytes := func(addr artifact.Address, raw []byte) error {
		if !addr.Matches(raw) {
			return fmt.Errorf("sweep: manifest %s integrity mismatch", addr)
		}
		var m artifact.Manifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return fmt.Errorf("sweep: decode manifest %s: %w", addr, err)
		}
		if err := m.Validate(); err != nil {
			return fmt.Errorf("sweep: invalid manifest %s: %w", addr, err)
		}
		for _, e := range m.Entries {
			if e.Address != "" {
				pinned[e.Address] = true
			}
		}
		return nil
	}
	pinManifest := func(addr artifact.Address) error {
		if addr == "" || visitedManifest[addr] {
			return nil
		}
		if err := addr.Validate(); err != nil {
			return fmt.Errorf("sweep: manifest address: %w", err)
		}
		visitedManifest[addr] = true
		raw, err := fetch(addr)
		if err != nil {
			return fmt.Errorf("sweep: fetch manifest %s: %w", addr, err)
		}
		return pinManifestBytes(addr, raw)
	}

	for _, ref := range refs {
		pinned[ref.digest] = true
		switch ref.mediaType {
		case "application/vnd.dispatch.manifest+json":
			if err := pinManifest(ref.digest); err != nil {
				return nil, err
			}
		case "", "application/json":
			if !visitedManifest[ref.digest] {
				if err := ref.digest.Validate(); err != nil {
					return nil, fmt.Errorf("sweep: ref address: %w", err)
				}
				raw, err := fetch(ref.digest)
				if err != nil {
					return nil, fmt.Errorf("sweep: fetch ref %s: %w", ref.digest, err)
				}
				if !ref.digest.Matches(raw) {
					return nil, fmt.Errorf("sweep: ref %s integrity mismatch", ref.digest)
				}
				var hdr struct {
					Kind string `json:"kind"`
				}
				if json.Unmarshal(raw, &hdr) == nil && hdr.Kind == artifact.ManifestKind {
					visitedManifest[ref.digest] = true
					if err := pinManifestBytes(ref.digest, raw); err != nil {
						return nil, err
					}
				}
			}
		}
	}

	for _, row := range live {
		if row.inv != "" {
			if err := row.inv.Validate(); err != nil {
				return nil, fmt.Errorf("sweep: invocation address: %w", err)
			}
			pinned[row.inv] = true
			if !visitedInv[row.inv] {
				visitedInv[row.inv] = true
				raw, err := fetch(row.inv)
				if err != nil {
					return nil, fmt.Errorf("sweep: fetch invocation %s: %w", row.inv, err)
				}
				if !row.inv.Matches(raw) {
					return nil, fmt.Errorf("sweep: invocation %s integrity mismatch", row.inv)
				}
				var inv artifact.Invocation
				if err := json.Unmarshal(raw, &inv); err != nil {
					return nil, fmt.Errorf("sweep: decode invocation %s: %w", row.inv, err)
				}
				if err := inv.Validate(); err != nil {
					return nil, fmt.Errorf("sweep: invalid invocation %s: %w", row.inv, err)
				}
				for _, in := range inv.Inputs {
					switch in.Kind {
					case artifact.KindBlob:
						if in.Address != "" {
							pinned[in.Address] = true
						}
					case artifact.KindManifest:
						if in.Address != "" {
							pinned[in.Address] = true
							if err := pinManifest(in.Address); err != nil {
								return nil, err
							}
						}
					}
				}
			}
		}
		if row.state == "PERSISTING" && row.result != "" {
			var ar artifact.ActionResult
			if err := json.Unmarshal([]byte(row.result), &ar); err != nil {
				return nil, fmt.Errorf("sweep: decode persisting action_result: %w", err)
			}
			if err := ar.Validate(); err != nil {
				return nil, fmt.Errorf("sweep: invalid persisting action_result: %w", err)
			}
			for _, o := range ar.Outputs {
				if o.Kind == artifact.KindLocal || o.Address == "" {
					continue
				}
				pinned[o.Address] = true
				if o.Kind == artifact.KindManifest {
					if err := pinManifest(o.Address); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	return pinned, nil
}
