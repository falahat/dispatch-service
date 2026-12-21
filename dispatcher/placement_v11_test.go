package dispatcher

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/falahat/dispatch-service/internal/wire"
)

func leaseWithRAM(t *testing.T, d *Dispatcher, runner string, ramFreeMB *int, lanes ...string) (*wire.Grant, *wire.Empty) {
	t.Helper()
	g, e, werr := d.Lease(context.Background(), runner, wire.Lease{Lanes: lanes, WaitS: 0, RAMFreeMB: ramFreeMB})
	if werr != nil {
		t.Fatalf("lease: %v", werr)
	}
	return g, e
}

func TestMinRAMFiltering(t *testing.T) {
	d, _ := newTestDispatcher(t)
	helloOn(t, d, "small-1", "small", "embed")
	helloOn(t, d, "big-1", "big", "embed")
	helloOn(t, d, "legacy-1", "legacy", "embed")

	// Enqueue validation bounds.
	for _, badRAM := range []int{0, -1, 4194305} {
		v := badRAM
		if _, werr := d.Enqueue(wire.Enqueue{Jobs: []wire.EnqueueJob{{
			JobKey: "bad-ram", Lane: "embed", InvocationAddress: invAddr("bad-ram"),
			Policy: &wire.Policy{MinRAMMB: &v},
		}}}); werr == nil || werr.Code != wire.CodeInvalid {
			t.Errorf("min_ram_mb %d: got %v, want invalid", badRAM, werr)
		}
	}
	// Lease validation bounds.
	for _, badFree := range []int{-1, 4194305} {
		v := badFree
		if _, _, werr := d.Lease(context.Background(), "small-1", wire.Lease{Lanes: []string{"embed"}, WaitS: 0, RAMFreeMB: &v}); werr == nil || werr.Code != wire.CodeInvalid {
			t.Errorf("ram_free_mb %d: got %v, want invalid", badFree, werr)
		}
	}

	need32G := 32768
	highRAM := enqueueOne(t, d, "high-ram", "embed", invAddr("high"), &wire.Policy{MinRAMMB: &need32G})
	anyRAM := enqueueOne(t, d, "any-ram", "embed", invAddr("any"), nil)

	// 16 GiB runner skips the older 32 GiB job and claims the unconstrained job.
	free16G := 16384
	if g, _ := leaseWithRAM(t, d, "small-1", &free16G, "embed"); g == nil || g.Job.JobID != anyRAM {
		t.Fatalf("16G runner got %+v, want any-ram %s", g, anyRAM)
	}
	// 16 GiB runner gets nothing for the remaining 32 GiB job.
	if g, _ := leaseWithRAM(t, d, "small-1", &free16G, "embed"); g != nil {
		t.Fatalf("16G runner claimed 32G job: %+v", g)
	}
	// 32 GiB runner claims the 32 GiB job.
	free32G := 32768
	if g, _ := leaseWithRAM(t, d, "big-1", &free32G, "embed"); g == nil || g.Job.JobID != highRAM {
		t.Fatalf("32G runner got %+v, want high-ram %s", g, highRAM)
	}

	// When runner omits ram_free_mb, min_ram_mb does not block it ("when both are set").
	highRAM2 := enqueueOne(t, d, "high-ram-2", "embed", invAddr("high2"), &wire.Policy{MinRAMMB: &need32G})
	if g, _ := leaseWithRAM(t, d, "legacy-1", nil, "embed"); g == nil || g.Job.JobID != highRAM2 {
		t.Fatalf("runner without ram_free_mb got %+v, want %s", g, highRAM2)
	}
}

func TestPreferNodesWithLocalPreferWait(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	cfg := testConfig()
	cfg.LocalPreferWaitS = 3
	cfg.Lanes["embed"] = LaneConfig{Concurrency: 0, PersistingWatermark: 64}
	clk := NewManualClock(1_000_000)
	d, err := New(store, cfg, clk, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Enqueue validation: > 8 entries or invalid node rejected.
	tooMany := []string{"n1", "n2", "n3", "n4", "n5", "n6", "n7", "n8", "n9"}
	if _, werr := d.Enqueue(wire.Enqueue{Jobs: []wire.EnqueueJob{{
		JobKey: "bad-p1", Lane: "embed", InvocationAddress: invAddr("bp1"),
		Policy: &wire.Policy{PreferNodes: tooMany},
	}}}); werr == nil || werr.Code != wire.CodeInvalid {
		t.Fatalf("9 prefer_nodes: got %v, want invalid", werr)
	}
	if _, werr := d.Enqueue(wire.Enqueue{Jobs: []wire.EnqueueJob{{
		JobKey: "bad-p2", Lane: "embed", InvocationAddress: invAddr("bp2"),
		Policy: &wire.Policy{PreferNodes: []string{"bad/node"}},
	}}}); werr == nil || werr.Code != wire.CodeInvalid {
		t.Fatalf("bad prefer_nodes entry: got %v, want invalid", werr)
	}

	helloOn(t, d, "bigboi-1", "bigboi", "embed")
	helloOn(t, d, "cloud-1", "cloud-a", "embed")

	prefJob := enqueueOne(t, d, "pref-1", "embed", invAddr("p1"), &wire.Policy{PreferNodes: []string{"bigboi"}})
	freeJob := enqueueOne(t, d, "free-1", "embed", invAddr("f1"), nil)

	// Within the 3s grace window, cloud-1 skips prefJob and takes freeJob.
	if g, _ := leaseOne(t, d, "cloud-1", "embed"); g == nil || g.Job.JobID != freeJob {
		t.Fatalf("cloud-1 got %+v, want freeJob %s", g, freeJob)
	}
	// Still within grace window, cloud-1 skips prefJob and gets empty.
	clk.Advance(1000)
	heardFrom(t, d, "bigboi-1", "cloud-1")
	if g, _ := leaseOne(t, d, "cloud-1", "embed"); g != nil {
		t.Fatalf("cloud-1 claimed preferred job before wait elapsed: %+v", g)
	}
	// Preferred runner claims it immediately!
	if g, _ := leaseOne(t, d, "bigboi-1", "embed"); g == nil || g.Job.JobID != prefJob {
		t.Fatalf("bigboi-1 did not claim preferred job: %+v", g)
	}

	// After LocalPreferWaitS elapses, non-preferred runner claims it.
	prefJob2 := enqueueOne(t, d, "pref-2", "embed", invAddr("p2"), &wire.Policy{PreferNodes: []string{"bigboi"}})
	clk.Advance(3000)
	heardFrom(t, d, "bigboi-1", "cloud-1")
	if g, _ := leaseOne(t, d, "cloud-1", "embed"); g == nil || g.Job.JobID != prefJob2 {
		t.Fatalf("cloud-1 did not claim after LocalPreferWaitS elapsed: %+v", g)
	}

	// When preferred node is held, non-preferred runner claims immediately.
	prefJob3 := enqueueOne(t, d, "pref-3", "embed", invAddr("p3"), &wire.Policy{PreferNodes: []string{"bigboi"}})
	if _, err := d.store.db.Exec(`INSERT INTO node_holds(node, reason, since_ts) VALUES('bigboi','maint',?)`, d.now()); err != nil {
		t.Fatal(err)
	}
	if g, _ := leaseOne(t, d, "cloud-1", "embed"); g == nil || g.Job.JobID != prefJob3 {
		t.Fatalf("cloud-1 should claim immediately while preferred node is held: %+v", g)
	}
	if _, err := d.store.db.Exec(`DELETE FROM node_holds WHERE node='bigboi'`); err != nil {
		t.Fatal(err)
	}

	// When preferred runner is draining, non-preferred runner claims immediately.
	prefJob4 := enqueueOne(t, d, "pref-4", "embed", invAddr("p4"), &wire.Policy{PreferNodes: []string{"bigboi"}})
	if _, err := d.store.db.Exec(`UPDATE runners SET draining=1 WHERE runner_id='bigboi-1'`); err != nil {
		t.Fatal(err)
	}
	if g, _ := leaseOne(t, d, "cloud-1", "embed"); g == nil || g.Job.JobID != prefJob4 {
		t.Fatalf("cloud-1 should claim immediately while preferred runner is draining: %+v", g)
	}
	if _, err := d.store.db.Exec(`UPDATE runners SET draining=0 WHERE runner_id='bigboi-1'`); err != nil {
		t.Fatal(err)
	}

	// When preferred runner goes silent (offline), non-preferred runner claims immediately.
	clk.Advance(int64(silentAfterBeats*d.cfg.HeartbeatIntervalS)*1000 + 1)
	heardFrom(t, d, "cloud-1") // bigboi-1 is now silent
	prefJob5 := enqueueOne(t, d, "pref-5", "embed", invAddr("p5"), &wire.Policy{PreferNodes: []string{"bigboi"}})
	if g, _ := leaseOne(t, d, "cloud-1", "embed"); g == nil || g.Job.JobID != prefJob5 {
		t.Fatalf("cloud-1 should claim immediately while preferred runner is silent: %+v", g)
	}
}

func TestPreferNodesDisabledWhenLocalPreferWaitZero(t *testing.T) {
	d, _ := newTestDispatcher(t) // LocalPreferWaitS defaults to 0
	helloOn(t, d, "bigboi-1", "bigboi", "embed")
	helloOn(t, d, "cloud-1", "cloud-a", "embed")

	prefJob := enqueueOne(t, d, "pref-0", "embed", invAddr("p0"), &wire.Policy{PreferNodes: []string{"bigboi"}})
	if g, _ := leaseOne(t, d, "cloud-1", "embed"); g == nil || g.Job.JobID != prefJob {
		t.Fatalf("with LocalPreferWaitS=0 cloud-1 should claim immediately: %+v", g)
	}
}

func TestPreferNodesDeferralAfterApproval(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	cfg := testConfig()
	cfg.LocalPreferWaitS = 3
	cfg.Budget.CapUSD = "20.00"
	clk := NewManualClock(1_000_000)
	d, err := New(store, cfg, clk, nil)
	if err != nil {
		t.Fatal(err)
	}
	helloOn(t, d, "bigboi-1", "bigboi", "embed")
	helloOn(t, d, "cloud-1", "cloud-a", "embed")

	// Enqueue priced job; let it sit in AWAITING_APPROVAL longer than LocalPreferWaitS.
	res, werr := d.Enqueue(wire.Enqueue{Jobs: []wire.EnqueueJob{{
		JobKey: "await-pref", Lane: "embed", InvocationAddress: invAddr("ap"),
		Policy:          &wire.Policy{PreferNodes: []string{"bigboi"}},
		CostEstimateUSD: "1.00",
	}}})
	if werr != nil {
		t.Fatalf("enqueue: %v", werr)
	}
	jobID := res.Results[0].JobID
	clk.Advance(10_000) // > LocalPreferWaitS (3s) since CreatedTS
	heardFrom(t, d, "bigboi-1", "cloud-1")

	if werr := d.Approve(wire.Approval{JobID: jobID, Author: "aryan", Reason: "ok"}); werr != nil {
		t.Fatalf("approve: %v", werr)
	}
	// Right after approval, NextAttemptAt == now so cloud-1 must still defer for 3s.
	if g, _ := leaseOne(t, d, "cloud-1", "embed"); g != nil {
		t.Fatalf("cloud-1 claimed job right after approval instead of deferring: %+v", g)
	}
	// Once 3s after approval elapses, cloud-1 can claim it.
	clk.Advance(3000)
	heardFrom(t, d, "bigboi-1", "cloud-1")
	if g, _ := leaseOne(t, d, "cloud-1", "embed"); g == nil || g.Job.JobID != jobID {
		t.Fatalf("cloud-1 did not claim after post-approval wait elapsed: %+v", g)
	}
}

// Regression: a starved GPU job requiring more host RAM than a runner reports
// must never strip GPUs from that smaller-RAM runner and deadlock its GPU queue.
func TestStarvedHighRAMGPUJobDoesNotDeadlockSmallerRAMRunner(t *testing.T) {
	d, clk := newTestDispatcher(t)
	helloOn(t, d, "small-ram-1", "small-ram", "pose")
	helloOn(t, d, "big-ram-1", "big-ram", "pose")

	need64G := 65536
	need4G := 4096
	bigGPU := wire.GPUNeed{MemoryMB: 7000}
	smallGPU := wire.GPUNeed{MemoryMB: 1000}

	bigID := enqueueOne(t, d, "starved-64g", "pose", invAddr("s64"), &wire.Policy{GPU: &bigGPU, MinRAMMB: &need64G})
	clk.Advance(int64(d.cfg.GPUStarveAfterS)*1000 + 1)
	heardFrom(t, d, "small-ram-1", "big-ram-1")
	smallID := enqueueOne(t, d, "normal-4g", "pose", invAddr("n4"), &wire.Policy{GPU: &smallGPU, MinRAMMB: &need4G})

	// Seed GPU offers for both runners.
	smallRAM := 16384
	bigRAM := 131072
	// Smaller-RAM runner with a free 8 GiB GPU MUST NOT be deadlocked by starved-64g:
	// it claims normal-4g cleanly.
	g1, _, werr := d.Lease(context.Background(), "small-ram-1", wire.Lease{
		Lanes:     []string{"pose"},
		WaitS:     0,
		GPUs:      []wire.GPUReading{reading(gpuA, 0, 8192, 8000, 0)},
		RAMFreeMB: &smallRAM,
	})
	if werr != nil || g1 == nil || g1.Job.JobID != smallID {
		t.Fatalf("small-RAM runner got g=%+v err=%v, want normal-4g %s (must not deadlock on starved 64G job)", g1, werr, smallID)
	}

	// Larger-RAM runner with a busy GPU still holds back a new small job for starved-64g,
	// and claims starved-64g once its GPU is free.
	enqueueOne(t, d, "normal-4g-2", "pose", invAddr("n4-2"), &wire.Policy{GPU: &smallGPU, MinRAMMB: &need4G})
	gBusy, _, werr := d.Lease(context.Background(), "big-ram-1", wire.Lease{
		Lanes:     []string{"pose"},
		WaitS:     0,
		GPUs:      []wire.GPUReading{reading(gpuB, 0, 8192, 2000, 1)},
		RAMFreeMB: &bigRAM,
	})
	if werr != nil || gBusy != nil {
		t.Fatalf("big-RAM runner with busy GPU should hold back for starved-64g, got %+v (%v)", gBusy, werr)
	}
	gFree, _, werr := d.Lease(context.Background(), "big-ram-1", wire.Lease{
		Lanes:     []string{"pose"},
		WaitS:     0,
		GPUs:      []wire.GPUReading{reading(gpuB, 0, 8192, 8000, 0)},
		RAMFreeMB: &bigRAM,
	})
	if werr != nil || gFree == nil || gFree.Job.JobID != bigID {
		t.Fatalf("big-RAM runner with free GPU got %+v (%v), want starved-64g %s", gFree, werr, bigID)
	}
}

func TestOpenStoreMigratesV11ColumnsAndRefsTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old_v10.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, ddl := range []string{
		`ALTER TABLE jobs DROP COLUMN min_ram_mb`,
		`ALTER TABLE jobs DROP COLUMN prefer_nodes_json`,
		`DROP TABLE refs`,
	} {
		if _, err := s.db.Exec(ddl); err != nil {
			t.Fatalf("%s: %v", ddl, err)
		}
	}
	s.Close()

	s, err = OpenStore(path)
	if err != nil {
		t.Fatalf("reopen v10 db: %v", err)
	}
	defer s.Close()
	if _, err := s.db.Exec(`SELECT min_ram_mb, prefer_nodes_json FROM jobs`); err != nil {
		t.Fatalf("new jobs columns missing after migrate: %v", err)
	}
	if _, err := s.db.Exec(`SELECT uri, digest, media_type, updated_ts FROM refs`); err != nil {
		t.Fatalf("refs table missing after migrate: %v", err)
	}
}
