package dispatcher

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/falahat/dispatch-service/internal/artifact"
	"github.com/falahat/dispatch-service/internal/wire"
)

func TestPinnedAddressesTransitive(t *testing.T) {
	d, _ := newTestDispatcher(t)
	hello(t, d, "R1", "embed")

	blobs := map[artifact.Address][]byte{}
	putBlob := func(b []byte) artifact.Address {
		a := artifact.ComputeAddress(b)
		blobs[a] = b
		return a
	}

	// Build inputs for a PERSISTING job: one blob, one manifest with 2 children, one local input.
	inBlob := putBlob([]byte("input-blob"))
	inChild1 := putBlob([]byte("in-child-1"))
	inChild2 := putBlob([]byte("in-child-2"))
	inManifestBytes, _ := json.Marshal(artifact.Manifest{
		Kind: artifact.ManifestKind,
		Entries: []artifact.ManifestEntry{
			{Path: "a.bin", Address: inChild1, Size: 10},
			{Path: "b.bin", Address: inChild2, Size: 10},
		},
	})
	inManifest := putBlob(inManifestBytes)
	inv1Bytes, _ := json.Marshal(artifact.Invocation{
		Kind:      artifact.InvocationKind,
		Op:        "echo",
		OpVersion: 1,
		Params:    json.RawMessage(`{}`),
		Inputs: map[string]artifact.Input{
			"single": {Address: inBlob, Kind: artifact.KindBlob},
			"tree":   {Address: inManifest, Kind: artifact.KindManifest},
			"local":  {Kind: artifact.KindLocal, Place: artifact.Place{Node: "n1", Root: "r", Path: "p"}},
		},
	})
	inv1 := putBlob(inv1Bytes)

	// Build outputs for the PERSISTING job: one blob, one manifest with 2 children, one local output.
	outBlob := putBlob([]byte("output-blob"))
	outChild1 := putBlob([]byte("out-child-1"))
	outChild2 := putBlob([]byte("out-child-2"))
	outManifestBytes, _ := json.Marshal(artifact.Manifest{
		Kind: artifact.ManifestKind,
		Entries: []artifact.ManifestEntry{
			{Path: "x.bin", Address: outChild1, Size: 11},
			{Path: "y.bin", Address: outChild2, Size: 11},
		},
	})
	outManifest := putBlob(outManifestBytes)

	id1 := enqueueOne(t, d, "live-persisting", "embed", inv1, nil)
	g1, _ := leaseOne(t, d, "R1", "embed")
	if g1 == nil || g1.Job.JobID != id1 {
		t.Fatalf("grant = %+v", g1)
	}
	ar1 := artifact.ActionResult{
		Kind:              artifact.ActionResultKind,
		InvocationAddress: inv1,
		Outputs: map[string]artifact.Output{
			"file":   {Address: outBlob, Size: 11, Kind: artifact.KindBlob},
			"folder": {Address: outManifest, Size: int64(len(outManifestBytes)), Kind: artifact.KindManifest},
			"local":  {Kind: artifact.KindLocal, Size: 0, Place: artifact.Place{Node: "n1", Root: "r", Path: "out"}},
		},
		Metrics: map[string]int64{},
		Runner:  artifact.RunnerInfo{Node: "R1", Version: "test"},
	}
	if werr := d.Complete("R1", wire.Complete{LeaseID: g1.Lease.LeaseID, JobID: id1, Attempt: 1, ActionResult: ar1}); werr != nil {
		t.Fatalf("complete: %v", werr)
	}

	// Also add a terminal (CANCELLED) job whose blobs must NOT be pinned.
	deadBlob := putBlob([]byte("dead-input"))
	deadInvBytes, _ := json.Marshal(artifact.Invocation{
		Kind:      artifact.InvocationKind,
		Op:        "echo",
		OpVersion: 1,
		Params:    json.RawMessage(`{}`),
		Inputs:    map[string]artifact.Input{"d": {Address: deadBlob, Kind: artifact.KindBlob}},
	})
	deadInv := putBlob(deadInvBytes)
	deadID := enqueueOne(t, d, "dead-job", "embed", deadInv, nil)
	if werr := d.Cancel(wire.Cancel{JobID: deadID, Reason: "done"}); werr != nil {
		t.Fatalf("cancel: %v", werr)
	}

	// Also add a named ref whose digest should be pinned.
	refBlob := putBlob([]byte("pinned-ref"))
	if _, werr := d.RefPut(wire.RefPut{URI: "datasets/live.bin", Digest: refBlob}); werr != nil {
		t.Fatalf("RefPut: %v", werr)
	}

	fetch := func(a artifact.Address) ([]byte, error) {
		b, ok := blobs[a]
		if !ok {
			return nil, errors.New("not found: " + string(a))
		}
		return b, nil
	}

	pinned, err := d.PinnedAddressesTransitive(fetch)
	if err != nil {
		t.Fatalf("PinnedAddressesTransitive: %v", err)
	}
	want := []artifact.Address{
		inv1, inBlob, inManifest, inChild1, inChild2,
		outBlob, outManifest, outChild1, outChild2,
		refBlob,
	}
	for _, a := range want {
		if !pinned[a] {
			t.Errorf("expected %s to be transitively pinned", a)
		}
	}
	if pinned[""] {
		t.Error("empty address must not be pinned")
	}
	if pinned[deadInv] || pinned[deadBlob] {
		t.Error("terminal job addresses must not be pinned")
	}

	// Shallow PinnedAddresses() remains intact.
	shallow, err := d.PinnedAddresses()
	if err != nil {
		t.Fatalf("PinnedAddresses: %v", err)
	}
	if !shallow[inv1] || !shallow[outBlob] || !shallow[outManifest] || shallow[inChild1] {
		t.Fatalf("unexpected shallow pinned set: %+v", shallow)
	}

	// Fail-closed: fetch error propagates so GC never deletes live blobs.
	if _, err := d.PinnedAddressesTransitive(func(artifact.Address) ([]byte, error) {
		return nil, errors.New("cas down")
	}); err == nil {
		t.Fatal("expected PinnedAddressesTransitive to fail closed on fetch error")
	}
}
