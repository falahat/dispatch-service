package dispatcher

import (
	"strings"
	"testing"

	"github.com/falahat/dispatch-service/internal/artifact"
	"github.com/falahat/dispatch-service/internal/wire"
)

func TestRefsCRUDAndValidation(t *testing.T) {
	d, clk := newTestDispatcher(t)
	d1 := invAddr("asset-v1")
	d2 := invAddr("asset-v2")

	// Empty list returns non-nil empty slice.
	ls, werr := d.RefLs(wire.RefLs{})
	if werr != nil || ls.Refs == nil || len(ls.Refs) != 0 {
		t.Fatalf("initial RefLs = %+v, err=%v", ls, werr)
	}

	// Missing get -> CodeGone.
	if _, werr := d.RefGet(wire.RefGet{URI: "datasets/missing"}); werr == nil || werr.Code != wire.CodeGone {
		t.Fatalf("missing RefGet = %v, want gone", werr)
	}

	// Put + get.
	e1, werr := d.RefPut(wire.RefPut{URI: "datasets/ep-01/audio.wav", Digest: d1, MediaType: "audio/wav"})
	if werr != nil {
		t.Fatalf("RefPut: %v", werr)
	}
	if e1.URI != "datasets/ep-01/audio.wav" || e1.Digest != d1 || e1.MediaType != "audio/wav" || e1.UpdatedTS != clk.NowMS() {
		t.Fatalf("unexpected RefPut entry: %+v", e1)
	}
	got, werr := d.RefGet(wire.RefGet{URI: "datasets/ep-01/audio.wav"})
	if werr != nil || got != e1 {
		t.Fatalf("RefGet = %+v (%v), want %+v", got, werr, e1)
	}

	// Upsert updates digest, media_type, and updated_ts.
	clk.Advance(5000)
	e2, werr := d.RefPut(wire.RefPut{URI: "datasets/ep-01/audio.wav", Digest: d2, MediaType: "audio/flac"})
	if werr != nil || e2.Digest != d2 || e2.MediaType != "audio/flac" || e2.UpdatedTS != clk.NowMS() {
		t.Fatalf("RefPut upsert = %+v (%v)", e2, werr)
	}

	// Add a second prefix and a LIKE wildcard character to verify escaping.
	if _, werr := d.RefPut(wire.RefPut{URI: "models/whisper_v3", Digest: d1}); werr != nil {
		t.Fatalf("RefPut models: %v", werr)
	}
	if _, werr := d.RefPut(wire.RefPut{URI: "models/whisperXv3", Digest: d1}); werr != nil {
		t.Fatalf("RefPut models2: %v", werr)
	}
	lsAll, werr := d.RefLs(wire.RefLs{})
	if werr != nil || len(lsAll.Refs) != 3 {
		t.Fatalf("RefLs all = %+v (%v)", lsAll, werr)
	}
	lsPref, werr := d.RefLs(wire.RefLs{Prefix: "models/whisper_"})
	if werr != nil || len(lsPref.Refs) != 1 || lsPref.Refs[0].URI != "models/whisper_v3" {
		t.Fatalf("RefLs prefix with _ = %+v (%v)", lsPref, werr)
	}

	// Remove + idempotent repeat.
	if werr := d.RefRm(wire.RefRm{URI: "datasets/ep-01/audio.wav"}); werr != nil {
		t.Fatalf("RefRm: %v", werr)
	}
	if werr := d.RefRm(wire.RefRm{URI: "datasets/ep-01/audio.wav"}); werr != nil {
		t.Fatalf("RefRm idempotent repeat: %v", werr)
	}
	if _, werr := d.RefGet(wire.RefGet{URI: "datasets/ep-01/audio.wav"}); werr == nil || werr.Code != wire.CodeGone {
		t.Fatalf("RefGet after rm = %v, want gone", werr)
	}

	// Validation rejects bad URIs, traversal, bad digests, overlong media_type/prefix.
	for _, badURI := range []string{"", "/leading", "../escape", "a/../b", "a/..", ".hidden", "bad space", "a\x00b", strings.Repeat("a", 257)} {
		if _, werr := d.RefPut(wire.RefPut{URI: badURI, Digest: d1}); werr == nil || werr.Code != wire.CodeInvalid {
			t.Errorf("RefPut bad uri %q: got %v, want invalid", badURI, werr)
		}
		if _, werr := d.RefGet(wire.RefGet{URI: badURI}); werr == nil || werr.Code != wire.CodeInvalid {
			t.Errorf("RefGet bad uri %q: got %v, want invalid", badURI, werr)
		}
		if werr := d.RefRm(wire.RefRm{URI: badURI}); werr == nil || werr.Code != wire.CodeInvalid {
			t.Errorf("RefRm bad uri %q: got %v, want invalid", badURI, werr)
		}
	}
	if _, werr := d.RefPut(wire.RefPut{URI: "ok/uri", Digest: artifact.Address("not-a-digest")}); werr == nil || werr.Code != wire.CodeInvalid {
		t.Errorf("RefPut bad digest: got %v, want invalid", werr)
	}
	if _, werr := d.RefPut(wire.RefPut{URI: "ok/uri", Digest: d1, MediaType: strings.Repeat("x", 129)}); werr == nil || werr.Code != wire.CodeInvalid {
		t.Errorf("RefPut overlong media_type: got %v, want invalid", werr)
	}
	if _, werr := d.RefLs(wire.RefLs{Prefix: strings.Repeat("a", 257)}); werr == nil || werr.Code != wire.CodeInvalid {
		t.Errorf("RefLs overlong prefix: got %v, want invalid", werr)
	}
}

func TestRefsWireSurfaceAppOnly(t *testing.T) {
	srv := startTestServer(t)
	d1 := invAddr("wire-ref-1")

	app := dial(t, srv.AppAddr())
	putEnv := app.call("rp1", wire.TypeRefPut, wire.RefPut{URI: "assets/clip.wav", Digest: d1, MediaType: "audio/wav"})
	if putEnv.Type != wire.TypeRefResult {
		t.Fatalf("ref_put reply = %s (%s)", putEnv.Type, putEnv.Body)
	}
	entry, err := wire.DecodeBody[wire.RefEntry](putEnv)
	if err != nil || entry.Digest != d1 {
		t.Fatalf("ref_put body = %+v (%v)", entry, err)
	}

	getEnv := app.call("rg1", wire.TypeRefGet, wire.RefGet{URI: "assets/clip.wav"})
	if getEnv.Type != wire.TypeRefResult {
		t.Fatalf("ref_get reply = %s (%s)", getEnv.Type, getEnv.Body)
	}
	lsEnv := app.call("rl1", wire.TypeRefLs, wire.RefLs{Prefix: "assets/"})
	if lsEnv.Type != wire.TypeRefsResult {
		t.Fatalf("ref_ls reply = %s (%s)", lsEnv.Type, lsEnv.Body)
	}
	ls, err := wire.DecodeBody[wire.RefsResult](lsEnv)
	if err != nil || len(ls.Refs) != 1 || ls.Refs[0].URI != "assets/clip.wav" {
		t.Fatalf("ref_ls body = %+v (%v)", ls, err)
	}

	rmEnv := app.call("rr1", wire.TypeRefRm, wire.RefRm{URI: "assets/clip.wav"})
	if rmEnv.Type != wire.TypeOK {
		t.Fatalf("ref_rm reply = %s (%s)", rmEnv.Type, rmEnv.Body)
	}

	// Runner surface must NOT accept ref verbs.
	run := runnerHello(t, srv, "RREF")
	denied := run.call("rref1", wire.TypeRefGet, wire.RefGet{URI: "assets/clip.wav"})
	if denied.Type != wire.TypeError {
		t.Fatalf("runner surface accepted ref_get: %s (%s)", denied.Type, denied.Body)
	}
}
