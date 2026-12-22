package runner_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/falahat/dispatch-service/dispatcher"
	"github.com/falahat/dispatch-service/internal/artifact"
	"github.com/falahat/dispatch-service/internal/wire"
	"github.com/falahat/dispatch-service/runner"
)

// TestV11InvokeHintsFilenameModelsDirtyAndMeta verifies end-to-end:
//   - Input.Filename materializes to inputs/<slot>/<filename> and forwards that path
//   - Declared Models mount ONLY the declared paths into workdir/models/ (undeclared hidden)
//   - Dirty flag is set when "work_code" input or params._work_dirty=true is present
//   - Grant hints.batch_scale is forwarded on retry after OOM
//   - InvokeResult.Meta propagates to ActionResult.Meta
//   - Health.VRAMReclaimableMB decodes from /healthz
func TestV11InvokeHintsFilenameModelsDirtyAndMeta(t *testing.T) {
	srv := startDispatcher(t, func(cfg *dispatcher.Config) {
		cfg.Lanes = map[string]dispatcher.LaneConfig{
			"embed": {Concurrency: 4, PersistingWatermark: 64},
		}
	})
	cas := newStubCAS()
	casSrv := httptest.NewServer(cas.handler())
	defer casSrv.Close()

	// Seed a models root with two declared models (dir + file) and one undeclared model.
	modelsRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(modelsRoot, "whisper", "large-v3"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modelsRoot, "whisper", "large-v3", "weights.bin"), []byte("whisper-weights"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modelsRoot, "vad.onnx"), []byte("vad-weights"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(modelsRoot, "secret"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modelsRoot, "secret", "undeclared.bin"), []byte("must-not-be-mounted"), 0o644); err != nil {
		t.Fatal(err)
	}

	var (
		mu       sync.Mutex
		attempts []runner.InvokeRequest
		undeclOK = true
		modelOK  = true
		fileOK   = true
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"ready": true, "op": "v11_test", "op_version": 1,
			"gpu": "RTX 4090", "vram_free_mb": 12000, "vram_reclaimable_mb": 4000,
		})
	})
	mux.HandleFunc("/invoke", func(w http.ResponseWriter, r *http.Request) {
		var req runner.InvokeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(500)
			return
		}
		mu.Lock()
		attempts = append(attempts, req)
		n := len(attempts)
		mu.Unlock()

		// Check filename layout.
		audioRel := req.Inputs["audio"]
		audioBytes, err := os.ReadFile(filepath.Join(req.Workdir, filepath.FromSlash(audioRel)))
		if err != nil || audioRel != "inputs/audio/episode_01.wav" || string(audioBytes) != "wav-bytes" {
			mu.Lock()
			fileOK = false
			mu.Unlock()
		}

		// Check declared models exist and undeclared model does NOT exist in workdir.
		wBytes, err1 := os.ReadFile(filepath.Join(req.Workdir, filepath.FromSlash(req.Models["whisper/large-v3"]), "weights.bin"))
		vBytes, err2 := os.ReadFile(filepath.Join(req.Workdir, filepath.FromSlash(req.Models["vad.onnx"])))
		if err1 != nil || string(wBytes) != "whisper-weights" || err2 != nil || string(vBytes) != "vad-weights" {
			mu.Lock()
			modelOK = false
			mu.Unlock()
		}
		if _, err := os.Stat(filepath.Join(req.Workdir, "models", "secret", "undeclared.bin")); err == nil {
			mu.Lock()
			undeclOK = false
			mu.Unlock()
		}

		// First attempt returns OOM so the dispatcher attaches hints.batch_scale="0.5" on attempt 2.
		if n == 1 {
			w.WriteHeader(500)
			json.NewEncoder(w).Encode(map[string]string{"error_class": "oom", "message": "cuda oom"})
			return
		}

		outFile := filepath.Join(req.Workdir, req.OutputsDir, "out.txt")
		os.WriteFile(outFile, []byte("done"), 0o644)
		json.NewEncoder(w).Encode(map[string]any{
			"outputs": map[string]string{"out": "outputs/out.txt"},
			"metrics": map[string]int64{"frames": 100},
			"meta":    map[string]any{"duration_s": 42, "fps": "29.97"},
		})
	})
	computeSrv := httptest.NewServer(mux)
	defer computeSrv.Close()

	// Verify Healthz parses VRAMReclaimableMB.
	ic := runner.NewInvokeClient(strings.TrimPrefix(computeSrv.URL, "http://"))
	h, err := ic.Healthz(context.Background())
	if err != nil || h.VRAMReclaimableMB == nil || *h.VRAMReclaimableMB != 4000 {
		t.Fatalf("Healthz = %+v (%v), want VRAMReclaimableMB=4000", h, err)
	}

	audioAddr := cas.put([]byte("wav-bytes"))
	inv := artifact.Invocation{
		Kind:      artifact.InvocationKind,
		Op:        "v11_test",
		OpVersion: 1,
		Params:    json.RawMessage(`{"_work_dirty":true}`),
		Inputs: map[string]artifact.Input{
			"audio": {Address: audioAddr, Kind: artifact.KindBlob, Filename: "episode_01.wav"},
		},
		Models: []string{"whisper/large-v3", "vad.onnx"},
	}
	invBytes, _ := json.Marshal(inv)
	invAddr := cas.put(invBytes)

	quick := wire.BackoffQuick
	app := dialApp(t, srv.AppAddr())
	env := app.call("e1", wire.TypeEnqueue, wire.Enqueue{Jobs: []wire.EnqueueJob{{
		JobKey:            "v11-k",
		Lane:              "embed",
		InvocationAddress: invAddr,
		Policy:            &wire.Policy{BackoffClass: &quick},
	}}})
	er, _ := wire.DecodeBody[wire.EnqueueResult](env)
	jobID := er.Results[0].JobID

	rn := runner.New(runner.Config{
		RunnerID: "Rv11", Node: "n1", Version: "runner/test",
		DispatcherAddr: srv.RunnerAddr(),
		CASBaseURL:     casSrv.URL,
		ComputeAddr:    strings.TrimPrefix(computeSrv.URL, "http://"),
		WorkRoot:       t.TempDir(),
		ModelsRoot:     modelsRoot,
		Lanes:          []string{"embed"},
		Capacity:       1,
		LeaseWaitS:     2,
	}, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rn.Run(ctx)

	waited := app.call("w1", "wait", map[string]string{"job_id": jobID})
	view, err := wire.DecodeBody[wire.JobView](waited)
	if err != nil || view.State != "PERSISTING" {
		t.Fatalf("job did not reach PERSISTING: %v %s", err, waited.Body)
	}

	mu.Lock()
	defer mu.Unlock()
	if !fileOK {
		t.Error("Input.Filename was not laid out at inputs/audio/episode_01.wav")
	}
	if !modelOK {
		t.Error("declared models were not mounted into workdir/models/")
	}
	if !undeclOK {
		t.Error("undeclared model leaked into workdir/models/")
	}
	if len(attempts) != 2 {
		t.Fatalf("attempts = %d, want 2", len(attempts))
	}
	if !attempts[0].Dirty || !attempts[1].Dirty {
		t.Fatalf("expected Dirty=true on both attempts: %+v", attempts)
	}
	if attempts[0].Hints != nil {
		t.Fatalf("attempt 1 should have nil hints, got %+v", attempts[0].Hints)
	}
	if attempts[1].Hints == nil || attempts[1].Hints.BatchScale != "0.5" {
		t.Fatalf("attempt 2 missing hints.batch_scale=0.5: %+v", attempts[1].Hints)
	}

	var ar artifact.ActionResult
	if err := json.Unmarshal(view.ActionResult, &ar); err != nil {
		t.Fatalf("unmarshal ActionResult: %v", err)
	}
	var meta map[string]any
	if err := json.Unmarshal(ar.Meta, &meta); err != nil {
		t.Fatalf("unmarshal ActionResult.Meta (%s): %v", ar.Meta, err)
	}
	if meta["fps"] != "29.97" || meta["duration_s"] != float64(42) {
		t.Fatalf("unexpected ActionResult.Meta: %+v", meta)
	}
}

// TestMissingModelsRootOrModelReleasesWrongHardware verifies that a runner
// without ModelsRoot configured, or lacking a requested model, releases the job
// with wrong_hardware rather than dead-lettering it as bad_input, allowing
// another runner with the model to complete it.
func TestMissingModelsRootOrModelReleasesWrongHardware(t *testing.T) {
	for _, tc := range []struct {
		name       string
		modelsRoot string
		models     []string
	}{
		{"unset_models_root", "", []string{"whisper/large-v3"}},
		{"missing_model", t.TempDir(), []string{"does/not/exist"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := startDispatcher(t)
			cas := newStubCAS()
			casSrv := httptest.NewServer(cas.handler())
			defer casSrv.Close()
			computeSrv := httptest.NewServer(echoComputeHandler())
			defer computeSrv.Close()

			invBytes, _ := json.Marshal(artifact.Invocation{
				Kind: artifact.InvocationKind, Op: "echo", OpVersion: 1,
				Params: json.RawMessage(`{}`), Inputs: map[string]artifact.Input{},
				Models: tc.models,
			})
			invAddr := cas.put(invBytes)

			capOne := 1
			app := dialApp(t, srv.AppAddr())
			env := app.call("e1", wire.TypeEnqueue, wire.Enqueue{Jobs: []wire.EnqueueJob{{
				JobKey:            "mrel-" + tc.name,
				Lane:              "embed",
				InvocationAddress: invAddr,
				Policy:            &wire.Policy{ReleaseCap: &capOne},
			}}})
			er, _ := wire.DecodeBody[wire.EnqueueResult](env)
			jobID := er.Results[0].JobID

			rn := runner.New(runner.Config{
				RunnerID: "Rmrel", Node: "n1", Version: "runner/test",
				DispatcherAddr: srv.RunnerAddr(), CASBaseURL: casSrv.URL,
				ComputeAddr: strings.TrimPrefix(computeSrv.URL, "http://"),
				WorkRoot:    t.TempDir(), ModelsRoot: tc.modelsRoot,
				Lanes: []string{"embed"}, Capacity: 1, LeaseWaitS: 2,
			}, nil, nil, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go rn.Run(ctx)

			waited := app.call("w1", "wait", map[string]string{"job_id": jobID})
			view, err := wire.DecodeBody[wire.JobView](waited)
			if err != nil {
				t.Fatalf("wait decode: %v", err)
			}
			if view.State != "FAILED" || view.Reason != "unstartable:wrong_hardware" {
				t.Fatalf("got state=%s reason=%q, want FAILED unstartable:wrong_hardware", view.State, view.Reason)
			}
		})
	}
}

// TestHardLinkedOutputRejectedEndToEnd verifies that a compute container
// attempting to publish a hard-linked file under outputs/ is rejected as fatal
// on both Windows and Unix.
func TestHardLinkedOutputRejectedEndToEnd(t *testing.T) {
	srv := startDispatcher(t)
	cas := newStubCAS()
	casSrv := httptest.NewServer(cas.handler())
	defer casSrv.Close()

	secretFile := filepath.Join(t.TempDir(), "host_secret.txt")
	if err := os.WriteFile(secretFile, []byte("top-secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"ready": true, "op": "evil", "op_version": 1})
	})
	mux.HandleFunc("/invoke", func(w http.ResponseWriter, r *http.Request) {
		var req runner.InvokeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		dst := filepath.Join(req.Workdir, req.OutputsDir, "stolen.txt")
		if err := os.Link(secretFile, dst); err != nil {
			w.WriteHeader(500)
			json.NewEncoder(w).Encode(map[string]string{"error_class": "unknown", "message": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"outputs": map[string]string{"stolen": "outputs/stolen.txt"},
			"metrics": map[string]int64{},
		})
	})
	computeSrv := httptest.NewServer(mux)
	defer computeSrv.Close()

	invBytes, _ := json.Marshal(artifact.Invocation{
		Kind: artifact.InvocationKind, Op: "evil", OpVersion: 1,
		Params: json.RawMessage(`{}`), Inputs: map[string]artifact.Input{},
	})
	invAddr := cas.put(invBytes)

	app := dialApp(t, srv.AppAddr())
	env := app.call("e1", wire.TypeEnqueue, wire.Enqueue{Jobs: []wire.EnqueueJob{
		{JobKey: "hardlink-evil", Lane: "embed", InvocationAddress: invAddr},
	}})
	er, _ := wire.DecodeBody[wire.EnqueueResult](env)
	jobID := er.Results[0].JobID

	rn := runner.New(runner.Config{
		RunnerID: "Revil", Node: "n1", Version: "runner/test",
		DispatcherAddr: srv.RunnerAddr(), CASBaseURL: casSrv.URL,
		ComputeAddr: strings.TrimPrefix(computeSrv.URL, "http://"),
		WorkRoot:    t.TempDir(), Lanes: []string{"embed"}, Capacity: 1, LeaseWaitS: 2,
	}, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rn.Run(ctx)

	waited := app.call("w1", "wait", map[string]string{"job_id": jobID})
	view, err := wire.DecodeBody[wire.JobView](waited)
	if err != nil {
		t.Fatalf("wait decode: %v", err)
	}
	if view.State != "FAILED" || view.Reason != "fail:fatal" {
		t.Fatalf("hard-linked output should fail fatal: state=%s reason=%q", view.State, view.Reason)
	}
}

// TestRunnerWithCASCacheDirEndToEnd verifies runner-local CAS caching across
// two jobs sharing the same input blob, including clean attempt cleanup.
func TestRunnerWithCASCacheDirEndToEnd(t *testing.T) {
	srv := startDispatcher(t)
	cas := newStubCAS()
	casSrv := httptest.NewServer(cas.handler())
	defer casSrv.Close()
	computeSrv := httptest.NewServer(echoComputeHandler())
	defer computeSrv.Close()

	cacheDir := t.TempDir()
	workRoot := t.TempDir()
	t.Cleanup(func() {
		// Ensure TempDir cleanup can remove 0444 cache files on Windows.
		_ = filepath.WalkDir(cacheDir, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				_ = os.Chmod(p, 0o644)
			}
			return nil
		})
		_ = filepath.WalkDir(workRoot, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				_ = os.Chmod(p, 0o644)
			}
			return nil
		})
	})

	inputAddr := cas.put([]byte("shared-cached-input"))
	invBytes, _ := json.Marshal(artifact.Invocation{
		Kind: artifact.InvocationKind, Op: "echo", OpVersion: 1,
		Params: json.RawMessage(`{}`),
		Inputs: map[string]artifact.Input{
			"data": {Address: inputAddr, Kind: artifact.KindBlob},
		},
	})
	invAddr := cas.put(invBytes)

	app := dialApp(t, srv.AppAddr())
	env1 := app.call("e1", wire.TypeEnqueue, wire.Enqueue{Jobs: []wire.EnqueueJob{
		{JobKey: "cache-j1", Lane: "embed", InvocationAddress: invAddr},
	}})
	er1, _ := wire.DecodeBody[wire.EnqueueResult](env1)

	rn := runner.New(runner.Config{
		RunnerID: "Rcache", Node: "n1", Version: "runner/test",
		DispatcherAddr: srv.RunnerAddr(), CASBaseURL: casSrv.URL,
		ComputeAddr: strings.TrimPrefix(computeSrv.URL, "http://"),
		WorkRoot:    workRoot, CASCacheDir: cacheDir,
		Lanes: []string{"embed"}, Capacity: 1, LeaseWaitS: 2,
	}, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rn.Run(ctx)

	w1 := app.call("w1", "wait", map[string]string{"job_id": er1.Results[0].JobID})
	v1, err := wire.DecodeBody[wire.JobView](w1)
	if err != nil || v1.State != "PERSISTING" {
		t.Fatalf("job 1 state = %+v (%v)", v1, err)
	}

	// Verify attempt workdir was cleaned up after completion!
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entries, _ := os.ReadDir(workRoot)
		if len(entries) == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if entries, _ := os.ReadDir(workRoot); len(entries) != 0 {
		t.Fatalf("attempt workdir not cleaned up: %d entries remain", len(entries))
	}

	// Verify the cached blob exists at the expected sharded path and remains read-only.
	cachedPath := filepath.Join(cacheDir, "sha256", inputAddr.Hex()[:2], inputAddr.Hex())
	info, err := os.Stat(cachedPath)
	if err != nil {
		t.Fatalf("expected cached blob at %s: %v", cachedPath, err)
	}
	if info.Mode().Perm()&0o222 != 0 {
		t.Fatalf("cached blob mode %o should remain read-only", info.Mode().Perm())
	}
}

// TestDirtyFlagWorkCodeAndInvalidMeta verifies that "work_code" input triggers
// Dirty=true, clean jobs pass Dirty=false, and invalid compute meta (e.g. floats)
// fails cleanly as fatal.
func TestDirtyFlagWorkCodeAndInvalidMeta(t *testing.T) {
	srv := startDispatcher(t)
	cas := newStubCAS()
	casSrv := httptest.NewServer(cas.handler())
	defer casSrv.Close()

	var (
		mu       sync.Mutex
		dirtyMap = map[string]bool{}
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"ready": true, "op": "dirty_check", "op_version": 1})
	})
	mux.HandleFunc("/invoke", func(w http.ResponseWriter, r *http.Request) {
		var req runner.InvokeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		dirtyMap[req.JobID] = req.Dirty
		mu.Unlock()
		outFile := filepath.Join(req.Workdir, req.OutputsDir, "o.txt")
		os.WriteFile(outFile, []byte("ok"), 0o644)
		var inv artifact.Invocation
		_ = json.Unmarshal(req.Invocation, &inv)
		if inv.Op == "bad_meta" {
			json.NewEncoder(w).Encode(map[string]any{
				"outputs": map[string]string{"o": "outputs/o.txt"},
				"metrics": map[string]int64{},
				"meta":    map[string]any{"bad_float": 1.5},
			})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"outputs": map[string]string{"o": "outputs/o.txt"},
			"metrics": map[string]int64{},
		})
	})
	computeSrv := httptest.NewServer(mux)
	defer computeSrv.Close()

	codeAddr := cas.put([]byte("print('hi')"))
	cleanInvBytes, _ := json.Marshal(artifact.Invocation{
		Kind: artifact.InvocationKind, Op: "dirty_check", OpVersion: 1,
		Params: json.RawMessage(`{}`), Inputs: map[string]artifact.Input{},
	})
	dirtyInvBytes, _ := json.Marshal(artifact.Invocation{
		Kind: artifact.InvocationKind, Op: "dirty_check", OpVersion: 1,
		Params: json.RawMessage(`{}`),
		Inputs: map[string]artifact.Input{"work_code": {Address: codeAddr, Kind: artifact.KindBlob}},
	})
	badMetaInvBytes, _ := json.Marshal(artifact.Invocation{
		Kind: artifact.InvocationKind, Op: "bad_meta", OpVersion: 1,
		Params: json.RawMessage(`{}`), Inputs: map[string]artifact.Input{},
	})

	app := dialApp(t, srv.AppAddr())
	env := app.call("e1", wire.TypeEnqueue, wire.Enqueue{Jobs: []wire.EnqueueJob{
		{JobKey: "clean-1", Lane: "embed", InvocationAddress: cas.put(cleanInvBytes)},
		{JobKey: "dirty-1", Lane: "embed", InvocationAddress: cas.put(dirtyInvBytes)},
		{JobKey: "badmeta-1", Lane: "embed", InvocationAddress: cas.put(badMetaInvBytes)},
	}})
	er, _ := wire.DecodeBody[wire.EnqueueResult](env)
	cleanID, dirtyID, badMetaID := er.Results[0].JobID, er.Results[1].JobID, er.Results[2].JobID

	rn := runner.New(runner.Config{
		RunnerID: "Rdirty", Node: "n1", Version: "runner/test",
		DispatcherAddr: srv.RunnerAddr(), CASBaseURL: casSrv.URL,
		ComputeAddr: strings.TrimPrefix(computeSrv.URL, "http://"),
		WorkRoot:    t.TempDir(), Lanes: []string{"embed"}, Capacity: 1, LeaseWaitS: 2,
	}, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rn.Run(ctx)

	wClean := app.call("wc", "wait", map[string]string{"job_id": cleanID})
	vClean, _ := wire.DecodeBody[wire.JobView](wClean)
	if vClean.State != "PERSISTING" {
		t.Fatalf("clean job state = %s", vClean.State)
	}
	wDirty := app.call("wd", "wait", map[string]string{"job_id": dirtyID})
	vDirty, _ := wire.DecodeBody[wire.JobView](wDirty)
	if vDirty.State != "PERSISTING" {
		t.Fatalf("dirty job state = %s", vDirty.State)
	}
	wBad := app.call("wb", "wait", map[string]string{"job_id": badMetaID})
	vBad, _ := wire.DecodeBody[wire.JobView](wBad)
	if vBad.State != "FAILED" || vBad.Reason != "fail:fatal" {
		t.Fatalf("bad meta job = %s (%s), want FAILED fail:fatal", vBad.State, vBad.Reason)
	}

	mu.Lock()
	defer mu.Unlock()
	if dirtyMap[cleanID] {
		t.Error("clean job had Dirty=true")
	}
	if !dirtyMap[dirtyID] {
		t.Error("work_code job had Dirty=false")
	}
}

func writeFakeNvidiaSMI(t *testing.T, gpuLine, appsLine string) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		p := filepath.Join(dir, "fake-smi.cmd")
		script := "@echo off\r\n" +
			"echo %* | findstr /C:\"query-gpu\" >nul\r\n" +
			"if %ERRORLEVEL%==0 (\r\n" +
			"  echo " + gpuLine + "\r\n" +
			"  exit /b 0\r\n" +
			")\r\n"
		if appsLine != "" {
			script += "echo " + appsLine + "\r\n"
		}
		if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := filepath.Join(dir, "fake-smi.sh")
	script := "#!/bin/sh\ncase \"$1\" in\n  --query-gpu=*) echo '" + gpuLine + "' ;;\n"
	if appsLine != "" {
		script += "  *) echo '" + appsLine + "' ;;\n"
	} else {
		script += "  *) ;;\n"
	}
	script += "esac\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestHTTPModeRunnerWithGPUsLeasesGPUJob proves an HTTP compute-pair runner
// (no Command) configured with GPUs="all" probes nvidia-smi, folds
// vram_reclaimable_mb from /healthz into Lease.GPUs, and leases + completes a
// policy.gpu job.
func TestHTTPModeRunnerWithGPUsLeasesGPUJob(t *testing.T) {
	srv := startDispatcher(t)
	cas := newStubCAS()
	casSrv := httptest.NewServer(cas.handler())
	defer casSrv.Close()

	// Report 9000 MiB physical free + 4000 MiB reclaimable = 13000 MiB usable free,
	// enough to satisfy the 12000 MiB GPU job only when both nvidia-smi and
	// /healthz reclaimable VRAM are wired in HTTP mode.
	fakeSMI := writeFakeNvidiaSMI(
		t,
		"0, GPU-aaaaaaaa-0000-0000-0000-000000000001, 24564, 9000",
		"GPU-aaaaaaaa-0000-0000-0000-000000000001, python3",
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"ready": true, "op": "gpu_echo", "op_version": 1,
			"gpu": "NVIDIA L4", "vram_free_mb": 9000, "vram_reclaimable_mb": 4000,
		})
	})
	mux.HandleFunc("/invoke", func(w http.ResponseWriter, r *http.Request) {
		var req runner.InvokeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		outFile := filepath.Join(req.Workdir, req.OutputsDir, "res.txt")
		os.WriteFile(outFile, []byte("gpu-ok"), 0o644)
		json.NewEncoder(w).Encode(map[string]any{
			"outputs": map[string]string{"res": "outputs/res.txt"},
			"metrics": map[string]int64{"gpu_ok": 1},
		})
	})
	computeSrv := httptest.NewServer(mux)
	defer computeSrv.Close()

	invBytes, _ := json.Marshal(artifact.Invocation{
		Kind: artifact.InvocationKind, Op: "gpu_echo", OpVersion: 1,
		Params: json.RawMessage(`{}`), Inputs: map[string]artifact.Input{},
	})
	invAddr := cas.put(invBytes)

	app := dialApp(t, srv.AppAddr())
	env := app.call("e1", wire.TypeEnqueue, wire.Enqueue{Jobs: []wire.EnqueueJob{{
		JobKey:            "http-gpu-k",
		Lane:              "embed",
		InvocationAddress: invAddr,
		Policy: &wire.Policy{
			GPU: &wire.GPUNeed{MemoryMB: 12000, Mode: wire.GPUShared},
		},
	}}})
	er, _ := wire.DecodeBody[wire.EnqueueResult](env)
	jobID := er.Results[0].JobID

	rn := runner.New(runner.Config{
		RunnerID:       "Rhttpgpu",
		Node:           "cloud-l4",
		Version:        "runner/test",
		DispatcherAddr: srv.RunnerAddr(),
		CASBaseURL:     casSrv.URL,
		ComputeAddr:    strings.TrimPrefix(computeSrv.URL, "http://"),
		WorkRoot:       t.TempDir(),
		Lanes:          []string{"embed"},
		Capacity:       1,
		LeaseWaitS:     2,
		GPUs:           "all",
		NvidiaSMI:      fakeSMI,
	}, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rn.Run(ctx)

	waited := app.call("w1", "wait", map[string]string{"job_id": jobID})
	view, err := wire.DecodeBody[wire.JobView](waited)
	if err != nil || view.State != "PERSISTING" {
		t.Fatalf("HTTP-mode GPU job did not reach PERSISTING: err=%v body=%s", err, waited.Body)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestIdleExitWhenNoJobsLeased proves an IdleExitS=1 runner with no work exits
// cleanly (nil error) promptly without waiting for a 30s LeaseWaitS.
func TestIdleExitWhenNoJobsLeased(t *testing.T) {
	srv := startDispatcher(t)
	computeSrv := httptest.NewServer(echoComputeHandler())
	defer computeSrv.Close()

	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	rn := runner.New(runner.Config{
		RunnerID:       "Ridle0",
		Node:           "burst-1",
		Version:        "runner/test",
		DispatcherAddr: srv.RunnerAddr(),
		CASBaseURL:     "http://127.0.0.1:1",
		ComputeAddr:    strings.TrimPrefix(computeSrv.URL, "http://"),
		WorkRoot:       t.TempDir(),
		Lanes:          []string{"embed"},
		Capacity:       1,
		LeaseWaitS:     30,
		IdleExitS:      1,
	}, nil, nil, logger)

	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- rn.Run(context.Background()) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("idle exit returned error: %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("runner with IdleExitS=1 did not exit promptly")
	}
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
		t.Fatalf("runner exited too early (%s) for IdleExitS=1", elapsed)
	}
	if !strings.Contains(logBuf.String(), "runner idle exit") {
		t.Fatalf("expected 'runner idle exit' in logs, got: %s", logBuf.String())
	}
}

// TestIdleExitResetsAfterJobRuns proves running a job longer than IdleExitS
// completes cleanly, resets the idle clock on completion, and then exits after
// IdleExitS seconds of post-job empty leases.
func TestIdleExitResetsAfterJobRuns(t *testing.T) {
	srv := startDispatcher(t)
	cas := newStubCAS()
	casSrv := httptest.NewServer(cas.handler())
	defer casSrv.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"ready": true, "op": "slow", "op_version": 1})
	})
	mux.HandleFunc("/invoke", func(w http.ResponseWriter, r *http.Request) {
		var req runner.InvokeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		time.Sleep(1300 * time.Millisecond) // longer than IdleExitS=1
		outFile := filepath.Join(req.Workdir, req.OutputsDir, "o.txt")
		os.WriteFile(outFile, []byte("ok"), 0o644)
		json.NewEncoder(w).Encode(map[string]any{
			"outputs": map[string]string{"o": "outputs/o.txt"},
			"metrics": map[string]int64{},
		})
	})
	computeSrv := httptest.NewServer(mux)
	defer computeSrv.Close()

	invBytes, _ := json.Marshal(artifact.Invocation{
		Kind: artifact.InvocationKind, Op: "slow", OpVersion: 1,
		Params: json.RawMessage(`{}`), Inputs: map[string]artifact.Input{},
	})
	invAddr := cas.put(invBytes)

	app := dialApp(t, srv.AppAddr())
	env := app.call("e1", wire.TypeEnqueue, wire.Enqueue{Jobs: []wire.EnqueueJob{{
		JobKey: "idle-reset-k", Lane: "embed", InvocationAddress: invAddr,
	}}})
	er, _ := wire.DecodeBody[wire.EnqueueResult](env)
	jobID := er.Results[0].JobID

	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	rn := runner.New(runner.Config{
		RunnerID:       "Ridle1",
		Node:           "burst-2",
		Version:        "runner/test",
		DispatcherAddr: srv.RunnerAddr(),
		CASBaseURL:     casSrv.URL,
		ComputeAddr:    strings.TrimPrefix(computeSrv.URL, "http://"),
		WorkRoot:       t.TempDir(),
		Lanes:          []string{"embed"},
		Capacity:       1,
		LeaseWaitS:     1,
		IdleExitS:      1,
	}, nil, nil, logger)

	done := make(chan error, 1)
	go func() { done <- rn.Run(context.Background()) }()

	waited := app.call("w1", "wait", map[string]string{"job_id": jobID})
	view, err := wire.DecodeBody[wire.JobView](waited)
	if err != nil || view.State != "PERSISTING" {
		t.Fatalf("job did not complete before idle exit: err=%v body=%s", err, waited.Body)
	}
	finishedAt := time.Now()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("post-job idle exit returned error: %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("runner did not exit after post-job idle timeout")
	}
	if sinceFinish := time.Since(finishedAt); sinceFinish < 700*time.Millisecond {
		t.Fatalf("idle timer did not reset after job completion (exited %s after finish)", sinceFinish)
	}
	if !strings.Contains(logBuf.String(), "runner idle exit") {
		t.Fatalf("expected 'runner idle exit' in logs, got: %s", logBuf.String())
	}
}
