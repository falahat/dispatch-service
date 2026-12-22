package runner

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/falahat/dispatch-service/internal/artifact"
)

func TestHardLinkedDetectsMultipleLinks(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("hardLinked not implemented on " + runtime.GOOS)
	}
	dir := t.TempDir()
	f1Path := filepath.Join(dir, "one.bin")
	if err := os.WriteFile(f1Path, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	check := func(p string) bool {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		return hardLinked(f, info)
	}
	if check(f1Path) {
		t.Fatal("single-link file reported as hardLinked")
	}
	f2Path := filepath.Join(dir, "two.bin")
	if err := os.Link(f1Path, f2Path); err != nil {
		t.Fatalf("os.Link: %v", err)
	}
	if !check(f1Path) {
		t.Fatal("hard-linked file was not detected by hardLinked")
	}
	if !check(f2Path) {
		t.Fatal("second hard-link path was not detected by hardLinked")
	}
}

func TestCASCacheDirHitVerifyAndCopyFallback(t *testing.T) {
	payload := []byte("cached-blob-contents-v011")
	addr := artifact.ComputeAddress(payload)
	var gets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, "/blobs/sha256/") {
			w.WriteHeader(404)
			return
		}
		if strings.TrimPrefix(r.URL.Path, "/blobs/sha256/") != addr.Hex() {
			w.WriteHeader(404)
			return
		}
		gets.Add(1)
		w.Write(payload)
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	workDir := t.TempDir()
	// Ensure cleanup works on Windows even for 0444 cached/linked files.
	t.Cleanup(func() {
		clearReadOnlyTree(cacheDir)
		clearReadOnlyTree(workDir)
	})

	cas := NewCAS(srv.URL, nil, nil)
	cas.SetCacheDir(cacheDir)

	// 1. First fetch populates cache (1 remote GET) and hardlinks into dest1.
	dest1 := filepath.Join(workDir, "d1", "blob")
	n, err := cas.GetToFile(context.Background(), addr, dest1)
	if err != nil || n != int64(len(payload)) {
		t.Fatalf("first GetToFile: n=%d err=%v", n, err)
	}
	if gets.Load() != 1 {
		t.Fatalf("remote gets = %d, want 1", gets.Load())
	}
	cachePath := filepath.Join(cacheDir, "sha256", addr.Hex()[:2], addr.Hex())
	cInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("cache file missing at %s: %v", cachePath, err)
	}
	if cInfo.Mode().Perm()&0o222 != 0 {
		t.Fatalf("cache file mode %o should be read-only (0444)", cInfo.Mode().Perm())
	}
	d1Info, err := os.Stat(dest1)
	if err != nil {
		t.Fatalf("stat dest1: %v", err)
	}
	if runtime.GOOS == "windows" {
		if os.SameFile(cInfo, d1Info) {
			t.Fatal("on Windows, CAS cache must copy (not hardlink) into workdir so 0444 inode is never shared")
		}
		if d1Info.Mode().Perm()&0o200 == 0 {
			t.Fatalf("on Windows, copied workdir input should be writable (0644), got %o", d1Info.Mode().Perm())
		}
	} else if !os.SameFile(cInfo, d1Info) {
		t.Fatal("on Unix, expected dest1 to hardlink cache file")
	}

	// 2. Second fetch hits local cache (remote GET stays 1).
	dest2 := filepath.Join(workDir, "d2", "blob")
	if _, err := cas.GetToFile(context.Background(), addr, dest2); err != nil {
		t.Fatalf("second GetToFile: %v", err)
	}
	if gets.Load() != 1 {
		t.Fatalf("second fetch should hit cache; remote gets = %d", gets.Load())
	}
	d2Info, err := os.Stat(dest2)
	if err != nil {
		t.Fatalf("stat dest2: %v", err)
	}
	if runtime.GOOS != "windows" && !os.SameFile(cInfo, d2Info) {
		t.Fatal("on Unix, expected dest2 to hardlink cache file")
	}

	// 3. Copy fallback on EXDEV / link error sets readable mode (0644, not 0600).
	origLink := linkFile
	linkFile = func(string, string) error { return syscall.EXDEV }
	defer func() { linkFile = origLink }()
	dest3 := filepath.Join(workDir, "d3", "blob")
	if _, err := cas.GetToFile(context.Background(), addr, dest3); err != nil {
		t.Fatalf("EXDEV fallback GetToFile: %v", err)
	}
	linkFile = origLink
	if gets.Load() != 1 {
		t.Fatalf("EXDEV fallback should still hit cache; remote gets = %d", gets.Load())
	}
	got3, err := os.ReadFile(dest3)
	if err != nil || string(got3) != string(payload) {
		t.Fatalf("EXDEV fallback bytes = %q (%v)", got3, err)
	}
	d3Info, _ := os.Stat(dest3)
	if os.SameFile(cInfo, d3Info) {
		t.Fatal("EXDEV fallback should have copied rather than hardlinked")
	}
	if d3Info.Mode().Perm()&0o444 != 0o444 {
		t.Fatalf("EXDEV fallback copy mode %o should be world-readable (0644)", d3Info.Mode().Perm())
	}

	// 4. Verify-on-read heals corrupted cache entry from remote CAS.
	if err := os.Chmod(cachePath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cachePath, []byte("corrupted-bytes"), 0o444); err != nil {
		t.Fatal(err)
	}
	dest4 := filepath.Join(workDir, "d4", "blob")
	if _, err := cas.GetToFile(context.Background(), addr, dest4); err != nil {
		t.Fatalf("healed GetToFile: %v", err)
	}
	if gets.Load() != 2 {
		t.Fatalf("corrupted cache must trigger re-fetch; remote gets = %d, want 2", gets.Load())
	}
	got4, err := os.ReadFile(dest4)
	if err != nil || string(got4) != string(payload) {
		t.Fatalf("healed bytes = %q (%v)", got4, err)
	}
}

func TestMountModelsZeroCopyHardlinkSymlinkAndContainment(t *testing.T) {
	modelsRoot := t.TempDir()
	hostFile := filepath.Join(modelsRoot, "whisper", "weights.bin")
	if err := os.MkdirAll(filepath.Dir(hostFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostFile, []byte("host-weights"), 0o644); err != nil {
		t.Fatal(err)
	}
	vadFile := filepath.Join(modelsRoot, "vad.onnx")
	if err := os.WriteFile(vadFile, []byte("vad-weights"), 0o644); err != nil {
		t.Fatal(err)
	}
	undeclFile := filepath.Join(modelsRoot, "secret", "undeclared.bin")
	if err := os.MkdirAll(filepath.Dir(undeclFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(undeclFile, []byte("hidden"), 0o644); err != nil {
		t.Fatal(err)
	}

	r := New(Config{ModelsRoot: modelsRoot}, nil, nil, nil)

	// 1. Same-FS mount uses zero-copy hardlinks, deduplicates overlapping entries,
	// and never exposes undeclared models.
	workDir := t.TempDir()
	mounted, err := r.mountModels(workDir, []string{"whisper/weights.bin", "whisper/weights.bin", "whisper", "vad.onnx"})
	if err != nil {
		t.Fatalf("same-FS mountModels: %v", err)
	}
	if mounted["whisper/weights.bin"] != "models/whisper/weights.bin" || mounted["whisper"] != "models/whisper" || mounted["vad.onnx"] != "models/vad.onnx" {
		t.Fatalf("unexpected mounted map: %+v", mounted)
	}
	hostInfo, err := os.Stat(hostFile)
	if err != nil {
		t.Fatal(err)
	}
	dstFile := filepath.Join(workDir, "models", "whisper", "weights.bin")
	dstInfo, err := os.Stat(dstFile)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(hostInfo, dstInfo) {
		t.Fatal("same-FS mountModels should hardlink (zero bytes copied) instead of copying")
	}
	if _, err := os.Stat(filepath.Join(workDir, "models", "secret", "undeclared.bin")); err == nil {
		t.Fatal("undeclared model leaked into workdir/models/")
	}

	// 2. Cross-FS mount (EXDEV / different filesystem) creates symlinks to validated
	// targets inside ModelsRoot in O(1) without copying bytes.
	origSameFS := sameFilesystemFunc
	origLink := linkFile
	origSymlink := symlinkFile
	defer func() {
		sameFilesystemFunc = origSameFS
		linkFile = origLink
		symlinkFile = origSymlink
	}()
	sameFilesystemFunc = func(string, string) bool { return false }
	linkFile = func(string, string) error { return syscall.EXDEV }

	var symlinks [][2]string
	symlinkFile = func(oldname, newname string) error {
		symlinks = append(symlinks, [2]string{oldname, newname})
		// Attempt real symlink; if OS lacks privilege (e.g. non-DevMode Windows),
		// simulate success by recording the call so we still verify zero-copy flow.
		if err := os.Symlink(oldname, newname); err != nil {
			if runtime.GOOS == "windows" {
				return nil
			}
			return err
		}
		return nil
	}

	rootReal, err := filepath.EvalSymlinks(modelsRoot)
	if err != nil {
		t.Fatal(err)
	}
	crossWork := t.TempDir()
	crossMounted, err := r.mountModels(crossWork, []string{"whisper", "vad.onnx"})
	if err != nil {
		t.Fatalf("cross-FS mountModels: %v", err)
	}
	if crossMounted["whisper"] != "models/whisper" || crossMounted["vad.onnx"] != "models/vad.onnx" {
		t.Fatalf("unexpected cross-FS mounted map: %+v", crossMounted)
	}
	if len(symlinks) != 2 {
		t.Fatalf("expected 2 symlink calls (dir + file), got %d: %+v", len(symlinks), symlinks)
	}
	wantDirTarget := filepath.Join(rootReal, "whisper")
	wantFileTarget := filepath.Join(rootReal, "vad.onnx")
	if symlinks[0][0] != wantDirTarget || symlinks[0][1] != filepath.Join(crossWork, "models", "whisper") {
		t.Fatalf("dir symlink = %+v, want target %s", symlinks[0], wantDirTarget)
	}
	if symlinks[1][0] != wantFileTarget || symlinks[1][1] != filepath.Join(crossWork, "models", "vad.onnx") {
		t.Fatalf("file symlink = %+v, want target %s", symlinks[1], wantFileTarget)
	}
	// If real symlinks were created on this OS, verify removeAllSafe removes the
	// workdir without touching or altering files in modelsRoot.
	if err := removeAllSafe(crossWork); err != nil {
		t.Fatalf("removeAllSafe(crossWork): %v", err)
	}
	if got, err := os.ReadFile(hostFile); err != nil || string(got) != "host-weights" {
		t.Fatalf("modelsRoot file altered after cleanup: %q (%v)", got, err)
	}

	// Restore hooks for containment tests.
	sameFilesystemFunc = origSameFS
	linkFile = origLink
	symlinkFile = origSymlink

	// 3. Traversal and invalid paths are rejected as modelBadInput.
	for _, bad := range []string{"../escape", ".", "whisper/..", "whisper//weights.bin", "/abs"} {
		_, err := r.mountModels(t.TempDir(), []string{bad})
		var badErr *modelBadInput
		if !errors.As(err, &badErr) {
			t.Errorf("model %q: got err %v, want *modelBadInput", bad, err)
		}
	}

	// 4. Symlink inside modelsRoot escaping outside modelsRoot is rejected.
	outsideFile := filepath.Join(t.TempDir(), "outside-secret.bin")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(modelsRoot, "escape_link")
	if err := os.Symlink(outsideFile, escapeLink); err == nil {
		_, err := r.mountModels(t.TempDir(), []string{"escape_link"})
		var badErr *modelBadInput
		if !errors.As(err, &badErr) {
			t.Fatalf("escaping symlink inside modelsRoot: got %v, want *modelBadInput", err)
		}
	}

	// 5. Verify removeAllSafe cleans up a tree containing 0444 read-only files cleanly.
	roDir := filepath.Join(t.TempDir(), "attempt-ro")
	if err := os.MkdirAll(filepath.Join(roDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	roFile := filepath.Join(roDir, "sub", "locked.bin")
	if err := os.WriteFile(roFile, []byte("ro"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := removeAllSafe(roDir); err != nil {
		t.Fatalf("removeAllSafe failed on 0444 file: %v", err)
	}
	if _, err := os.Stat(roDir); !os.IsNotExist(err) {
		t.Fatalf("roDir still exists after removeAllSafe: %v", err)
	}
}

func TestGetBytesStatusClassificationAndTelemetry(t *testing.T) {
	// 503 on GetBytes must classify as casUnreachable (transient), not casOther.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	cas := NewCAS(srv.URL, nil, nil)
	_, err := cas.GetBytes(context.Background(), artifact.ComputeAddress([]byte("x")))
	var ce *casError
	if !errors.As(err, &ce) || ce.kind != casUnreachable {
		t.Fatalf("GetBytes 503 err = %v, want casUnreachable", err)
	}

	// Host RAM reading returns a valid MiB figure on Windows and Linux.
	if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
		ram := readRAMFreeMB()
		if ram == nil || *ram < 0 || *ram > 4194304 {
			t.Fatalf("readRAMFreeMB() = %v, want in [0, 4194304]", ram)
		}
	}

	// refreshGPU folds VRAMReclaimableMB into usable vramFreeMB and stores it.
	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"ready": true, "op": "echo", "op_version": 1,
			"gpu": "RTX 4090", "vram_free_mb": 10000, "vram_reclaimable_mb": 4000,
		})
	}))
	defer healthSrv.Close()
	r := New(Config{
		RunnerID: "rt", Node: "n1", Lanes: []string{"embed"},
		ComputeAddr: strings.TrimPrefix(healthSrv.URL, "http://"),
	}, nil, nil, nil)
	r.refreshGPU(context.Background())
	st, _ := r.currentStatus()
	if st.VRAMFreeMB == nil || *st.VRAMFreeMB != 14000 {
		t.Fatalf("status VRAMFreeMB = %v, want 14000 (10000 free + 4000 reclaimable)", st.VRAMFreeMB)
	}
	if r.vramReclaimableMB == nil || *r.vramReclaimableMB != 4000 {
		t.Fatalf("vramReclaimableMB = %v, want 4000", r.vramReclaimableMB)
	}
}

func clearReadOnlyTree(root string) {
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			_ = os.Chmod(p, 0o644)
		}
		return nil
	})
}
