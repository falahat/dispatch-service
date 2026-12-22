// Package runner is the shared worker client: it leases jobs from the
// dispatcher, moves bytes through the CAS, drives a compute container over the
// invoke protocol, and reports terminal verbs. It holds a credential but no
// domain logic — any compute image, any language, behind the invoke contract.
package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/falahat/dispatch-service/internal/artifact"
)

// Signer adds auth (Biscuit + PoP) to a CAS HTTP request. In direct/trusted
// mode it is nil; in production the PEP-facing signer attaches per-request
// credentials. Kept an interface so the runner is testable without the PEP.
type Signer interface {
	SignCAS(req *http.Request, method, casPath string) error
}

// CAS is an HTTP client for the byte plane, as exposed by the PEP (CAS.md).
// Trust lives in the address, never the store: every read is verified.
type CAS struct {
	baseURL  string
	hc       *http.Client
	signer   Signer
	cacheDir string
}

// SetCacheDir configures a persistent runner-local CAS cache directory. Blobs
// are stored at <dir>/sha256/<hex[:2]>/<hex> with mode 0444, verified on every
// read, and materialized into workdirs via hardlink with copy fallback.
func (c *CAS) SetCacheDir(dir string) {
	c.cacheDir = dir
}

// linkFile is os.Link; overridden in tests to exercise EXDEV copy fallback.
var linkFile = os.Link

func (c *CAS) cachePath(a artifact.Address) string {
	h := a.Hex()
	return filepath.Join(c.cacheDir, "sha256", h[:2], h)
}

func removeReadOnly(path string) {
	_ = os.Chmod(path, 0o644)
	_ = os.Remove(path)
}

// removeAllSafe removes path and its subtree, clearing read-only bits on any
// files or directories if an initial os.RemoveAll fails (e.g. 0444 model or
// input files on Windows NTFS).
func removeAllSafe(path string) error {
	if err := os.RemoveAll(path); err == nil {
		return nil
	}
	_ = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil // never follow symlinks when clearing permissions
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o755)
		} else {
			_ = os.Chmod(p, 0o644)
		}
		return nil
	})
	return os.RemoveAll(path)
}

// linkOrCopyFile materializes src at dst using a hard link on Unix when
// possible, falling back to an atomic 0644 copy on EXDEV or any link error.
// On Windows, always copies at 0644 so workdir files never share an NTFS
// FILE_ATTRIBUTE_READONLY inode with the 0444 CAS cache.
func linkOrCopyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := linkFile(src, dst); err == nil {
			return nil
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".copy-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer removeReadOnly(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return err
	}
	return os.Rename(tmpName, dst)
}

// verifyCachedFile reads cachePath, verifies its SHA-256 against a, and
// returns (size, true, nil) on a valid hit. A corrupted cache entry is deleted
// and reported as a miss (0, false, nil). If a valid entry exceeds limit, a
// casIntegrity error is returned.
func verifyCachedFile(cachePath string, a artifact.Address, limit int64) (int64, bool, error) {
	f, err := os.Open(cachePath)
	if err != nil {
		return 0, false, nil
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		removeReadOnly(cachePath)
		return 0, false, nil
	}
	h := sha256.New()
	var input io.Reader = f
	if limit > 0 {
		input = io.LimitReader(f, limit+1)
	}
	n, readErr := io.Copy(h, input)
	f.Close()
	if readErr != nil {
		removeReadOnly(cachePath)
		return 0, false, nil
	}
	if limit > 0 && n > limit {
		return 0, false, &casError{casIntegrity, fmt.Errorf("blob exceeds download limit")}
	}
	got := artifact.Address("sha256:" + hex.EncodeToString(h.Sum(nil)))
	if got != a {
		removeReadOnly(cachePath)
		return 0, false, nil
	}
	return n, true, nil
}

// publishToCache atomically moves a verified temp file into cachePath at 0444.
// If another worker populated cachePath concurrently, verifies the existing
// entry and discards the temp file.
func publishToCache(tmpPath, cachePath string, a artifact.Address) error {
	_ = os.Chmod(tmpPath, 0o444)
	if err := os.Rename(tmpPath, cachePath); err == nil {
		return nil
	} else {
		if _, ok, verr := verifyCachedFile(cachePath, a, 0); verr == nil && ok {
			removeReadOnly(tmpPath)
			return nil
		}
		return err
	}
}

// casAnswerTimeout bounds how long the CAS may take to start answering a request,
// counted from when the request, body included, has been sent; the response body
// may then take as long as it needs. A CAS that never answers fails the transfer as
// unreachable, so its job is released and goes back to the queue instead of holding
// the runner while its heartbeats renew the lease.
const casAnswerTimeout = 30 * time.Second

// NewCAS builds a CAS client against baseURL (e.g. http://pep:8080). signer may
// be nil for direct/trusted deployments, and hc nil for a client bounded by
// casAnswerTimeout.
func NewCAS(baseURL string, hc *http.Client, signer Signer) *CAS {
	if hc == nil {
		hc = answerBoundClient(casAnswerTimeout)
	}
	return &CAS{baseURL: strings.TrimRight(baseURL, "/"), hc: hc, signer: signer}
}

// answerBoundClient fails a request whose response has not begun within timeout.
func answerBoundClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = timeout
	return &http.Client{Transport: transport}
}

func (c *CAS) blobPath(a artifact.Address) string {
	return "/blobs/sha256/" + a.Hex()
}

func (c *CAS) newReq(ctx context.Context, method string, a artifact.Address, body io.Reader) (*http.Request, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	path := c.blobPath(a)
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	if c.signer != nil {
		if err := c.signer.SignCAS(req, method, path); err != nil {
			return nil, err
		}
	}
	return req, nil
}

// casError distinguishes CAS failure modes so the loop can map them to the right
// runner verb (release{cas_unreachable|cas_miss|integrity}).
type casError struct {
	kind casErrKind
	err  error
}

type casErrKind int

const (
	casUnreachable casErrKind = iota
	casMiss
	casIntegrity
	casOther
)

func (e *casError) Error() string { return fmt.Sprintf("cas(%d): %v", e.kind, e.err) }

// casKindForStatus classifies a non-200, non-404 CAS response.
//
// Everything that was not 404 used to fall to casOther, which the loop maps to
// release(cas_unreachable). That was survivable only because the dispatcher now
// treats cas_unreachable as transient — but the statuses still deserve to be told
// apart: 429 and 503 are explicitly "come back later" from a healthy service, and
// 5xx is a server fault, so all of them are the plane being busy or broken rather
// than anything about this job. A persistent 403 is deliberately NOT laundered into
// a retriable class here: that is a genuine authorization denial, and retrying it
// only burns the fleet. The honest fix for a timing-out authorizer is for the PEP to
// answer 503 (unavailable) instead of 403 (denied), not for the runner to guess.
func casKindForStatus(status int) casErrKind {
	switch {
	case status == http.StatusTooManyRequests, status == http.StatusServiceUnavailable:
		return casUnreachable
	case status >= 500:
		return casUnreachable
	default:
		return casOther
	}
}

// GetToFile streams a blob to destPath, hashing en route, and verifies the
// result against the requested address. A mismatch is an integrity failure.
func (c *CAS) GetToFile(ctx context.Context, a artifact.Address, destPath string) (int64, error) {
	return c.GetToFileBounded(ctx, a, destPath, 0)
}

// GetToFileBounded publishes only a complete, verified blob. Zero permits any size.
func (c *CAS) GetToFileBounded(ctx context.Context, a artifact.Address, destPath string, limit int64) (int64, error) {
	if err := a.Validate(); err != nil {
		return 0, &casError{casOther, err}
	}
	if c.cacheDir != "" {
		cp := c.cachePath(a)
		if n, hit, err := verifyCachedFile(cp, a, limit); err != nil {
			return 0, err
		} else if hit {
			if err := linkOrCopyFile(cp, destPath); err != nil {
				return 0, &casError{casOther, err}
			}
			return n, nil
		}
	}
	req, err := c.newReq(ctx, http.MethodGet, a, nil)
	if err != nil {
		return 0, &casError{casOther, err}
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, &casError{casUnreachable, err}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return 0, &casError{casMiss, fmt.Errorf("blob %s not found", a)}
	}
	if resp.StatusCode != http.StatusOK {
		return 0, &casError{casKindForStatus(resp.StatusCode), fmt.Errorf("GET %s: status %d", a, resp.StatusCode)}
	}

	tmpDir := filepath.Dir(destPath)
	cachePath := ""
	if c.cacheDir != "" {
		cachePath = c.cachePath(a)
		tmpDir = filepath.Dir(cachePath)
	}
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return 0, &casError{casOther, err}
	}
	f, err := os.CreateTemp(tmpDir, ".blob-*")
	if err != nil {
		return 0, &casError{casOther, err}
	}
	tmpName := f.Name()
	defer removeReadOnly(tmpName)
	var input io.Reader = resp.Body
	if limit > 0 {
		input = io.LimitReader(input, limit+1)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), input)
	closeErr := f.Close()
	if err != nil {
		return 0, &casError{casUnreachable, fmt.Errorf("stream %s: %w", a, err)}
	}
	if closeErr != nil {
		return 0, &casError{casOther, closeErr}
	}
	if limit > 0 && n > limit {
		return 0, &casError{casIntegrity, fmt.Errorf("blob exceeds download limit")}
	}
	got := artifact.Address("sha256:" + hex.EncodeToString(h.Sum(nil)))
	if got != a {
		return 0, &casError{casIntegrity, fmt.Errorf("integrity: got %s want %s", got, a)}
	}
	if cachePath != "" {
		if err := publishToCache(tmpName, cachePath, a); err == nil {
			if err := linkOrCopyFile(cachePath, destPath); err != nil {
				return 0, &casError{casOther, err}
			}
			return n, nil
		}
		// Cache publish failed; fall back to materializing tmpName directly.
		_ = os.Chmod(tmpName, 0o644)
		if err := linkOrCopyFile(tmpName, destPath); err != nil {
			return 0, &casError{casOther, err}
		}
		return n, nil
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return 0, &casError{casOther, err}
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		return 0, &casError{casOther, err}
	}
	return n, nil
}

// GetBytes fetches a small blob (e.g. an invocation or manifest) and verifies it.
func (c *CAS) GetBytes(ctx context.Context, a artifact.Address) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, &casError{casOther, err}
	}
	if c.cacheDir != "" {
		cp := c.cachePath(a)
		if f, err := os.Open(cp); err == nil {
			fi, serr := f.Stat()
			if serr != nil || !fi.Mode().IsRegular() {
				f.Close()
				removeReadOnly(cp)
			} else {
				b, rerr := io.ReadAll(f)
				f.Close()
				if rerr == nil && a.Matches(b) {
					return b, nil
				}
				removeReadOnly(cp)
			}
		}
	}
	req, err := c.newReq(ctx, http.MethodGet, a, nil)
	if err != nil {
		return nil, &casError{casOther, err}
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, &casError{casUnreachable, err}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, &casError{casMiss, fmt.Errorf("blob %s not found", a)}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &casError{casKindForStatus(resp.StatusCode), fmt.Errorf("GET %s: status %d", a, resp.StatusCode)}
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, &casError{casUnreachable, err}
	}
	if !a.Matches(b) {
		return nil, &casError{casIntegrity, fmt.Errorf("integrity: bytes do not match %s", a)}
	}
	if c.cacheDir != "" {
		cp := c.cachePath(a)
		if err := os.MkdirAll(filepath.Dir(cp), 0o755); err == nil {
			if f, err := os.CreateTemp(filepath.Dir(cp), ".blob-*"); err == nil {
				tmpName := f.Name()
				_, werr := f.Write(b)
				cerr := f.Close()
				if werr == nil && cerr == nil {
					if err := publishToCache(tmpName, cp, a); err != nil {
						removeReadOnly(tmpName)
					}
				} else {
					removeReadOnly(tmpName)
				}
			}
		}
	}
	return b, nil
}

// Head reports whether a blob exists and its size.
func (c *CAS) Head(ctx context.Context, a artifact.Address) (bool, int64, error) {
	req, err := c.newReq(ctx, http.MethodHead, a, nil)
	if err != nil {
		return false, 0, err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return false, 0, &casError{casUnreachable, err}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, 0, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, 0, &casError{casOther, fmt.Errorf("HEAD %s: status %d", a, resp.StatusCode)}
	}
	size, _ := strconv.ParseInt(resp.Header.Get("Content-Length"), 10, 64)
	return true, size, nil
}

// PutFile uploads a file, addressed by its content hash (idempotent: an existing
// address is a no-op). Returns the address and size.
func (c *CAS) PutFile(ctx context.Context, path string) (artifact.Address, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	addr, err := c.PutOpenFile(ctx, f, fi.Size())
	return addr, fi.Size(), err
}

// PutOpenFile uploads the first size bytes of an open file. It reads the open
// file, never a path, so the bytes sent are the bytes of the file the caller
// vetted; a file changed between hashing and sending is refused by the store.
func (c *CAS) PutOpenFile(ctx context.Context, f *os.File, size int64) (artifact.Address, error) {
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, size)); err != nil {
		return "", err
	}
	addr := artifact.Address("sha256:" + hex.EncodeToString(h.Sum(nil)))
	// Idempotent: skip the upload if the store already holds these exact bytes.
	if exists, _, err := c.Head(ctx, addr); err == nil && exists {
		return addr, nil
	}
	req, err := c.newReq(ctx, http.MethodPut, addr, io.NewSectionReader(f, 0, size))
	if err != nil {
		return "", err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", &casError{casUnreachable, err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return "", &casError{casOther, fmt.Errorf("PUT %s: status %d", addr, resp.StatusCode)}
	}
	return addr, nil
}

// PutBytes uploads a byte slice, addressed by content hash.
func (c *CAS) PutBytes(ctx context.Context, b []byte) (artifact.Address, error) {
	addr := artifact.ComputeAddress(b)
	if exists, _, err := c.Head(ctx, addr); err == nil && exists {
		return addr, nil
	}
	req, err := c.newReq(ctx, http.MethodPut, addr, strings.NewReader(string(b)))
	if err != nil {
		return "", err
	}
	req.ContentLength = int64(len(b))
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", &casError{casUnreachable, err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return "", &casError{casOther, fmt.Errorf("PUT %s: status %d", addr, resp.StatusCode)}
	}
	return addr, nil
}

// LayoutInputs materializes an invocation's inputs under workdir/inputs/, one
// file per blob and an expanded tree per manifest, verifying every blob and
// re-checking every path against the traversal guard. Every path is checked
// before any blob is fetched; blobs then arrive inputFetches at a time.
func (c *CAS) LayoutInputs(ctx context.Context, workdir string, inv *artifact.Invocation) error {
	inputsRoot := filepath.Join(workdir, "inputs")
	type fetch struct {
		address artifact.Address
		dest    string
	}
	var fetches []fetch
	for name, in := range inv.Inputs {
		switch in.Kind {
		case artifact.KindBlob:
			dest := filepath.Join(inputsRoot, name)
			if in.Filename != "" {
				if err := artifact.ValidateFilename(in.Filename); err != nil {
					return &casError{casIntegrity, err}
				}
				dest = filepath.Join(inputsRoot, name, in.Filename)
				if !within(inputsRoot, dest) {
					return &casError{casIntegrity, fmt.Errorf("input filename escapes inputs dir: %q", in.Filename)}
				}
			}
			fetches = append(fetches, fetch{in.Address, dest})
		case artifact.KindManifest:
			mb, err := c.GetBytes(ctx, in.Address)
			if err != nil {
				return err
			}
			var m artifact.Manifest
			if err := json.Unmarshal(mb, &m); err != nil {
				return &casError{casIntegrity, fmt.Errorf("manifest %s: %w", in.Address, err)}
			}
			if err := m.Validate(); err != nil {
				return &casError{casIntegrity, err}
			}
			base := filepath.Join(inputsRoot, name)
			for _, e := range m.Entries {
				// Re-check the traversal guard (schema is not trusted alone) and
				// confirm the joined path stays under the input's directory.
				if err := artifact.ValidateRelPath(e.Path); err != nil {
					return &casError{casIntegrity, err}
				}
				dest := filepath.Join(base, filepath.FromSlash(e.Path))
				if !within(base, dest) {
					return &casError{casIntegrity, fmt.Errorf("manifest path escapes input dir: %q", e.Path)}
				}
				fetches = append(fetches, fetch{e.Address, dest})
			}
		case artifact.KindLocal:
			// Read in place where it lies (local.go); nothing to fetch.
		default:
			return fmt.Errorf("input %q: unknown kind %q", name, in.Kind)
		}
	}
	gets, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		workers sync.WaitGroup
		failed  sync.Once
		first   error
	)
	next := make(chan fetch)
	for range inputFetches {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for f := range next {
				if _, err := c.GetToFile(gets, f.address, f.dest); err != nil {
					failed.Do(func() { first = err; cancel() })
				}
			}
		}()
	}
feed:
	for _, f := range fetches {
		select {
		case next <- f:
		case <-gets.Done():
			break feed
		}
	}
	close(next)
	workers.Wait()
	if first != nil {
		return first
	}
	return ctx.Err()
}

// within reports whether path is inside base (defense in depth on top of the
// relative-path guard).
func within(base, path string) bool {
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
