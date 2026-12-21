package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/falahat/dispatch-service/internal/wire"
)

// InvokeClient speaks the invoke protocol (INVOKE.md) to a compute container
// over HTTP/1.1, on either a host:port or a unix socket (INVOKE_ADDR).
type InvokeClient struct {
	baseURL string
	hc      *http.Client
}

// NewInvokeClient builds a client for INVOKE_ADDR. A value containing a slash or
// a "unix:" prefix is a unix socket path; otherwise it is host:port.
//
// Keep-alive is DISABLED: every invoke (and healthz) uses a fresh connection. The
// compute server is single-flight, so if an invoke is ever cancelled (an abandon)
// or rejected (409) mid-body, its connection can be left byte-misaligned; reusing
// a pooled connection in that state makes the NEXT invoke read a stale body as its
// request line (501/400), which cascades into failing the whole queue. A fresh
// connection per request makes any such fault self-contained.
func NewInvokeClient(addr string) *InvokeClient {
	if strings.HasPrefix(addr, "unix:") || strings.HasPrefix(addr, "/") || strings.HasPrefix(addr, `\`) {
		sock := strings.TrimPrefix(addr, "unix:")
		tr := &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
		}
		return &InvokeClient{baseURL: "http://unix", hc: &http.Client{Transport: tr}}
	}
	return &InvokeClient{baseURL: "http://" + addr, hc: &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}}
}

// Health is the /healthz response. GPU + VRAMFreeMB are the compute host's live
// GPU telemetry (the runner container has none, so the compute is the fleet's only
// VRAM/GPU truth); both are absent on a CPU compute.
type Health struct {
	Ready             bool   `json:"ready"`
	Op                string `json:"op"`
	OpVersion         int    `json:"op_version"`
	GPU               string `json:"gpu,omitempty"`
	VRAMFreeMB        *int   `json:"vram_free_mb,omitempty"`
	VRAMReclaimableMB *int   `json:"vram_reclaimable_mb,omitempty"`
}

// Healthz probes readiness.
func (c *InvokeClient) Healthz(ctx context.Context) (Health, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/healthz", nil)
	resp, err := c.hc.Do(req)
	if err != nil {
		return Health{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Health{}, fmt.Errorf("healthz status %d", resp.StatusCode)
	}
	var h Health
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		return Health{}, err
	}
	return h, nil
}

// InvokeRequest is the POST /invoke body.
type InvokeRequest struct {
	JobID      string            `json:"job_id"`
	Invocation json.RawMessage   `json:"invocation"`
	Workdir    string            `json:"workdir"`
	Inputs     map[string]string `json:"inputs"`
	OutputsDir string            `json:"outputs_dir"`
	DeadlineTS int64             `json:"deadline_ts"`
	Hints      *wire.GrantHints  `json:"hints,omitempty"`
	Models     map[string]string `json:"models,omitempty"`
	Dirty      bool              `json:"dirty,omitempty"`
	// Roots are the runner's installed roots, name -> folder, where a compute
	// writes a local output in place and names it as {root, path}.
	Roots map[string]string `json:"roots,omitempty"`
	// GPU is the grant's GPU; the command executor passes it on in the environment.
	GPU *wire.GrantGPU `json:"-"`
}

// InvokeResult is a successful /invoke response.
type InvokeResult struct {
	Outputs map[string]NamedOutput `json:"outputs"`
	Metrics map[string]int64       `json:"metrics"`
	Meta    json.RawMessage        `json:"meta,omitempty"`
}

// InvokeFailure classifies a compute failure (maps to fail{error_class}).
type InvokeFailure struct {
	ErrClass string `json:"error_class"`
	Message  string `json:"message"`
}

func (f *InvokeFailure) Error() string { return f.ErrClass + ": " + f.Message }

// ErrBusy indicates the compute rejected a concurrent invoke (409).
type ErrBusy struct{}

func (ErrBusy) Error() string { return "compute busy (409)" }

// Invoke runs one computation. A non-nil *InvokeFailure means the compute
// reported a classified failure. A *url.Error means the connection failed before
// the whole answer arrived; any other error is an answer that breaks the protocol.
func (c *InvokeClient) Invoke(ctx context.Context, req InvokeRequest) (*InvokeResult, *InvokeFailure, error) {
	body, _ := json.Marshal(req)
	hreq, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/invoke", bytes.NewReader(body))
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(hreq)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		return nil, nil, ErrBusy{}
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		// An answer cut short is as lost as none: the compute died mid-answer.
		return nil, nil, &url.Error{Op: "read", URL: hreq.URL.String(), Err: err}
	}
	switch resp.StatusCode {
	case http.StatusOK:
		var out struct {
			Outputs map[string]NamedOutput     `json:"outputs"`
			Metrics map[string]json.RawMessage `json:"metrics"`
			Meta    json.RawMessage            `json:"meta,omitempty"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, nil, fmt.Errorf("invoke: bad 200 body: %w", err)
		}
		res := &InvokeResult{Outputs: out.Outputs, Metrics: map[string]int64{}}
		if trimmed := bytes.TrimSpace(out.Meta); len(trimmed) > 0 && string(trimmed) != "null" {
			res.Meta = trimmed
		}
		for k, v := range out.Metrics {
			if n, err := strconv.ParseInt(strings.TrimSpace(string(v)), 10, 64); err == nil {
				res.Metrics[k] = n
			}
			// Non-integer metrics are dropped (integer-only rule); not fatal.
		}
		return res, nil, nil
	case http.StatusInternalServerError:
		var f InvokeFailure
		if err := json.Unmarshal(raw, &f); err != nil || f.ErrClass == "" {
			return nil, &InvokeFailure{ErrClass: "unknown", Message: string(raw)}, nil
		}
		return nil, &f, nil
	default:
		return nil, nil, fmt.Errorf("invoke: unexpected status %d: %s", resp.StatusCode, string(raw))
	}
}

// WaitReady admits work only after warmup; the owner controls cancellation.
func (c *InvokeClient) WaitReady(ctx context.Context) (Health, error) {
	for {
		h, err := c.Healthz(ctx)
		if err == nil && h.Ready {
			return h, nil
		}
		select {
		case <-ctx.Done():
			return Health{}, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}
