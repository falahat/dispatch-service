package runner

import (
	"context"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/falahat/dispatch-service/internal/wire"
)

// Config configures a runner instance. In the container-pair model the runner
// and its compute container share the WorkRoot volume and the compute serves on
// ComputeAddr (INVOKE_ADDR).
type Config struct {
	RunnerID        string   // public-key fingerprint (identity)
	Node            string   // human node name
	Version         string   // runner version string
	DispatcherAddr  string   // runner surface (PEP in prod, dispatcher directly in tests)
	CASBaseURL      string   // PEP CAS surface base URL
	ComputeAddr     string   // paired compute container INVOKE_ADDR
	WorkRoot        string   // shared workdir volume root
	Lanes           []string // lanes this runner serves
	Capacity        int      // concurrent slots (this build serves them sequentially per conn)
	LeaseWaitS      int      // long-poll wait
	IdleExitS       int      // exit cleanly after this many idle seconds with no jobs leased (0 = run forever)
	MaxJobDurationS int      // max wall-clock for one job's compute (backstop; 0 = default). NOT the lease TTL.
	NoDeadline      bool     // Explicitly permit unbounded execution; cancellation still applies.
	Command         []string // Trusted local executor; absent selects the HTTP compute contract.
	GPU             string   // optional GPU descriptor for the fleet view
	GPUs            string   // GPUs this runner offers: "all" or host indexes; "" offers none
	GPULock         string   // the machine's GPU lock file, shared with other schedulers (Linux, macOS)
	GPUQueued       bool     // the command waits in the machine's own GPU queue before it uses its GPU
	MPSPipe         string   // the machine's MPS pipe directory, for jobs in mps mode
	NvidiaSMI       string   // the GPU reading program, called with nvidia-smi's arguments; "" is nvidia-smi

	Roots       map[string]string // installed local roots: name -> absolute folder (D10)
	CASCacheDir string            // optional runner-local persistent CAS cache directory
	ModelsRoot  string            // optional root directory holding pre-staged models
}

// Runner is the worker client aggregate.
type Runner struct {
	cfg     Config
	cas     *CAS
	invoke  executor
	log     *slog.Logger
	wrapper FrameWrapper // nil in direct mode

	mu                sync.Mutex
	progressMu        sync.Mutex
	current           *liveJob
	draining          bool
	leaseAfter        int64  // ms; do not lease before this (throttle)
	gpu               string // live GPU descriptor (compute-reported; seeded from cfg.GPU)
	vramFreeMB        *int   // live usable free VRAM (MB), including reclaimable warm-model VRAM
	vramReclaimableMB *int   // compute-reported reclaimable VRAM (MB) from idle warm models
	offered           []wire.GPUReading
	gpuWarned         time.Time
}

type liveJob struct {
	leaseID   string
	jobID     string
	workdir   string
	cancel    context.CancelFunc
	abandoned bool
	logBase   int64          // the job's log end at the grant, where this attempt's invoke.log starts (D16)
	logOffset int64          // the job's log end the dispatcher has acknowledged
	logSent   *wire.LogChunk // shipped and not yet acknowledged; resent exactly until it is
}

func (r *Runner) jobWorkdir(jobID string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != nil && r.current.jobID == jobID && r.current.workdir != "" {
		return r.current.workdir
	}
	return filepath.Join(r.cfg.WorkRoot, jobID)
}

// markAbandoned cancels the in-flight job if it matches jobID and records that
// it was abandoned (so processJob stays silent instead of reporting a failure).
func (r *Runner) markAbandoned(jobID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != nil && r.current.jobID == jobID {
		r.current.abandoned = true
		r.current.cancel()
	}
}

func (r *Runner) setDraining() {
	r.mu.Lock()
	r.draining = true
	r.mu.Unlock()
}

func (r *Runner) setLeaseAfter(ts int64) {
	r.mu.Lock()
	if ts > r.leaseAfter {
		r.leaseAfter = ts
	}
	r.mu.Unlock()
}

// currentStatus builds the heartbeat status and the current lease id (empty if
// idle). GPU + free VRAM are the last values refreshGPU read from the paired
// compute (seeded from cfg.GPU until the first probe).
func (r *Runner) currentStatus() (wire.HeartbeatStatus, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := wire.HeartbeatStatus{
		Node: r.cfg.Node, Lanes: r.cfg.Lanes, Capacity: r.cfg.Capacity,
		GPU: r.gpu, VRAMFreeMB: r.vramFreeMB,
	}
	lease := ""
	if r.current != nil {
		st.CurrentJobID = r.current.jobID
		lease = r.current.leaseID
	}
	return st, lease
}

// applyHealth folds a compute /healthz reading into the runner's live GPU telemetry.
func (r *Runner) applyHealth(h Health) {
	r.mu.Lock()
	if h.GPU != "" {
		r.gpu = h.GPU
	}
	r.vramReclaimableMB = h.VRAMReclaimableMB
	if h.VRAMFreeMB != nil {
		free := *h.VRAMFreeMB
		if h.VRAMReclaimableMB != nil && *h.VRAMReclaimableMB > 0 {
			free += *h.VRAMReclaimableMB
		}
		r.vramFreeMB = &free
	}
	r.mu.Unlock()
}

// refreshGPU folds the paired compute's live GPU descriptor + free VRAM into the
// heartbeat status. The runner container has NO GPU — its compute pair does — so the
// compute's /healthz is the fleet's only VRAM/GPU truth. Best-effort: a probe failure
// keeps the last-known values, so a transient blip never flickers the fleet row to CPU.
func (r *Runner) refreshGPU(ctx context.Context) {
	h, err := r.invoke.Healthz(ctx)
	if err != nil {
		return
	}
	r.applyHealth(h)
}

// New builds a runner. wrapper may be nil (direct/trusted mode); signer may be
// nil (CAS without auth).
func New(cfg Config, signer Signer, wrapper FrameWrapper, log *slog.Logger) *Runner {
	if log == nil {
		log = slog.Default()
	}
	if cfg.LeaseWaitS <= 0 {
		cfg.LeaseWaitS = 30
	}
	if cfg.Capacity <= 0 {
		cfg.Capacity = 1
	}
	if cfg.MaxJobDurationS <= 0 {
		cfg.MaxJobDurationS = 7200 // 2h backstop; real cancellation is the heartbeat abandon
	}
	var invoke executor = NewInvokeClient(cfg.ComputeAddr)
	if len(cfg.Command) != 0 {
		invoke = &commandExecutor{args: cfg.Command, id: cfg.RunnerID, node: cfg.Node, gpus: cfg.GPUs != "", mpsPipe: cfg.MPSPipe}
	}
	cas := NewCAS(cfg.CASBaseURL, nil, signer)
	if cfg.CASCacheDir != "" {
		cas.SetCacheDir(cfg.CASCacheDir)
	}
	return &Runner{
		cfg:     cfg,
		cas:     cas,
		invoke:  invoke,
		log:     log,
		wrapper: wrapper,
		gpu:     cfg.GPU, // compute-reported GPU overrides this on the first heartbeat
	}
}

func (r *Runner) ident() wire.RunnerIdent {
	return wire.RunnerIdent{
		ID: r.cfg.RunnerID, Version: r.cfg.Version, Node: r.cfg.Node,
		Lanes: r.cfg.Lanes, Capacity: r.cfg.Capacity,
	}
}

func (r *Runner) setCurrent(j *liveJob) {
	r.progressMu.Lock()
	defer r.progressMu.Unlock()
	r.mu.Lock()
	r.current = j
	r.mu.Unlock()
}

func (r *Runner) clearCurrent() {
	r.progressMu.Lock()
	defer r.progressMu.Unlock()
	r.mu.Lock()
	r.current = nil
	r.mu.Unlock()
}

func (r *Runner) isDraining() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.draining
}
