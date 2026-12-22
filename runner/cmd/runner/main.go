// Command runner is the shared worker client. `runner run` joins the fleet and
// drives its paired compute container; `runner check <image>` validates any
// compute image against the invoke contract locally.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/falahat/dispatch-service/internal/artifact"
	"github.com/falahat/dispatch-service/runner"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "run":
		runCmd(os.Args[2:], log)
	case "cas":
		casCmd(os.Args[2:])
	case "check":
		checkCmd(os.Args[2:], log)
	case "keygen":
		keygenCmd(os.Args[2:])
	case "seal":
		sealCmd(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: runner run [flags] | runner check <image> [--fixture dir] | runner keygen --out <file> | runner seal --cred <file> --biscuit-file <file|->")
	os.Exit(2)
}

// keygenCmd mints a fresh Ed25519 keypair, writes {pubkey_hex, seed_b64} to the
// --out file at 0600, and prints ONLY the public key. The private seed never
// touches stdout — enroll the printed pubkey with the signer, then `runner seal`
// folds the Biscuit into that same file.
func keygenCmd(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "write the {pubkey_hex, seed_b64} keypair here at 0600 (REQUIRED; the seed goes ONLY here)")
	_ = fs.Parse(args)
	if *out == "" {
		fmt.Fprintln(os.Stderr, "usage: runner keygen --out <keypair.json>  (the private seed is written ONLY to this 0600 file, never stdout)")
		os.Exit(2)
	}
	pub, err := runner.WriteKeypair(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "keygen:", err)
		os.Exit(1)
	}
	fmt.Println(pub) // ONLY the public key on stdout
	fmt.Fprintf(os.Stderr, "next: signer enroll --pubkey %s --rights ... --lanes ...  |  runner seal --cred %s --biscuit-file -\n", pub, *out)
}

// sealCmd folds a minted Biscuit (from --biscuit-file, or "-" for stdin) into the
// keypair file from `keygen --out`, producing a complete credential at 0600.
func sealCmd(args []string) {
	fs := flag.NewFlagSet("seal", flag.ExitOnError)
	cred := fs.String("cred", "", "the keypair file from `keygen --out` (sealed in place; REQUIRED)")
	biscuitFile := fs.String("biscuit-file", "", "file with the minted Biscuit, or - for stdin (REQUIRED)")
	_ = fs.Parse(args)
	if *cred == "" || *biscuitFile == "" {
		fmt.Fprintln(os.Stderr, "usage: runner seal --cred <keypair.json> --biscuit-file <biscuit.txt|->")
		os.Exit(2)
	}
	var biscuit []byte
	var err error
	if *biscuitFile == "-" {
		biscuit, err = io.ReadAll(os.Stdin)
	} else {
		biscuit, err = os.ReadFile(*biscuitFile)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "seal:", err)
		os.Exit(1)
	}
	if err := runner.SealCredential(*cred, string(biscuit)); err != nil {
		fmt.Fprintln(os.Stderr, "seal:", err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "seal: wrote credential "+*cred)
}

func runCmd(args []string, log *slog.Logger) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var cfg runner.Config
	fs.StringVar(&cfg.RunnerID, "id", env("RUNNER_ID", ""), "runner id (public-key fingerprint)")
	fs.StringVar(&cfg.Node, "node", env("RUNNER_NODE", hostname()), "node name")
	fs.StringVar(&cfg.Version, "version", env("RUNNER_VERSION", "runner/0.1.0"), "runner version")
	fs.StringVar(&cfg.DispatcherAddr, "dispatcher", env("DISPATCHER_ADDR", "127.0.0.1:7700"), "dispatcher runner-surface addr")
	fs.StringVar(&cfg.CASBaseURL, "cas", env("CAS_URL", "http://127.0.0.1:8080"), "CAS base URL")
	fs.StringVar(&cfg.ComputeAddr, "compute", env("INVOKE_ADDR", "127.0.0.1:8081"), "paired compute INVOKE_ADDR")
	fs.StringVar(&cfg.WorkRoot, "work", env("WORK_ROOT", "/work"), "shared workdir root")
	fs.StringVar(&cfg.CASCacheDir, "cas-cache-dir", env("CAS_CACHE_DIR", ""), "persistent runner-local CAS cache directory")
	fs.StringVar(&cfg.ModelsRoot, "models-root", env("MODELS_ROOT", ""), "root directory containing pre-staged model files")
	lanes := fs.String("lanes", env("LANES", ""), "comma-separated lanes")
	fs.IntVar(&cfg.Capacity, "capacity", 1, "concurrent capacity")
	fs.IntVar(&cfg.LeaseWaitS, "wait", 30, "lease long-poll seconds")
	fs.IntVar(&cfg.IdleExitS, "idle-exit-s", envInt("IDLE_EXIT_S", 0), "exit cleanly after this many idle seconds with no jobs leased (0 = run forever)")
	fs.IntVar(&cfg.MaxJobDurationS, "max-job-seconds", envInt("MAX_JOB_SECONDS", 0),
		"max wall-clock seconds per job (0 => default 2h; a backstop, NOT the lease TTL)")
	fs.BoolVar(&cfg.NoDeadline, "no-deadline", false, "run until completion or explicit cancellation")
	fs.StringVar(&cfg.GPU, "gpu", env("GPU", ""), "GPU descriptor (optional)")
	fs.StringVar(&cfg.GPUs, "gpus", env("GPUS", ""), `GPUs this runner offers: "all" or host indexes such as 0,1 (default none)`)
	fs.StringVar(&cfg.GPULock, "gpu-lock", env("GPU_LOCK", ""), "the machine's GPU lock file, held while a GPU job runs (tailworker contract)")
	fs.BoolVar(&cfg.GPUQueued, "gpu-queued", false, "the command waits in the machine's own GPU queue before it uses its GPU")
	fs.StringVar(&cfg.MPSPipe, "mps-pipe", env("MPS_PIPE", ""), "the machine's MPS pipe directory, for jobs in mps mode")
	fs.StringVar(&cfg.NvidiaSMI, "nvidia-smi", env("NVIDIA_SMI", ""), "the GPU reading program, called with nvidia-smi's arguments (default nvidia-smi)")
	credPath := fs.String("credential", env("CREDENTIAL", ""), "credential file for PEP mode (omit for direct/trusted mode)")
	cfg.Roots = map[string]string{}
	fs.Func("root", "a local root NAME=DIR whose files jobs on this node read and keep in place (repeatable)", func(s string) error {
		name, dir, err := runner.ParseRoot(s)
		if err != nil {
			return err
		}
		if _, dup := cfg.Roots[name]; dup {
			return fmt.Errorf("root %s given twice", name)
		}
		cfg.Roots[name] = dir
		return nil
	})
	_ = fs.Parse(args)
	cfg.Command = fs.Args()

	if *lanes != "" {
		cfg.Lanes = splitComma(*lanes)
	}
	if cfg.GPUs != "" {
		if _, _, err := runner.ParseGPUDevices(cfg.GPUs); err != nil {
			fmt.Fprintln(os.Stderr, "runner run: -gpus must be \"all\" or comma-separated GPU indexes")
			os.Exit(2)
		}
	}
	if cfg.IdleExitS < 0 {
		fmt.Fprintln(os.Stderr, "runner run: -idle-exit-s must be >= 0")
		os.Exit(2)
	}

	// PEP mode when a credential is provided (Biscuit + PoP signer + frame
	// wrapper); otherwise direct/trusted mode. Load it BEFORE the required-arg
	// check: in PEP mode the credential is the source of the runner id, so the
	// check must see the id it supplies (an explicit -id/RUNNER_ID still wins).
	var signer runner.Signer
	var wrapper runner.FrameWrapper
	if *credPath != "" {
		cred, err := runner.LoadCredential(*credPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "runner run:", err)
			os.Exit(2)
		}
		ps, err := runner.NewPoPSigner(cred)
		if err != nil {
			fmt.Fprintln(os.Stderr, "runner run:", err)
			os.Exit(2)
		}
		signer, wrapper = ps, ps
		if cfg.RunnerID == "" {
			cfg.RunnerID = cred.PubkeyHex
		}
	}

	if cfg.RunnerID == "" || len(cfg.Lanes) == 0 {
		fmt.Fprintln(os.Stderr, "runner run: -id (or -credential) and -lanes are required")
		os.Exit(2)
	}
	rn := runner.New(cfg, signer, wrapper, log)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		cancel()
	}()
	if err := rn.Run(ctx); err != nil {
		log.Error("runner exited", "err", err)
		os.Exit(1)
	}
}

// casCmd uses the same credential, proof and integrity checks as the worker.
func casCmd(args []string) {
	fs := flag.NewFlagSet("cas", flag.ExitOnError)
	url := fs.String("url", "", "authenticated CAS URL")
	credential := fs.String("credential", "", "credential file")
	limit := fs.Int64("max-bytes", 64<<30, "maximum downloaded blob size")
	_ = fs.Parse(args)
	if *url == "" || *credential == "" || *limit <= 0 || fs.NArg() < 2 {
		fmt.Fprintln(os.Stderr, "usage: runner cas --url URL --credential FILE [--max-bytes N] put FILE | get ADDRESS FILE")
		os.Exit(2)
	}
	cred, err := runner.LoadCredential(*credential)
	var signer runner.Signer
	if err == nil {
		signer, err = runner.NewPoPSigner(cred)
	}
	if err == nil {
		cas := runner.NewCAS(*url, nil, signer)
		switch {
		case fs.Arg(0) == "put" && fs.NArg() == 2:
			var address artifact.Address
			address, _, err = cas.PutFile(context.Background(), fs.Arg(1))
			if err == nil {
				fmt.Println(address)
			}
		case fs.Arg(0) == "get" && fs.NArg() == 3:
			_, err = cas.GetToFileBounded(context.Background(), artifact.Address(fs.Arg(1)), fs.Arg(2), *limit)
		default:
			err = fmt.Errorf("invalid CAS operation")
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "runner cas:", err)
		os.Exit(1)
	}
}

func checkCmd(args []string, log *slog.Logger) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	fixture := fs.String("fixture", "", "fixture dir (invocation.json + inputs/); default extracts /fixture from the image")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: runner check <image> [--fixture dir]")
		os.Exit(2)
	}
	image := fs.Arg(0)
	rep, err := runner.Check(context.Background(), image, *fixture)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", image, err)
		os.Exit(1)
	}
	fmt.Printf("image=%s health=%v fixture=%v deadline=%v malformed=%v single_flight=%s\n",
		rep.Image, rep.HealthOK, rep.FixtureOK, rep.DeadlineOK, rep.MalformedOK, rep.SingleFlight)
	for _, n := range rep.Notes {
		fmt.Printf("  note: %s\n", n)
	}
	if !rep.OK() {
		fmt.Fprintln(os.Stderr, "FAIL: mandatory checks did not pass")
		os.Exit(1)
	}
	fmt.Println("PASS")
}

func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func hostname() string {
	h, _ := os.Hostname()
	return h
}

func splitComma(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
