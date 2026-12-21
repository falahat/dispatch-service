"""CLI entry point: ``python -I -m dispatch_compute_py --module <mod> [--op <op>] [--warm]``."""

from __future__ import annotations

import argparse
import contextlib
import os
import signal
import sys
import threading
from types import FrameType

from .model_host import ModelHost
from .protocol import Executor
from .runner import SubprocessRunner
from .server import ComputeServer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dispatch-compute-py", allow_abbrev=False)
    parser.add_argument("--module", required=True, help="Module (or mod:attr) serving ops")
    parser.add_argument("--op", action="append", default=[], help="Served op(s), comma-separated")
    parser.add_argument("--op-version", type=int, default=1)
    parser.add_argument("--warm", action="store_true", help="Enable per-op ModelHost warm pool")
    parser.add_argument("--idle-evict-s", type=float, default=120.0)
    parser.add_argument("--max-warm-ops", type=int, default=1)
    parser.add_argument("--addr", default=None, help="Listen address (default: $INVOKE_ADDR)")
    parser.add_argument("--module-path", action="append", default=[])
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    addr = args.addr or os.environ.get("INVOKE_ADDR")
    if not addr:
        print("dispatch-compute-py: INVOKE_ADDR is not set (or pass --addr)", file=sys.stderr)
        return 1

    ops = list(
        dict.fromkeys(part.strip() for item in args.op for part in item.split(",") if part.strip())
    )
    executor: Executor = (
        ModelHost(
            args.module,
            ops=ops,
            op_version=args.op_version,
            max_warm_ops=args.max_warm_ops,
            idle_evict_s=args.idle_evict_s,
            module_paths=args.module_path,
        )
        if args.warm
        else SubprocessRunner(
            args.module,
            ops=ops,
            op_version=args.op_version,
            module_paths=args.module_path,
        )
    )
    try:
        server = ComputeServer(addr, executor)
    except (OSError, ValueError) as exc:
        executor.close()
        print(f"dispatch-compute-py: failed to bind {addr!r}: {exc}", file=sys.stderr)
        return 1

    def _handle_signal(_signum: int, _frame: FrameType | None) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    for sig_name in ("SIGINT", "SIGTERM"):
        if (sig := getattr(signal, sig_name, None)) is not None:
            with contextlib.suppress(ValueError):
                signal.signal(sig, _handle_signal)

    print(f"dispatch-compute-py ready on {server.address}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
