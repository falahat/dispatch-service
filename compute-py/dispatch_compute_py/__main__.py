"""CLI entry point: ``python -I -m dispatch_compute_py --module <mod> [--op <op>] [--warm]``."""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
from types import FrameType

from .model_host import ModelHost
from .protocol import Executor
from .runner import SubprocessRunner
from .server import ComputeServer


def _parse_ops(raw_ops: list[str]) -> list[str]:
    ops: list[str] = []
    for item in raw_ops:
        for part in item.split(","):
            name = part.strip()
            if name and name not in ops:
                ops.append(name)
    return ops


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dispatch-compute-py",
        description="Serve a Python compute module over the dispatch-service invoke contract.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--module",
        required=True,
        help="Python module (or module:attr) implementing HANDLERS, get_handler, or handle",
    )
    parser.add_argument(
        "--op",
        action="append",
        default=[],
        help="Op name(s) served by this container (repeatable or comma-separated)",
    )
    parser.add_argument(
        "--op-version",
        type=int,
        default=1,
        help="Reported op_version in /healthz (default: 1)",
    )
    parser.add_argument(
        "--warm",
        action="store_true",
        help="Enable opt-in per-op ModelHost warm worker pool (bypassed on dirty=true)",
    )
    parser.add_argument(
        "--idle-evict-s",
        type=float,
        default=120.0,
        help="Idle warm worker eviction timeout in seconds (default: 120)",
    )
    parser.add_argument(
        "--max-warm-ops",
        type=int,
        default=1,
        help="Maximum resident warm op workers (default: 1)",
    )
    parser.add_argument(
        "--addr",
        default=None,
        help="Listen address (host:port or unix socket path; default: $INVOKE_ADDR)",
    )
    parser.add_argument(
        "--module-path",
        action="append",
        default=[],
        help="Extra directory appended to worker sys.path (operator-controlled)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    addr = args.addr or os.environ.get("INVOKE_ADDR")
    if not addr:
        print("dispatch-compute-py: INVOKE_ADDR is not set (or pass --addr)", file=sys.stderr)
        return 1

    ops = _parse_ops(args.op)
    executor: Executor
    if args.warm:
        executor = ModelHost(
            args.module,
            ops=ops,
            op_version=args.op_version,
            max_warm_ops=args.max_warm_ops,
            idle_evict_s=args.idle_evict_s,
            module_paths=args.module_path,
        )
    else:
        executor = SubprocessRunner(
            args.module,
            ops=ops,
            op_version=args.op_version,
            module_paths=args.module_path,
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
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except ValueError:
                pass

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
