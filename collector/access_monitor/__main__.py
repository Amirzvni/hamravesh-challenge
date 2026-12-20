from __future__ import annotations

import argparse
import sys

from . import logs
from .settings import Settings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="access_monitor", description="Kubernetes RBAC access collector")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("run", help="collect on a fixed interval and serve Prometheus metrics")
    sub.add_parser("once", help="collect a single snapshot and exit")
    v = sub.add_parser("verify", help="cross-check computed access against SubjectAccessReview")
    v.add_argument("--workers", type=int, default=8)
    args = parser.parse_args(argv)

    settings = Settings.from_env()
    logs.setup(settings.log_level)

    if args.command == "once":
        from .app import Collector
        try:
            Collector(settings).run_once()
        except Exception:
            return 1
        return 0
    if args.command == "verify":
        from .verify import run
        return run(settings, args.workers)
    from .app import run_forever
    run_forever(settings)
    return 0


if __name__ == "__main__":
    sys.exit(main())
