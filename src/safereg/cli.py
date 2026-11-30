"""Command line: run the server, run the scheduled monitor, or scan a manifest file."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys

from .config import Settings


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="safereg", description="NLIP Safe Tool Registry")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the registry HTTP/NLIP server")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)

    m = sub.add_parser("monitor", help="run the XPIA monitor (for cron / schedulers)")
    m.add_argument("--once", action="store_true", help="run a single sweep and exit")
    m.add_argument("--interval", type=int, default=900, help="seconds between sweeps (default 900)")
    m.add_argument("--fail-on-quarantine", action="store_true",
                   help="exit 2 if any tool is quarantined after the sweep (useful in CI)")

    sc = sub.add_parser("scan", help="scan a tool manifest JSON file offline (no network)")
    sc.add_argument("manifest", help="path to manifest JSON, or - for stdin")

    mp = sub.add_parser("mcp-proxy", help="stdio MCP server exposing verified tools via the safe gateway")
    mp.add_argument("--registry", default="http://127.0.0.1:8080", help="registry base URL")
    mp.add_argument("--query", default="", help="only expose tools matching this search")

    args = p.parse_args(argv)
    if args.cmd == "monitor" and args.interval <= 0:
        p.error("--interval must be positive")
    if args.cmd == "mcp-proxy":  # stdout is the protocol channel: keep logs off it
        from .mcp_proxy import serve_stdio
        logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
        serve_stdio(args.registry, args.query)
        return 0
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = Settings()
    from .config import configure_detectors
    configure_detectors(settings)

    if args.cmd == "serve":
        import uvicorn
        from .app import create_app
        uvicorn.run(create_app(settings), host=args.host, port=args.port)
        return 0

    if args.cmd == "scan":
        from .models import ToolManifest
        from .xpia import scan_manifest
        raw = sys.stdin.read() if args.manifest == "-" else open(args.manifest, encoding="utf-8").read()
        report = scan_manifest(ToolManifest.model_validate_json(raw), source="dry-run")
        print(json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False))
        return {"safe": 0, "suspicious": 1, "malicious": 2}[report.verdict.value]

    if args.cmd == "monitor":
        return asyncio.run(_monitor(settings, args))
    return 1


async def _monitor(settings: Settings, args: argparse.Namespace) -> int:
    from .db import Store
    from .models import ToolStatus
    from .monitor import run_forever, run_once, summarize
    from .prober import Prober
    from .service import Registry

    store = Store(settings.db_path)
    prober = Prober(allow_private=settings.allow_private_endpoints, timeout=settings.probe_timeout)
    registry = Registry(store, prober)
    try:
        if not args.once:
            await run_forever(registry, args.interval, settings.monitor_concurrency)
            return 0
        results = await run_once(registry, settings.monitor_concurrency)
        print(json.dumps({"checked": len(results), "statuses": summarize(results),
                          "quarantined": [r.tool for r in results if r.status is ToolStatus.quarantined]}))
        if args.fail_on_quarantine and any(r.status is ToolStatus.quarantined for r in results):
            return 2
        return 0
    finally:
        await prober.aclose()
        store.close()


if __name__ == "__main__":
    sys.exit(main())
