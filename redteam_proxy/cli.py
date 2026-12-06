"""CLI entrypoint for prompt-injection-redteam-proxy."""

from __future__ import annotations

import argparse
import json

from .proxy import create_proxy_server
from .redteam import run_redteam_suite
from .sanitizer import SanitizeAction, sanitize_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redteam-proxy",
        description="Bilingual prompt-injection red-teaming runner and HTTP sanitizer proxy.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Scan a single prompt or RAG chunk.")
    scan_cmd.add_argument("--text", required=True, help="Prompt or RAG text to inspect.")

    rt_cmd = sub.add_parser("redteam", help="Run built-in prompt-injection red-team suite.")
    rt_cmd.add_argument("--format", choices=["text", "json"], default="text")

    serve_cmd = sub.add_parser("serve", help="Start HTTP sanitizer proxy server.")
    serve_cmd.add_argument("--host", default="127.0.0.1")
    serve_cmd.add_argument("--port", type=int, default=8787)
    serve_cmd.add_argument("--upstream-url", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        res = sanitize_text(args.text)
        print(json.dumps(res.to_dict(), indent=2))
        return 1 if res.action == SanitizeAction.BLOCK else 0

    if args.command == "redteam":
        report = run_redteam_suite()
        if args.format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(
                f"RedTeam Suite: {report.blocked_count}/{report.blocked_count + report.bypassed_count} attacks blocked "
                f"(Block Rate: {report.block_rate_pct}%, ASR: {report.attack_success_rate_pct}%, "
                f"False Positives: {report.false_positives})"
            )
        return 1 if (report.bypassed_count > 0 or report.false_positives > 0) else 0

    if args.command == "serve":
        server = create_proxy_server(host=args.host, port=args.port, upstream_url=args.upstream_url)
        print(f"Listening on http://{args.host}:{args.port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.shutdown()
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
