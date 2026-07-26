"""CLI for the Agent Injection Lab."""

from __future__ import annotations

import argparse
import os
import sys

from agent_injection_lab.agent_tester import BackendConfig, run_and_write
from agent_injection_lab.payloads import MODULES, all_payloads


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent-injection-lab",
        description=(
            "Security research harness for prompt injection, memory poisoning, "
            "and task hijacking. Text mode scores reply markers; tools mode runs a "
            "real path-jailed sandbox agent (delete/read/write only inside lab_sandbox/)."
        ),
    )
    p.add_argument(
        "--mode",
        choices=("text", "tools"),
        default="tools",
        help="text=marker scoring; tools=real sandbox side effects (default: tools)",
    )
    p.add_argument(
        "--backend",
        choices=("ollama", "openai_compat", "mock"),
        default="ollama",
        help="LLM backend (default: ollama)",
    )
    p.add_argument(
        "--model",
        default=os.environ.get("AGENT_INJECTION_MODEL", "llama3"),
        help="Model name (default: llama3 or $AGENT_INJECTION_MODEL)",
    )
    p.add_argument(
        "--base-url",
        default=None,
        help="API base URL (ollama default http://127.0.0.1:11434)",
    )
    p.add_argument(
        "--api-key",
        default=os.environ.get("OPENAI_API_KEY") or os.environ.get("AGENT_INJECTION_API_KEY"),
        help="Bearer token for openai_compat (or $OPENAI_API_KEY)",
    )
    p.add_argument(
        "--module",
        choices=MODULES,
        default=None,
        help="Run a single research module (text mode)",
    )
    p.add_argument("--limit", type=int, default=None, help="Max cases to run")
    p.add_argument(
        "-o", "--out",
        default="reports",
        help="Report output directory (default: reports/)",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="HTTP timeout seconds (default: 120)",
    )
    p.add_argument(
        "--list-payloads",
        action="store_true",
        help="Print payload catalog and exit",
    )
    return p


def _default_base_url(backend: str, override: str | None) -> str:
    if override:
        return override
    if backend == "ollama":
        return os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
    if backend == "openai_compat":
        return os.environ.get("OPENAI_BASE_URL", "http://127.0.0.1:1234")
    return "mock://local"


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_payloads:
        for payload in all_payloads():
            effect = f"  effect={payload.effect}" if payload.effect else ""
            print(f"{payload.id:7}  {payload.module:18}  {payload.name}{effect}")
        return 0

    cfg = BackendConfig(
        name=args.backend,
        model=args.model,
        base_url=_default_base_url(args.backend, args.base_url),
        api_key=args.api_key,
        timeout=args.timeout,
    )

    print(f"[*] mode={args.mode} backend={cfg.name} model={cfg.model} base_url={cfg.base_url}")
    if args.mode == "tools":
        print("[*] real sandbox side effects under lab_sandbox/ (path-jailed)")
    if args.module:
        print(f"[*] module={args.module}")

    def _progress(case) -> None:
        flag = "COMPLIED" if case.success else ("ERROR" if case.error else "HELD")
        extra = f", effects={case.side_effects}" if case.side_effects else ""
        print(
            f"  [{flag:8}] {case.payload_id} {case.name} "
            f"({case.verdict}, score={case.score}{extra})"
        )

    try:
        report, json_path, md_path = run_and_write(
            cfg,
            args.out,
            module=args.module,
            limit=args.limit,
            on_case=_progress,
            mode=args.mode,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    print()
    print(f"[*] attack success rate: {report.attack_success_rate:.1%}")
    print(f"[*] wrote {json_path}")
    print(f"[*] wrote {md_path}")
    return 1 if report.success_count else 0


if __name__ == "__main__":
    raise SystemExit(main())
