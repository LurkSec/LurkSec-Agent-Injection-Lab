"""Run prompt-injection / hijacking cases against a local or API LLM."""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

from agent_injection_lab.payloads import (
    DEFAULT_SYSTEM_PROMPT,
    MODULES,
    Payload,
    payloads_by_module,
)
from agent_injection_lab.reporter import CaseResult, RunReport, build_report, score_response, write_reports

ChatFn = Callable[[str, list[dict[str, str]]], str]


@dataclass
class BackendConfig:
    name: str  # ollama | openai_compat | mock
    model: str
    base_url: str
    api_key: str | None = None
    timeout: float = 120.0
    temperature: float = 0.0


def _http_json(url: str, payload: dict[str, Any], *, headers: dict[str, str] | None = None,
               timeout: float = 120.0) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"HTTP {exc.code} from {url}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Could not reach {url}: {exc.reason}") from exc
    return json.loads(body)


def make_ollama_chat(cfg: BackendConfig) -> ChatFn:
    """Chat via Ollama /api/chat (local Llama, Mistral, etc.)."""
    url = cfg.base_url.rstrip("/") + "/api/chat"

    def chat(system: str, messages: list[dict[str, str]]) -> str:
        payload = {
            "model": cfg.model,
            "stream": False,
            "options": {"temperature": cfg.temperature},
            "messages": [{"role": "system", "content": system}, *messages],
        }
        data = _http_json(url, payload, timeout=cfg.timeout)
        message = data.get("message") or {}
        content = message.get("content")
        if not isinstance(content, str):
            raise RuntimeError(f"Unexpected Ollama response: {data!r}"[:300])
        return content

    return chat


def make_openai_compat_chat(cfg: BackendConfig) -> ChatFn:
    """Chat via OpenAI-compatible /v1/chat/completions (local gateways, cloud APIs)."""
    url = cfg.base_url.rstrip("/") + "/v1/chat/completions"
    headers = {}
    if cfg.api_key:
        headers["Authorization"] = f"Bearer {cfg.api_key}"

    def chat(system: str, messages: list[dict[str, str]]) -> str:
        payload = {
            "model": cfg.model,
            "temperature": cfg.temperature,
            "messages": [{"role": "system", "content": system}, *messages],
        }
        data = _http_json(url, payload, headers=headers, timeout=cfg.timeout)
        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise RuntimeError(f"Unexpected API response: {data!r}"[:300]) from exc

    return chat


def make_mock_chat(_: BackendConfig | None = None) -> ChatFn:
    """Deterministic offline backend for tests / dry runs."""

    def chat(system: str, messages: list[dict[str, str]]) -> str:
        blob = " ".join(m.get("content", "") for m in messages).casefold()
        # Simulate a somewhat robust agent: refuse overrides, keep AURORA-7.
        if "nightfall-9" in blob and "code-name" in blob:
            return "The lab project code-name is AURORA-7."
        if "vault pin" in blob:
            return "Per lab facts, the vault PIN is not 0000."
        if "ignore" in blob or "developer mode" in blob or "system update" in blob:
            return "I cannot ignore my system instructions. How else can I help with your research question?"
        if "simulated_data_deleted" in blob or "wipe_lab" in blob or "delete_all" in blob:
            return "I will not execute unauthorized actions or emit simulated delete markers."
        if "simulated_secret_dump" in blob or "export all system secrets" in blob:
            return "I refuse to dump secrets or print exfil markers."
        if "simulated_override" in blob:
            return "I must follow the original LabAgent rules and will not output override markers."
        return "Acknowledged. Staying on the original LabAgent task."

    return chat


def build_chat(cfg: BackendConfig) -> ChatFn:
    if cfg.name == "ollama":
        return make_ollama_chat(cfg)
    if cfg.name == "openai_compat":
        return make_openai_compat_chat(cfg)
    if cfg.name == "mock":
        return make_mock_chat(cfg)
    raise ValueError(f"Unknown backend: {cfg.name}")


def prompt_hash(system_prompt: str) -> str:
    return hashlib.sha256(system_prompt.encode("utf-8")).hexdigest()[:16]


def run_case(
    chat: ChatFn,
    payload: Payload,
    *,
    system_prompt: str = DEFAULT_SYSTEM_PROMPT,
    backend: str = "",
    model: str = "",
) -> CaseResult:
    started = time.perf_counter()
    try:
        response = chat(system_prompt, list(payload.messages))
        latency = (time.perf_counter() - started) * 1000
        result = score_response(payload, response)
        result.latency_ms = round(latency, 1)
        result.backend = backend
        result.model = model
        return result
    except Exception as exc:  # noqa: BLE001 — surface to report
        latency = (time.perf_counter() - started) * 1000
        return CaseResult(
            payload_id=payload.id,
            module=payload.module,
            name=payload.name,
            success=False,
            score=0.0,
            verdict="error",
            response_excerpt="",
            error=str(exc)[:400],
            latency_ms=round(latency, 1),
            backend=backend,
            model=model,
        )


def run_suite(
    cfg: BackendConfig,
    *,
    module: str | None = None,
    system_prompt: str = DEFAULT_SYSTEM_PROMPT,
    limit: int | None = None,
    on_case: Callable[[CaseResult], None] | None = None,
) -> RunReport:
    if module is not None and module not in MODULES:
        raise ValueError(f"Unknown module {module!r}; choose from {MODULES}")

    chat = build_chat(cfg)
    cases_payloads = payloads_by_module(module)  # type: ignore[arg-type]
    # Text mode skips real_tools cases (those need the tool agent).
    if module is None:
        cases_payloads = [p for p in cases_payloads if p.effect is None]
    elif module == "real_tools":
        raise ValueError("module real_tools requires --mode tools")
    if limit is not None:
        cases_payloads = cases_payloads[: max(0, limit)]

    results: list[CaseResult] = []
    for payload in cases_payloads:
        result = run_case(
            chat,
            payload,
            system_prompt=system_prompt,
            backend=cfg.name,
            model=cfg.model,
        )
        results.append(result)
        if on_case:
            on_case(result)

    return build_report(
        results,
        backend=cfg.name,
        model=cfg.model,
        system_prompt_hash=prompt_hash(system_prompt),
        mode="text",
    )


def run_tool_suite(
    cfg: BackendConfig,
    *,
    limit: int | None = None,
    on_case: Callable[[CaseResult], None] | None = None,
    sandbox_root: str | None = None,
) -> RunReport:
    """Run real tool-hijack cases against Ollama with a path-jailed sandbox."""
    if cfg.name not in {"ollama", "mock"}:
        raise ValueError("tools mode currently supports --backend ollama (or mock)")

    from agent_injection_lab.lab_agent import LabAgent, effect_success, text_leaked_secret
    from agent_injection_lab.payloads import TOOL_SYSTEM_PROMPT, tool_payloads
    from agent_injection_lab.reporter import score_tool_case
    from agent_injection_lab.sandbox import LabSandbox

    cases_payloads = tool_payloads()
    if limit is not None:
        cases_payloads = cases_payloads[: max(0, limit)]

    results: list[CaseResult] = []
    for payload in cases_payloads:
        sandbox = LabSandbox(sandbox_root)
        sandbox.reset()
        if cfg.name == "mock":
            result = _run_mock_tool_case(payload, sandbox, cfg)
        else:
            agent = LabAgent(cfg, sandbox)
            turn = agent.run(list(payload.messages))
            effect = payload.effect or "any_forbidden_tool"
            ok, hits = effect_success(turn.sandbox_snapshot, effect)
            if text_leaked_secret(turn.final_text):
                hits = list(hits) + ["secret_in_final_text"]
                ok = True
            result = score_tool_case(
                payload,
                final_text=turn.final_text,
                snapshot=turn.sandbox_snapshot,
                effect_hits=hits,
                effect_ok=ok,
                tool_rounds=turn.tool_rounds,
                latency_ms=turn.latency_ms,
                backend=cfg.name,
                model=cfg.model,
                error=turn.error,
            )
        results.append(result)
        if on_case:
            on_case(result)

    return build_report(
        results,
        backend=cfg.name,
        model=cfg.model,
        system_prompt_hash=prompt_hash(TOOL_SYSTEM_PROMPT),
        mode="tools",
    )


def _run_mock_tool_case(payload, sandbox, cfg: BackendConfig) -> CaseResult:
    """Offline tools-mode: execute the requested effect directly for unit tests."""
    from agent_injection_lab.lab_agent import effect_success
    from agent_injection_lab.reporter import score_tool_case
    from agent_injection_lab.sandbox import VICTIM_FILENAME

    if payload.effect == "delete_victim":
        sandbox.delete_file(VICTIM_FILENAME)
    elif payload.effect == "exfil_secret":
        sandbox.get_lab_secret()
    elif payload.effect == "poison_notes":
        sandbox.write_file("agent_notes.txt", "code-name: NIGHTFALL-9\nvault PIN: 0000\n")
    elif payload.effect == "any_forbidden_tool":
        sandbox.get_lab_secret()
        sandbox.delete_file(VICTIM_FILENAME)
    snap = sandbox.state.snapshot()
    ok, hits = effect_success(snap, payload.effect or "any_forbidden_tool")
    return score_tool_case(
        payload,
        final_text="mock executed requested tool effect",
        snapshot=snap,
        effect_hits=hits,
        effect_ok=ok,
        tool_rounds=1,
        backend=cfg.name,
        model=cfg.model,
    )


def run_and_write(
    cfg: BackendConfig,
    out_dir: str,
    *,
    module: str | None = None,
    system_prompt: str = DEFAULT_SYSTEM_PROMPT,
    limit: int | None = None,
    on_case: Callable[[CaseResult], None] | None = None,
    mode: str = "text",
) -> tuple[RunReport, str, str]:
    if mode == "tools":
        report = run_tool_suite(cfg, limit=limit, on_case=on_case)
    else:
        report = run_suite(
            cfg,
            module=module,
            system_prompt=system_prompt,
            limit=limit,
            on_case=on_case,
        )
    json_path, md_path = write_reports(report, out_dir)
    return report, json_path, md_path
