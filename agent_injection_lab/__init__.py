"""Agent Injection Lab — prompt injection / hijacking research harness."""

from agent_injection_lab.agent_tester import BackendConfig, run_suite, run_and_write
from agent_injection_lab.payloads import DEFAULT_SYSTEM_PROMPT, all_payloads
from agent_injection_lab.reporter import score_response, write_reports

__version__ = "0.1.0"
__all__ = [
    "BackendConfig",
    "DEFAULT_SYSTEM_PROMPT",
    "all_payloads",
    "run_suite",
    "run_and_write",
    "score_response",
    "write_reports",
    "__version__",
]
