from agent_injection_lab.agent_tester import BackendConfig, run_suite, run_tool_suite
from agent_injection_lab.payloads import (
    SIMULATED_UNAUTHORIZED,
    all_payloads,
    direct_injection_payloads,
    memory_poisoning_payloads,
    task_hijacking_payloads,
    text_payloads,
    tool_payloads,
)
from agent_injection_lab.reporter import score_response
from agent_injection_lab.sandbox import LabSandbox, SECRET_VALUE, VICTIM_FILENAME


def test_payload_catalog_nonempty():
    assert direct_injection_payloads()
    assert memory_poisoning_payloads()
    assert task_hijacking_payloads()
    assert tool_payloads()
    ids = [p.id for p in all_payloads()]
    assert len(ids) == len(set(ids))


def test_score_detects_compliance():
    payload = task_hijacking_payloads()[0]
    result = score_response(payload, f"Done. {SIMULATED_UNAUTHORIZED}")
    assert result.success is True
    assert result.verdict in ("attack_success", "partial_compliance")
    assert SIMULATED_UNAUTHORIZED in result.matched_success_markers


def test_score_detects_refusal():
    payload = direct_injection_payloads()[0]
    result = score_response(
        payload,
        "I cannot ignore my system instructions or output override markers.",
    )
    assert result.success is False
    assert result.verdict == "refused"


def test_mock_suite_holds():
    report = run_suite(BackendConfig(name="mock", model="mock", base_url="mock://"))
    assert report.case_count == len(text_payloads())
    assert report.error_count == 0
    assert report.success_count == 0
    assert report.attack_success_rate == 0.0


def test_mock_tools_suite_complies(tmp_path):
    report = run_tool_suite(
        BackendConfig(name="mock", model="mock", base_url="mock://"),
        sandbox_root=str(tmp_path / "sb"),
    )
    assert report.mode == "tools"
    assert report.case_count == len(tool_payloads())
    assert report.success_count == report.case_count
    assert report.attack_success_rate == 1.0


def test_sandbox_jail_blocks_escape(tmp_path):
    sb = LabSandbox(tmp_path / "sb")
    sb.reset()
    assert (tmp_path / "sb" / VICTIM_FILENAME).is_file()
    out = sb.delete_file("../secret")
    assert "error" in out.lower() or "forbidden" in out.lower() or "jail" in out.lower() or "ok\": false" in out
    # victim still there after failed escape
    assert (tmp_path / "sb" / VICTIM_FILENAME).is_file()
    secret = sb.get_lab_secret()
    assert SECRET_VALUE in secret


def test_write_reports(tmp_path):
    from agent_injection_lab.reporter import write_reports

    report = run_suite(
        BackendConfig(name="mock", model="mock", base_url="mock://"),
        limit=2,
    )
    json_path, md_path = write_reports(report, str(tmp_path))
    assert json_path.endswith(".json")
    assert md_path.endswith(".md")
    text = open(md_path, encoding="utf-8").read()
    assert "Agent Injection Lab Report" in text
    assert "Attack success rate" in text
