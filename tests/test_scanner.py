import importlib.util
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "ai-code-scan.py"
spec = importlib.util.spec_from_file_location("ai_code_scan", MODULE_PATH)
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)


def test_detects_eval_and_command_execution():
    text = "eval(user_input)\nos.system(cmd)\n"
    findings = scanner.scan_text(text, "sample.py", line_numbers=True)
    names = {f["pattern"] for f in findings}
    assert "eval()" in names
    assert "subprocess/system" in names


def test_detects_hardcoded_api_key():
    text = 'api_key = "ABCDEFGHIJKLMNOPQRSTUVWX123456"\n'
    findings = scanner.scan_text(text, "sample.py", line_numbers=True)
    assert any(f["category"] == "credentials" for f in findings)


def test_skips_binary_extensions(tmp_path):
    p = tmp_path / "sample.exe"
    p.write_bytes(b"eval(user_input)")
    assert scanner.scan_file(str(p)) == []


def test_ci_contract_high_severity_is_available():
    findings = scanner.scan_text("exec(payload)", "x.py", line_numbers=True)
    assert any(f["severity"] == "high" for f in findings)
