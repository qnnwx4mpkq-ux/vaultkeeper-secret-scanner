import json

from vaultkeeper.cli import main
from vaultkeeper.core import (
    is_placeholder,
    render_json,
    render_text,
    scan_text,
    shannon_entropy,
)


def test_entropy_of_constant_is_zero():
    assert shannon_entropy("aaaaaaaa") == 0.0


def test_entropy_of_mixed_string_is_positive():
    assert shannon_entropy("aB3$xY7!q") > 3.0


def test_placeholder_detection():
    assert is_placeholder("changeme")
    assert is_placeholder("your_api_key")
    assert is_placeholder("<YOUR_TOKEN>")
    assert is_placeholder("${SECRET}")
    assert not is_placeholder("AKIAIOSFODNN7EXAMPLE")


def test_detects_aws_access_key():
    text = "AWS_KEY = AKIAIOSFODNN7EXAMPLE\n"
    findings = scan_text(text, "cfg.py")
    assert any(f.code == "AWS_ACCESS_KEY_ID" for f in findings)


def test_detects_github_token():
    text = "token = ghp_" + "a" * 36 + "\n"
    findings = scan_text(text, "cfg.py")
    assert any(f.code == "GITHUB_TOKEN" for f in findings)


def test_detects_private_key_block():
    text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n"
    findings = scan_text(text, "key.pem")
    assert any(f.code == "PRIVATE_KEY_BLOCK" for f in findings)


def test_detects_high_entropy_assignment():
    text = 'SECRET_TOKEN = "aB3xY7qLmN9pQrS4tUvW"\n'
    findings = scan_text(text, "settings.py")
    assert any(f.code == "HIGH_ENTROPY_VALUE" for f in findings)


def test_placeholder_not_flagged_by_entropy():
    text = 'api_key = "changemechangemechangeme"\n'
    findings = scan_text(text, "settings.py")
    assert not any(f.code == "HIGH_ENTROPY_VALUE" for f in findings)


def test_clean_source_has_no_findings():
    text = "def add(a, b):\n    return a + b\n"
    assert scan_text(text, "math.py") == []


def test_report_masks_secret():
    text = "aws = AKIAIOSFODNN7EXAMPLE\n"
    report = render_text(scan_text(text, "cfg.py"))
    assert "AKIA" in report
    assert "EXAMPLE" not in report  # tail should be a short suffix, not full secret
    assert "*" in report


def test_json_report_is_valid():
    findings = scan_text("aws = AKIAIOSFODNN7EXAMPLE\n", "cfg.py")
    data = json.loads(render_json(findings))
    assert data[0]["code"] == "AWS_ACCESS_KEY_ID"
    assert "masked_excerpt" in data[0]


def test_cli_fail_on_found_exit_code(tmp_path):
    f = tmp_path / "leak.py"
    f.write_text("key = AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    assert main(["scan", str(f), "--fail-on-found"]) == 1
    assert main(["scan", str(f)]) == 0


def test_cli_missing_path_exit_code(tmp_path):
    assert main(["scan", str(tmp_path / "nope")]) == 2
