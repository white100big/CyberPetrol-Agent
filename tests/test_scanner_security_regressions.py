"""시크릿 탐지 우회 및 보고서 원문 유출을 검증합니다."""

import json

import pytest

from src.tools.local_security import scan_project_security


@pytest.mark.parametrize("filename", ["app.py", "test_app.py", "app.test.js"])
@pytest.mark.parametrize("prefix", ["", "r"])
def test_secret_detected_in_raw_strings_and_test_files(tmp_path, filename, prefix):
    token = "AKIA" + "ABCDEFGHIJKLMNOP"
    (tmp_path / filename).write_text(f'KEY = {prefix}"{token}"\n', encoding="utf-8")
    result = json.loads(scan_project_security(str(tmp_path)))
    assert result["summary"]["CRITICAL"] == 1
    assert token not in json.dumps(result)


def test_placeholder_cannot_hide_second_secret_or_leak_through_code_risk(tmp_path):
    token = "AKIA" + "ABCDEFGHIJKLMNOP"
    placeholder = "AKIA" + "EXAMPLEABCDEFGHI"
    (tmp_path / "app.py").write_text(
        f'eval("{placeholder} {token}")\n', encoding="utf-8"
    )
    result = json.loads(scan_project_security(str(tmp_path), include_code_risks=True))
    assert result["summary"]["CRITICAL"] == 1
    assert result["summary"]["HIGH"] == 1
    assert token not in json.dumps(result)
