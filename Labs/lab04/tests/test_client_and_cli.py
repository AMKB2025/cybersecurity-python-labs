"""Тести для HTTP-клієнта NVD API та інтерфейсу командного рядка."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main
from shared import student

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"


def test_build_headers_without_and_with_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Перевірити відсутність apiKey без змінної середовища та очищення пробілів за наявності ключа."""
    assert api_client.build_headers() == {"Accept": "application/json"}

    monkeypatch.setenv("NVD_API_KEY", "   ")
    assert api_client.build_headers() == {"Accept": "application/json"}

    monkeypatch.setenv("NVD_API_KEY", "  dummy-test-key-123  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "dummy-test-key-123",
    }


def test_fetch_response_success_passes_expected_arguments(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Перевірити виклик requests.get з очікуваною адресою, параметрами, заголовками та таймаутом."""
    monkeypatch.setenv("NVD_API_KEY", "secret-token")
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}

    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = payload

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    result = api_client.fetch_response("CVE-2099-10001")

    assert result == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json", "apiKey": "secret-token"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_response_http_error_does_not_leak_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Перевірити, що помилка HTTP піднімає ApiClientError зі статусом і не розкриває ключ API."""
    monkeypatch.setenv("NVD_API_KEY", "super-secret-key")

    error_response = Mock(spec=requests.Response)
    error_response.status_code = 404
    error_response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "404 Client Error",
        response=error_response,
    )

    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=error_response))

    with pytest.raises(api_client.ApiClientError) as exc_info:
        api_client.fetch_response("CVE-2099-10001")

    message = str(exc_info.value)
    assert "404" in message
    assert "super-secret-key" not in message


def test_fetch_response_timeout_and_invalid_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Перевірити, що мережевий таймаут і некоректний JSON викликають ApiClientError."""
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(side_effect=requests.exceptions.ConnectTimeout("timed out")),
    )
    with pytest.raises(api_client.ApiClientError):
        api_client.fetch_response("CVE-2099-10001")

    bad_json_response = Mock(spec=requests.Response)
    bad_json_response.status_code = 200
    bad_json_response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(
        api_client.requests, "get", Mock(return_value=bad_json_response)
    )

    with pytest.raises(api_client.ApiClientError):
        api_client.fetch_response("CVE-2099-10001")


def test_cli_local_input_generates_expected_report(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Перевірити локальний запуск CLI з --input без мережевих запитів і вивід звіту у stdout."""
    monkeypatch.setattr(student, "VARIANT_NUMBER", 1)
    monkeypatch.setattr(
        api_client,
        "fetch_response",
        Mock(
            side_effect=AssertionError(
                "Мережевий клієнт не повинен викликатися у режимі --input"
            )
        ),
    )

    exit_code = main.main(["--cve", "CVE-2099-10001", "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report == {
        "cve_id": "CVE-2099-10001",
        "variant": 1,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {
            "threshold": 7.0,
            "field": "attackVector",
            "expected": "NETWORK",
        },
        "observed": "NETWORK",
        "decision": "review",
    }


def test_cli_missing_and_corrupted_local_file(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Перевірити, що відсутній або пошкоджений JSON-файл повертає код 1 і пише помилку у stderr."""
    missing_file = tmp_path / "does_not_exist.json"
    code_missing = main.main(["--cve", "CVE-2099-10001", "--input", str(missing_file)])
    captured_missing = capsys.readouterr()

    assert code_missing == 1
    assert captured_missing.out == ""
    assert captured_missing.err.strip() != ""

    broken_file = tmp_path / "broken.json"
    broken_file.write_text("{not valid json", encoding="utf-8")
    code_broken = main.main(["--cve", "CVE-2099-10001", "--input", str(broken_file)])
    captured_broken = capsys.readouterr()

    assert code_broken == 1
    assert captured_broken.out == ""
    assert captured_broken.err.strip() != ""


@pytest.mark.parametrize(
    "bad_cve", ["cve-2099-10001", "CVE-2021-123", "CVE-21-1234", "2021-44228"]
)
def test_cli_invalid_cve_format_returns_code_2(
    bad_cve: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Перевірити, що неправильний формат --cve завершується з кодом 2 і виводить помилку у stderr."""
    code = main.main(["--cve", bad_cve, "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()

    assert code == 2
    assert captured.out == ""
    assert captured.err.strip() != ""


def test_cli_invalid_variant_number_returns_code_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Перевірити, що некоректний VARIANT_NUMBER (наприклад, bool або поза межами 1..15) повертає код 2."""
    monkeypatch.setattr(student, "VARIANT_NUMBER", True)
    code = main.main(["--cve", "CVE-2099-10001", "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()

    assert code == 2
    assert captured.out == ""
    assert captured.err.strip() != ""
