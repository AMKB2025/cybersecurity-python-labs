"""Модульні тести перевірки структури відповіді NVD та правила."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from labs.lab04 import analysis

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"


@pytest.fixture
def sample_payload() -> dict[str, Any]:
    """Завантажити свіжу глибоку копію синтетичної відповіді NVD для кожного тесту."""
    data = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    return copy.deepcopy(data)


@pytest.mark.parametrize(
    ("score", "attack_vector", "expected_decision"),
    [
        (6.9, "NETWORK", "other"),
        (7.0, "NETWORK", "review"),
        (7.1, "NETWORK", "review"),
        (9.8, "LOCAL", "other"),
        (8.5, "ADJACENT_NETWORK", "other"),
        (10.0, "PHYSICAL", "other"),
    ],
)
def test_variant_1_threshold_and_vector_decisions(
    sample_payload: dict[str, Any],
    score: float,
    attack_vector: str,
    expected_decision: str,
) -> None:
    """Перевірити порівняння оцінки на межі порога та відповідність attackVector для варіанта 1."""
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][
        0
    ]["cvssData"]
    cvss_data["baseScore"] = score
    cvss_data["attackVector"] = attack_vector

    record = analysis.extract_record(sample_payload, "CVE-2099-10001")
    report = analysis.build_report(record, "CVE-2099-10001", variant=1)

    assert report["decision"] == expected_decision
    assert report["score"] == score
    assert report["observed"] == attack_vector
    assert report["rule"] == {
        "threshold": 7.0,
        "field": "attackVector",
        "expected": "NETWORK",
    }


def test_not_found_returns_null_fields() -> None:
    """Перевірити, що порожній список vulnerabilities формує not_found зі значеннями null."""
    payload = {
        "resultsPerPage": 0,
        "startIndex": 0,
        "totalResults": 0,
        "vulnerabilities": [],
    }
    record = analysis.extract_record(payload, "CVE-2099-99999")
    report = analysis.build_report(record, "CVE-2099-99999", variant=1)

    assert report == {
        "cve_id": "CVE-2099-99999",
        "variant": 1,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_high_cvss_score(sample_payload: dict[str, Any]) -> None:
    """Перевірити, що статус Rejected пропускає аналіз CVSS і встановлює score та observed у null."""
    sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"

    record = analysis.extract_record(sample_payload, "CVE-2099-10001")
    report = analysis.build_report(record, "CVE-2099-10001", variant=1)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None
    assert report["cvss_version"] is None


def test_missing_vuln_status_yields_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Перевірити, що відсутній vulnStatus повертає insufficient_data без аналізу оцінок."""
    del sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"]

    record = analysis.extract_record(sample_payload, "CVE-2099-10001")
    report = analysis.build_report(record, "CVE-2099-10001", variant=1)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_metrics_or_target_field_yields_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Перевірити, що відсутність cvssMetricV31 або поля attackVector дає insufficient_data."""
    no_metrics_payload = copy.deepcopy(sample_payload)
    del no_metrics_payload["vulnerabilities"][0]["cve"]["metrics"]

    record_no_metrics = analysis.extract_record(no_metrics_payload, "CVE-2099-10001")
    report_no_metrics = analysis.build_report(
        record_no_metrics, "CVE-2099-10001", variant=1
    )
    assert report_no_metrics["decision"] == "insufficient_data"

    no_field_payload = copy.deepcopy(sample_payload)
    del no_field_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["attackVector"]

    record_no_field = analysis.extract_record(no_field_payload, "CVE-2099-10001")
    report_no_field = analysis.build_report(
        record_no_field, "CVE-2099-10001", variant=1
    )
    assert report_no_field["decision"] == "insufficient_data"
    assert report_no_field["score"] == 9.8
    assert report_no_field["observed"] is None


def test_primary_metric_has_priority_over_earlier_secondary(
    sample_payload: dict[str, Any],
) -> None:
    """Перевірити, що перша оцінка Primary має пріоритет над попередньою Secondary."""
    cve_obj = sample_payload["vulnerabilities"][0]["cve"]
    primary_metric = cve_obj["metrics"]["cvssMetricV31"][0]
    secondary_metric = {
        "source": "secondary@example.org",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
            "attackVector": "LOCAL",
            "baseScore": 2.5,
        },
    }
    cve_obj["metrics"]["cvssMetricV31"] = [secondary_metric, primary_metric]

    record = analysis.extract_record(sample_payload, "CVE-2099-10001")
    report = analysis.build_report(record, "CVE-2099-10001", variant=1)

    assert report["score_source"] == "nvd@nist.gov"
    assert report["score"] == 9.8
    assert report["observed"] == "NETWORK"
    assert report["decision"] == "review"


def test_fallback_to_first_metric_when_no_primary(
    sample_payload: dict[str, Any],
) -> None:
    """Перевірити вибір першої оцінки зі списку за відсутності запису типу Primary."""
    cve_obj = sample_payload["vulnerabilities"][0]["cve"]
    first_secondary = {
        "source": "first-secondary@example.org",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "attackVector": "NETWORK",
            "baseScore": 7.5,
        },
    }
    second_secondary = {
        "source": "second-secondary@example.org",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "attackVector": "LOCAL",
            "baseScore": 4.0,
        },
    }
    cve_obj["metrics"]["cvssMetricV31"] = [first_secondary, second_secondary]

    record = analysis.extract_record(sample_payload, "CVE-2099-10001")
    report = analysis.build_report(record, "CVE-2099-10001", variant=1)

    assert report["score_source"] == "first-secondary@example.org"
    assert report["score"] == 7.5
    assert report["decision"] == "review"


@pytest.mark.parametrize("invalid_vector", [None, 123, "INTERNET", "network", ""])
def test_invalid_attack_vector_raises_value_error(
    sample_payload: dict[str, Any],
    invalid_vector: Any,
) -> None:
    """Перевірити, що некоректний тип або недопустиме значення attackVector викликає ValueError."""
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["attackVector"] = invalid_vector

    record = analysis.extract_record(sample_payload, "CVE-2099-10001")
    with pytest.raises(ValueError):
        analysis.build_report(record, "CVE-2099-10001", variant=1)


@pytest.mark.parametrize(
    "invalid_score", [True, False, "9.8", -0.1, 10.1, float("nan"), float("inf")]
)
def test_invalid_base_score_raises_value_error(
    sample_payload: dict[str, Any],
    invalid_score: Any,
) -> None:
    """Перевірити, що bool, рядок, вихід за межі або нескінченне baseScore викликають ValueError."""
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["baseScore"] = invalid_score

    record = analysis.extract_record(sample_payload, "CVE-2099-10001")
    with pytest.raises(ValueError):
        analysis.build_report(record, "CVE-2099-10001", variant=1)


def test_mismatched_cve_id_raises_value_error(sample_payload: dict[str, Any]) -> None:
    """Перевірити, що невідповідність ідентифікатора CVE у відповіді викликає ValueError."""
    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, "CVE-2099-10002")
