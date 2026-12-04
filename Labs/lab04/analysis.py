"""Перевірка структури даних NVD та аналіз за правилом індивідуального варіанта."""

import math
from typing import Any

VARIANT_RULES: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {"threshold": 7.0, "field": "confidentialityImpact", "expected": "HIGH"},
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"},
    12: {"threshold": 6.0, "field": "confidentialityImpact", "expected": "LOW"},
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}

ALLOWED_FIELD_VALUES: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}


def _check_condition(is_valid: bool, message: str) -> None:
    """Підняти ValueError, якщо умова валідації контракту даних не виконується."""
    if not is_valid:
        raise ValueError(message)


def _validate_optional_non_empty_str(container: dict[str, Any], key: str) -> str | None:
    """Перевірити, що необов'язковий ключ у словнику, якщо присутній, є непорожнім рядком."""
    if key not in container:
        return None
    value = container[key]
    _check_condition(
        isinstance(value, str) and bool(value.strip()),
        f"Поле '{key}' має бути непорожнім рядком.",
    )
    return value


def _validate_score(raw_score: Any) -> float:
    """Перевірити, що baseScore є скінченним числом (не bool) у діапазоні [0, 10]."""
    _check_condition(
        not isinstance(raw_score, bool) and isinstance(raw_score, (int, float)),
        "Поле 'baseScore' має бути числом.",
    )
    score = float(raw_score)
    _check_condition(
        math.isfinite(score) and 0.0 <= score <= 10.0,
        "Поле 'baseScore' має бути скінченним числом у межах від 0 до 10.",
    )
    return score


def _extract_english_description(cve_obj: dict[str, Any]) -> str | None:
    """Перевірити список descriptions і повернути перший непорожній опис англійською мовою."""
    if "descriptions" not in cve_obj:
        return None
    descriptions = cve_obj["descriptions"]
    _check_condition(
        isinstance(descriptions, list), "Поле 'descriptions' має бути списком."
    )

    selected_en: str | None = None
    for item in descriptions:
        _check_condition(
            isinstance(item, dict), "Елемент 'descriptions' має бути словником."
        )
        lang = item.get("lang")
        value = item.get("value")
        _check_condition(
            isinstance(lang, str) and isinstance(value, str),
            "Поля 'lang' та 'value' в описі мають бути рядками.",
        )
        if lang == "en" and value.strip() and selected_en is None:
            selected_en = value
    return selected_en


def _select_cvss_v31_metric(cve_obj: dict[str, Any]) -> dict[str, Any] | None:
    """Вибрати першу оцінку CVSS v3.1 типу Primary або перший доступний елемент списку."""
    if "metrics" not in cve_obj:
        return None
    metrics = cve_obj["metrics"]
    _check_condition(isinstance(metrics, dict), "Поле 'metrics' має бути словником.")

    if "cvssMetricV31" not in metrics:
        return None
    v31_list = metrics["cvssMetricV31"]
    _check_condition(
        isinstance(v31_list, list), "Поле 'cvssMetricV31' має бути списком."
    )

    if not v31_list:
        return None

    for entry in v31_list:
        _check_condition(
            isinstance(entry, dict), "Елемент 'cvssMetricV31' має бути словником."
        )

    for entry in v31_list:
        if entry.get("type") == "Primary":
            return entry

    return v31_list[0]


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевірити відповідь NVD API та повернути внутрішній запис CVE або None.

    Структура внутрішнього запису (або None, якщо список vulnerabilities порожній):
        {
            "cve_id": str,
            "vuln_status": str | None,
            "description": str | None,
            "metric": dict[str, Any] | None,  # Вибраний елемент cvssMetricV31
        }
    """
    _check_condition(
        isinstance(payload, dict), "Кореневий об'єкт відповіді має бути словником."
    )
    _check_condition(
        "vulnerabilities" in payload and isinstance(payload["vulnerabilities"], list),
        "Відповідь повинна містити список 'vulnerabilities'.",
    )

    vulnerabilities = payload["vulnerabilities"]
    if len(vulnerabilities) == 0:
        return None
    _check_condition(
        len(vulnerabilities) == 1,
        "Очікується нуль або один елемент у списку 'vulnerabilities'.",
    )

    wrapper = vulnerabilities[0]
    _check_condition(
        isinstance(wrapper, dict) and isinstance(wrapper.get("cve"), dict),
        "Елемент 'vulnerabilities' повинен містити словник 'cve'.",
    )

    cve_obj = wrapper["cve"]
    record_id = cve_obj.get("id")
    _check_condition(
        record_id == cve_id,
        f"Ідентифікатор запису '{record_id}' не збігається із запитаним '{cve_id}'.",
    )

    vuln_status = _validate_optional_non_empty_str(cve_obj, "vulnStatus")
    description = _extract_english_description(cve_obj)

    if vuln_status is None or vuln_status == "Rejected":
        metric = None
    else:
        metric = _select_cvss_v31_metric(cve_obj)

    return {
        "cve_id": record_id,
        "vuln_status": vuln_status,
        "description": description,
        "metric": metric,
    }


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосувати правило варіанта до внутрішнього запису та сформувати підсумковий словник звіту."""
    _check_condition(
        not isinstance(variant, bool)
        and isinstance(variant, int)
        and variant in VARIANT_RULES,
        "Номер варіанта має бути цілим числом від 1 до 15.",
    )

    rule = dict(VARIANT_RULES[variant])
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": "not_found",
    }

    if record is None:
        return report

    vuln_status = record.get("vuln_status")
    report["description"] = record.get("description")
    report["vuln_status"] = vuln_status

    if vuln_status == "Rejected":
        report["decision"] = "rejected"
        return report

    if vuln_status is None:
        report["decision"] = "insufficient_data"
        return report

    metric = record.get("metric")
    if metric is None:
        report["decision"] = "insufficient_data"
        return report

    _check_condition(
        isinstance(metric, dict) and isinstance(metric.get("cvssData"), dict),
        "Вибрана оцінка CVSS v3.1 повинна містити словник 'cvssData'.",
    )

    cvss_data = metric["cvssData"]
    score = _validate_score(cvss_data.get("baseScore"))

    cvss_version = _validate_optional_non_empty_str(cvss_data, "version")
    _check_condition(
        cvss_version is None or cvss_version == "3.1",
        f"Очікується версія CVSS '3.1', отримано '{cvss_version}'.",
    )

    vector = _validate_optional_non_empty_str(cvss_data, "vectorString")
    score_source = _validate_optional_non_empty_str(metric, "source")

    target_field: str = rule["field"]
    if target_field not in cvss_data:
        report["cvss_version"] = cvss_version
        report["score"] = score
        report["score_source"] = score_source
        report["vector"] = vector
        report["decision"] = "insufficient_data"
        return report

    observed_value = cvss_data[target_field]
    allowed_values = ALLOWED_FIELD_VALUES[target_field]
    _check_condition(
        isinstance(observed_value, str) and observed_value in allowed_values,
        f"Недопустиме значення '{observed_value}' для метрики '{target_field}'.",
    )

    report["cvss_version"] = cvss_version
    report["score"] = score
    report["score_source"] = score_source
    report["vector"] = vector
    report["observed"] = observed_value

    if score >= rule["threshold"] and observed_value == rule["expected"]:
        report["decision"] = "review"
    else:
        report["decision"] = "other"

    return report
