"""HTTP-клієнт для виконання запитів до API NVD CVE 2.0."""

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT: tuple[float, float] = (3.05, 10)


class ApiClientError(Exception):
    """Виникає, якщо під час виклику API трапляється помилка HTTP, мережева помилка або помилка декодування JSON."""


def build_headers() -> dict[str, str]:
    """Формує заголовки запиту, включно з apiKey, якщо змінна NVD_API_KEY встановлена та не є порожньою."""
    headers: dict[str, str] = {"Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY")
    if api_key is not None and api_key.strip():
        headers["apiKey"] = api_key.strip()
    return headers


def fetch_response(cve_id: str) -> Any:
    """Отримує дані одного запису CVE з API NVD."""
    headers = build_headers()
    try:
        response = requests.get(
            NVD_API_URL,
            params={"cveId": cve_id},
            headers=headers,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
        )
        response.raise_for_status()
    except requests.exceptions.Timeout as exc:
        raise ApiClientError("Час очікування відповіді від NVD API вичерпано.") from exc
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        raise ApiClientError(
            f"Помилка HTTP від NVD API (код статусу: {status})."
        ) from exc
    except requests.exceptions.RequestException as exc:
        raise ApiClientError("Помилка мережевого з'єднання з NVD API.") from exc

    if response.status_code != 200:
        raise ApiClientError(
            f"Неочікуваний код статусу від NVD API: {response.status_code}."
        )

    try:
        return response.json()
    except (requests.exceptions.JSONDecodeError, ValueError) as exc:
        raise ApiClientError("Некоректний формат JSON у відповіді NVD API.") from exc
