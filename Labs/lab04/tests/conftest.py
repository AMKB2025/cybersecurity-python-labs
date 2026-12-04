"""Конфігурація pytest та фікстури ізоляції тестового середовища."""

import pytest


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Видалити змінну NVD_API_KEY і заблокувати реальні мережеві запити через Requests."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")
