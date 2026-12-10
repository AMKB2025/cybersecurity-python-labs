"""Модуль для синтаксичного розбору HTML-сторінок."""

from pathlib import Path
from typing import Any

from bs4 import BeautifulSoup

REQUIRED_PAGES = ("page_1.html", "page_2.html")


class PageStructureError(ValueError):
    """Виняток за відсутності потрібного контейнера або карток в HTML."""


def parse_page(html: str, source_file: str) -> list[dict[str, Any]]:
    """Виділяє первинні записи з тексту HTML без читання файлів і аналізу чисел."""
    soup = BeautifulSoup(html, "html.parser")
    # Шукаємо лише головний контейнер із вимірюваннями
    container = soup.select_one("main#measurements")
    if container is None:
        msg = f"У файлі {source_file} відсутній контейнер main#measurements."
        raise PageStructureError(msg)

    # Відбираємо всі картки спостережень усередині контейнера
    cards = container.select("article.measurement")
    if not cards:
        msg = f"У файлі {source_file} відсутні картки article.measurement."
        raise PageStructureError(msg)

    records: list[dict[str, Any]] = []
    for index, card in enumerate(cards, start=1):
        # Зчитуємо ідентифікатор картки з атрибута data-id
        raw_id = card.get("data-id")
        record_id = raw_id.strip() if isinstance(raw_id, str) else ""

        # Зчитуємо дату спостереження з атрибута datetime тегу time
        time_el = card.select_one("time")
        raw_dt = time_el.get("datetime") if time_el is not None else None
        observed_at = raw_dt.strip() if isinstance(raw_dt, str) else ""

        # Зчитуємо назву групи та первинні текстові значення x і y
        group_el = card.select_one(".group")
        group = group_el.get_text(" ", strip=True) if group_el is not None else ""

        x_el = card.select_one(".x")
        x_val = x_el.get_text(" ", strip=True) if x_el is not None else ""

        y_el = card.select_one(".y")
        y_val = y_el.get_text(" ", strip=True) if y_el is not None else ""

        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": record_id,
                "observed_at": observed_at,
                "group": group,
                "x": x_val,
                "y": y_val,
            }
        )
    return records


def load_raw_records(input_dir: Path) -> list[dict[str, Any]]:
    """Читає page_1.html та page_2.html у UTF-8 і об'єднує первинні записи."""
    if not input_dir.exists() or not input_dir.is_dir():
        msg = f"Каталог вхідних даних не знайдено: {input_dir}"
        raise FileNotFoundError(msg)

    all_records: list[dict[str, Any]] = []
    for page_name in REQUIRED_PAGES:
        page_path = input_dir / page_name
        if not page_path.is_file():
            msg = f"Відсутній обов'язковий вхідний файл: {page_path}"
            raise FileNotFoundError(msg)
        html = page_path.read_text(encoding="utf-8")
        all_records.extend(parse_page(html, page_name))
    return all_records
