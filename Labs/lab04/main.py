"""Інтерфейс командного рядка для отримання та аналізу записів NVD CVE."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from labs.lab04 import analysis, api_client
from shared import student

CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


class LocalFileError(Exception):
    """Виняток для помилок читання або декодування локального JSON-файлу."""


def load_response(path: str | Path) -> Any:
    """Прочитати та декодувати UTF-8 JSON-відповідь із локального файлу."""
    file_path = Path(path)
    try:
        raw_text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LocalFileError(
            f"Не вдалося прочитати локальний файл: {file_path}."
        ) from exc

    try:
        return json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise LocalFileError(f"Некоректний формат JSON у файлі: {file_path}.") from exc


def _validate_variant(variant: Any) -> int:
    """Перевірка, що VARIANT_NUMBER є цілим числом від 1 до 15 і не bool."""
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or not (1 <= variant <= 15)
    ):
        raise ValueError(
            "Номер варіанта у shared.student.VARIANT_NUMBER має бути числом від 1 до 15."
        )
    return variant


def _build_parser() -> argparse.ArgumentParser:
    """Створення та налаштування парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Отримання та аналіз запису CVE з NVD API 2.0 або локального JSON-файлу.",
    )
    parser.add_argument(
        "--cve",
        required=True,
        help="Ідентифікатор вразливості у форматі CVE-YYYY-NNNN.",
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Шлях до локального UTF-8 JSON-файлу з відповіддю NVD (без мережевих запитів).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Виконання основного сценарію CLI та повернення коду завершення (0, 1 або 2)."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        variant = _validate_variant(student.VARIANT_NUMBER)
    except ValueError as exc:
        print(f"Помилка конфігурації: {exc}", file=sys.stderr)
        return 2

    if not CVE_PATTERN.fullmatch(args.cve):
        print(
            "Помилка аргументів: параметр --cve повинен відповідати формату CVE-YYYY-NNNN (мінімум 4 цифри).",
            file=sys.stderr,
        )
        return 2

    try:
        if args.input is not None:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)

        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except (LocalFileError, api_client.ApiClientError, ValueError) as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
