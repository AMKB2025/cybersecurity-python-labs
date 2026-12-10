"""Точка входу командного рядка для лабораторної роботи №5."""

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import (
    DEFAULT_THRESHOLD,
    AnalysisError,
    AnalysisResult,
    analyze_records,
)
from labs.lab05.parsing import PageStructureError, load_raw_records
from shared.student import VARIANT_NUMBER


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        description="Парсинг HTML-карток та аналітичний звіт (ЛР №5).",
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="Каталог із вхідними файлами page_1.html та page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Новий або порожній каталог для збереження результатів",
    )
    return parser


def validate_output_dir(output_dir: Path) -> None:
    """Перевіряє, що цільовий каталог не існує або є порожнім."""
    if not output_dir.exists():
        return
    if not output_dir.is_dir():
        msg = f"Цільовий шлях не є каталогом: {output_dir}"
        raise FileExistsError(msg)
    if any(output_dir.iterdir()):
        msg = (
            f"Каталог результатів непорожній ({output_dir}). "
            "Вкажіть новий або порожній каталог, щоб не перезаписати дані."
        )
        raise FileExistsError(msg)


def write_outputs(output_dir: Path, result: AnalysisResult) -> None:
    """Записує чотири вихідні файли звіту у кодуванні UTF-8."""
    output_dir.mkdir(parents=True, exist_ok=True)
    clean_path = output_dir / "clean.csv"
    rejected_path = output_dir / "rejected.csv"
    group_path = output_dir / "group_summary.csv"
    summary_path = output_dir / "summary.json"

    result.clean_df.to_csv(clean_path, index=False, na_rep="", encoding="utf-8")
    result.rejected_df.to_csv(rejected_path, index=False, na_rep="", encoding="utf-8")
    result.group_summary_df.to_csv(group_path, index=False, na_rep="", encoding="utf-8")
    json_text = json.dumps(
        result.summary,
        ensure_ascii=False,
        indent=2,
        allow_nan=False,
    )
    summary_path.write_text(f"{json_text}\n", encoding="utf-8")


def run_pipeline(input_dir: Path, output_dir: Path) -> AnalysisResult:
    """Перевіряє каталоги, зчитує й аналізує дані та зберігає результати."""
    validate_output_dir(output_dir)
    raw_records = load_raw_records(input_dir)
    raw_df = pd.DataFrame(raw_records)
    result = analyze_records(
        raw_df,
        threshold=DEFAULT_THRESHOLD,
        variant=VARIANT_NUMBER,
    )
    try:
        write_outputs(output_dir, result)
    except OSError as exc:
        msg = (
            f"Не вдалося записати вихідні файли до {output_dir} "
            f"(результат може бути неповним): {exc}"
        )
        raise OSError(msg) from exc
    return result


def main(argv: list[str] | None = None) -> int:
    """Розбирає аргументи CLI та запускає конвеєр обробки ЛР №5."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = run_pipeline(args.input_dir, args.output_dir)
    except (
        FileNotFoundError,
        FileExistsError,
        UnicodeDecodeError,
        PageStructureError,
        AnalysisError,
        OSError,
    ) as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 1

    quality = result.summary["quality"]
    print(
        f"Готово (варіант {VARIANT_NUMBER}): збережено 4 файли у {args.output_dir}. "
        f"Чистих записів: {quality['clean_count']}, "
        f"відхилено: {quality['rejected_count']}, "
        f"дублікатів: {quality['duplicate_count']}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
