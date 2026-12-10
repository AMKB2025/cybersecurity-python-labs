"""Очищення даних, групові зведення та кореляційний аналіз."""

import math
import re
from dataclasses import dataclass
from datetime import date
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

from shared.student import VARIANT_NUMBER

# Поріг відбору T (ціна товару від 1000 грн включно)
VARIANT_THRESHOLDS: dict[int, float] = {
    1: 1000.0,
}

DEFAULT_THRESHOLD = VARIANT_THRESHOLDS[VARIANT_NUMBER]
VALID_GROUPS = frozenset({"group-1", "group-2", "group-3", "group-4"})
ALLOWED_MISSING_Y = frozenset({"", "—"})
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")

RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]
REJECTED_COLUMNS = [*RAW_COLUMNS, "reason"]
GROUP_SUMMARY_COLUMNS = [
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
]


class AnalysisError(ValueError):
    """Виняток у разі помилки обчислень або відсутності придатних даних."""


@dataclass(slots=True)
class AnalysisResult:
    """Контейнер із підсумковими таблицями та словником звіту."""

    clean_df: pd.DataFrame
    rejected_df: pd.DataFrame
    group_summary_df: pd.DataFrame
    summary: dict[str, Any]


def _is_valid_calendar_date(value: str) -> bool:
    """Перевіряє, чи є рядок реальною календарною датою у форматі YYYY-MM-DD."""
    if not DATE_PATTERN.match(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _parse_non_negative_number(raw_value: str) -> float | None:
    """Перетворює рядок на скінченне невід'ємне число або повертає None."""
    normalized = raw_value.strip().replace(",", ".")
    if not normalized or "_" in normalized:
        return None
    try:
        parsed = float(normalized)
    except ValueError:
        return None
    if not math.isfinite(parsed) or parsed < 0.0:
        return None
    return parsed


def clean_records(
    raw_df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    """Застосовує правила валідації, відхилення та дедуплікації."""
    missing_cols = [col for col in RAW_COLUMNS if col not in raw_df.columns]
    if missing_cols:
        msg = f"У первинній таблиці відсутні стовпці: {', '.join(missing_cols)}"
        raise AnalysisError(msg)

    valid_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []

    for row in raw_df[RAW_COLUMNS].to_dict(orient="records"):
        record_id = str(row["record_id"]).strip()
        observed_at = str(row["observed_at"]).strip()
        group = str(row["group"]).strip()
        x_raw = str(row["x"]).strip()
        y_raw = str(row["y"]).strip()

        reason: str | None = None
        x_num: float | None = None
        y_num: float = np.nan

        # 1. Перевірка обов'язкових полів: record_id, дати та назви групи
        if not record_id:
            reason = "Порожній або відсутній ідентифікатор record_id"
        elif not _is_valid_calendar_date(observed_at):
            reason = f"Некоректна дата observed_at: '{observed_at}'"
        elif group not in VALID_GROUPS:
            reason = f"Неприпустиме значення групи: '{group}'"
        else:
            # 2. Перевірка та перетворення числових ознак x (обов'язкова) та y
            x_num = _parse_non_negative_number(x_raw)
            if x_num is None:
                reason = f"Некоректне значення x: '{x_raw}'"
            elif y_raw not in ALLOWED_MISSING_Y:
                parsed_y = _parse_non_negative_number(y_raw)
                if parsed_y is None:
                    reason = f"Некоректне значення y: '{y_raw}'"
                else:
                    y_num = parsed_y

        # 3. Розподіл на відхилені та придатні записи
        if reason is not None:
            rejected_record = {col: row[col] for col in RAW_COLUMNS}
            rejected_record["reason"] = reason
            rejected_rows.append(rejected_record)
        else:
            valid_rows.append(
                {
                    "source_file": row["source_file"],
                    "card_index": int(row["card_index"]),
                    "record_id": record_id,
                    "observed_at": observed_at,
                    "group": group,
                    "x": float(x_num),
                    "y": float(y_num),
                }
            )

    rejected_df = pd.DataFrame(rejected_rows, columns=REJECTED_COLUMNS)
    valid_df = pd.DataFrame(valid_rows, columns=RAW_COLUMNS)
    if not valid_df.empty:
        valid_df["x"] = valid_df["x"].astype("float64")
        valid_df["y"] = valid_df["y"].astype("float64")

    # 4. Видалення дублікатів за record_id зі збереженням першої появи
    before_dedup = len(valid_df)
    clean_df = valid_df.drop_duplicates(subset=["record_id"], keep="first").reset_index(
        drop=True
    )
    duplicate_count = before_dedup - len(clean_df)

    raw_count = len(raw_df)
    rejected_count = len(rejected_df)
    clean_count = len(clean_df)
    missing_y_count = int(clean_df["y"].isna().sum()) if clean_count > 0 else 0

    # Перевірка рівності кількості записів на всіх етапах очищення
    if raw_count != rejected_count + duplicate_count + clean_count:
        msg = "Порушено баланс кількості рядків під час очищення."
        raise AnalysisError(msg)

    quality = {
        "raw_count": raw_count,
        "rejected_count": rejected_count,
        "duplicate_count": duplicate_count,
        "clean_count": clean_count,
        "missing_y_count": missing_y_count,
    }
    return clean_df, rejected_df, quality


def build_group_summary(
    clean_df: pd.DataFrame,
    threshold: float = DEFAULT_THRESHOLD,
) -> pd.DataFrame:
    """Формує групове зведення за ознакою group та рахує записи з y >= T."""
    if clean_df.empty:
        return pd.DataFrame(columns=GROUP_SUMMARY_COLUMNS)

    grouped = clean_df.groupby("group", sort=True)
    rows_series = grouped.size()
    known_series = grouped["y"].count()

    summary_rows: list[dict[str, Any]] = []
    for group_name in rows_series.index:
        group_values = clean_df.loc[clean_df["group"] == group_name, "y"].dropna()
        total_rows = int(rows_series.loc[group_name])
        known_y = int(known_series.loc[group_name])
        missing_y = total_rows - known_y

        if known_y > 0:
            mean_y: float = float(group_values.mean())
            median_y: float = float(group_values.median())
            above_count = int((group_values >= threshold).sum())
        else:
            mean_y = np.nan
            median_y = np.nan
            above_count = 0

        summary_rows.append(
            {
                "group": group_name,
                "rows": total_rows,
                "known_y": known_y,
                "missing_y": missing_y,
                "mean_y": mean_y,
                "median_y": median_y,
                "above_count": above_count,
            }
        )

    return (
        pd.DataFrame(summary_rows, columns=GROUP_SUMMARY_COLUMNS)
        .sort_values("group", ascending=True)
        .reset_index(drop=True)
    )


def compute_numpy_summary(clean_df: pd.DataFrame) -> dict[str, float | None]:
    """Обчислює загальне середнє та стандартне відхилення (ddof=0) відомих y."""
    known_y = clean_df["y"].dropna().to_numpy(dtype=np.float64)
    if known_y.size == 0:
        return {"mean_y": None, "std_y": None}

    if not np.all(np.isfinite(known_y)):
        msg = "Виявлено нескінченні значення у стовпці y."
        raise AnalysisError(msg)

    mean_y = float(np.mean(known_y))
    std_y = float(np.std(known_y, ddof=0))
    if not (math.isfinite(mean_y) and math.isfinite(std_y)):
        msg = "Помилка обчислення середнього або стандартного відхилення NumPy."
        raise AnalysisError(msg)

    return {"mean_y": mean_y, "std_y": std_y}


def compute_correlation(df: pd.DataFrame) -> dict[str, Any]:
    """Обчислює кореляцію Пірсона на повних парах (x, y) із перевіркою меж."""
    # Відбираємо лише рядки, де відомі обидва значення x та y
    complete_pairs = df.loc[df["x"].notna() & df["y"].notna()]
    pairs_count = len(complete_pairs)
    if pairs_count < 3:
        return {"pairs": pairs_count, "r": None, "status": "insufficient_data"}

    x_arr = complete_pairs["x"].to_numpy(dtype=np.float64)
    y_arr = complete_pairs["y"].to_numpy(dtype=np.float64)
    # Перевіряємо, чи не є один зі стовпців сталим
    if np.ptp(x_arr) == 0.0 or np.ptp(y_arr) == 0.0:
        return {"pairs": pairs_count, "r": None, "status": "constant_input"}

    result = stats.pearsonr(x_arr, y_arr)
    r_value = float(result.statistic)
    if not math.isfinite(r_value):
        msg = "Коефіцієнт кореляції Пірсона повернув нескінченне або NaN значення."
        raise AnalysisError(msg)

    return {"pairs": pairs_count, "r": r_value, "status": "ok"}


def analyze_records(
    raw_df: pd.DataFrame,
    threshold: float = DEFAULT_THRESHOLD,
    variant: int = VARIANT_NUMBER,
) -> AnalysisResult:
    """Виконує повний цикл очищення, агрегування та кореляційного аналізу."""
    clean_df, rejected_df, quality = clean_records(raw_df)
    if quality["clean_count"] == 0:
        msg = "Після очищення не залишилося жодного придатного рядка."
        raise AnalysisError(msg)

    group_summary_df = build_group_summary(clean_df, threshold=threshold)
    numpy_summary = compute_numpy_summary(clean_df)
    overall_corr = compute_correlation(clean_df)

    by_group_corr: dict[str, dict[str, Any]] = {}
    for group_name in sorted(clean_df["group"].unique()):
        group_slice = clean_df.loc[clean_df["group"] == group_name]
        by_group_corr[group_name] = compute_correlation(group_slice)

    summary = {
        "variant": int(variant),
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary,
        "correlation": {
            "overall": overall_corr,
            "by_group": by_group_corr,
        },
    }
    return AnalysisResult(
        clean_df=clean_df,
        rejected_df=rejected_df,
        group_summary_df=group_summary_df,
        summary=summary,
    )
