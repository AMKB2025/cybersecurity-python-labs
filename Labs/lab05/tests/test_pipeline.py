"""Автоматизовані перевірки pytest."""

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from labs.lab05.analysis import (
    AnalysisError,
    analyze_records,
    clean_records,
    compute_correlation,
)
from labs.lab05.main import main
from labs.lab05.parsing import PageStructureError, parse_page


def test_parse_page_ignores_outside_elements() -> None:
    """Картка в контейнері потрапляє до списку, а елемент поза ним пропускається."""
    html = """
    <!doctype html>
    <html>
      <body>
        <aside>
          <article class="measurement" data-id="OUTSIDE-1">
            <time datetime="2026-10-19">2026-10-19</time>
            <span class="group">group-1</span>
            <span class="x">999</span>
            <span class="y">999999</span>
          </article>
        </aside>
        <main id="measurements">
          <article class="measurement featured" data-id="V01-001">
            <h2>Спостереження <span>1</span></h2>
            <time datetime="2026-10-19">Дата: 2026-10-19</time>
            <span class="group"> group-1 </span>
            <span class="x"> 0 </span>
            <span class="y"> 50,00 </span>
          </article>
        </main>
      </body>
    </html>
    """
    records = parse_page(html, "page_1.html")
    assert records == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "V01-001",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "0",
            "y": "50,00",
        }
    ]


def test_parse_page_missing_container_raises() -> None:
    """Відсутність контейнера main#measurements викликає PageStructureError."""
    with pytest.raises(PageStructureError):
        parse_page("<html><body><div>Без контейнера</div></body></html>", "page_1.html")


def test_cleaning_rules_comma_missing_and_invalid_values() -> None:
    """Десяткова кома перетворюється, пропуск y зберігається, помилка відхиляється."""
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "V01-001",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "12,5",
                "y": "50,00",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "V01-002",
                "observed_at": "2026-10-19",
                "group": "group-2",
                "x": "20",
                "y": "—",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "V01-003",
                "observed_at": "2026-10-19",
                "group": "group-3",
                "x": "30",
                "y": "помилка",
            },
            {
                "source_file": "page_1.html",
                "card_index": 4,
                "record_id": "V01-004",
                "observed_at": "2026-02-30",
                "group": "group-4",
                "x": "40",
                "y": "100",
            },
        ]
    )

    clean_df, rejected_df, quality = clean_records(raw_df)
    assert quality == {
        "raw_count": 4,
        "rejected_count": 2,
        "duplicate_count": 0,
        "clean_count": 2,
        "missing_y_count": 1,
    }
    assert clean_df["x"].tolist() == [12.5, 20.0]
    assert clean_df["y"].iloc[0] == pytest.approx(50.0)
    assert np.isnan(clean_df["y"].iloc[1])
    assert rejected_df["record_id"].tolist() == ["V01-003", "V01-004"]


def test_duplicate_record_ids_keep_first_valid() -> None:
    """Зберігається перший придатний запис, а дублікат рахується окремо."""
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "V01-001",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10",
                "y": "100",
            },
            {
                "source_file": "page_2.html",
                "card_index": 5,
                "record_id": "V01-001",
                "observed_at": "2026-10-20",
                "group": "group-1",
                "x": "99",
                "y": "999",
            },
        ]
    )

    clean_df, rejected_df, quality = clean_records(raw_df)
    assert rejected_df.empty
    assert quality["duplicate_count"] == 1
    assert quality["clean_count"] == 1
    assert clean_df.iloc[0]["source_file"] == "page_1.html"
    assert clean_df.iloc[0]["card_index"] == 1
    assert clean_df.iloc[0]["y"] == pytest.approx(100.0)


def test_control_example_section_6_2() -> None:
    """Перевіряє точні значення контрольного прикладу з розділу 6.2."""
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "T-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "1",
                "y": "10",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "T-2",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "2",
                "y": "",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "T-3",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "3",
                "y": "30",
            },
        ]
    )

    result = analyze_records(raw_df, threshold=30, variant=1)
    assert result.summary == {
        "variant": 1,
        "threshold": 30,
        "quality": {
            "raw_count": 3,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 3,
            "missing_y_count": 1,
        },
        "numpy_summary": {
            "mean_y": 20.0,
            "std_y": 10.0,
        },
        "correlation": {
            "overall": {"pairs": 2, "r": None, "status": "insufficient_data"},
            "by_group": {
                "group-1": {"pairs": 2, "r": None, "status": "insufficient_data"}
            },
        },
    }
    row = result.group_summary_df.iloc[0]
    assert row["group"] == "group-1"
    assert row["rows"] == 3
    assert row["known_y"] == 2
    assert row["missing_y"] == 1
    assert row["mean_y"] == pytest.approx(20.0)
    assert row["median_y"] == pytest.approx(20.0)
    assert row["above_count"] == 1


def test_negative_linear_correlation() -> None:
    """Парні спостереження x=[1, 2, 3], y=[3, 2, 1] дають r приблизно -1."""
    df = pd.DataFrame({"x": [1.0, 2.0, 3.0], "y": [3.0, 2.0, 1.0]})
    corr = compute_correlation(df)
    assert corr["status"] == "ok"
    assert corr["pairs"] == 3
    assert corr["r"] == pytest.approx(-1.0)


def test_constant_input_correlation() -> None:
    """Сталий стовпець повертає статус constant_input та r=None."""
    df = pd.DataFrame({"x": [100.0, 100.0, 100.0], "y": [200.0, 400.0, 600.0]})
    corr = compute_correlation(df)
    assert corr == {"pairs": 3, "r": None, "status": "constant_input"}


def test_all_missing_y_edge_case() -> None:
    """Якщо всі придатні y пропущені, статистики дорівнюють None."""
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "M-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10",
                "y": "",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "M-2",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "20",
                "y": "—",
            },
        ]
    )
    result = analyze_records(raw_df, threshold=1000, variant=1)
    assert result.summary["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert result.summary["correlation"]["overall"] == {
        "pairs": 0,
        "r": None,
        "status": "insufficient_data",
    }
    row = result.group_summary_df.iloc[0]
    assert np.isnan(row["mean_y"])
    assert np.isnan(row["median_y"])
    assert row["above_count"] == 0


def test_cli_refuses_non_empty_output_dir(tmp_path: Path) -> None:
    """CLI завершується з кодом 1 без перезапису, якщо output_dir непорожній."""
    in_dir = tmp_path / "in"
    in_dir.mkdir()
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "existing.txt").write_text("keep", encoding="utf-8")

    exit_code = main(["--input-dir", str(in_dir), "--output-dir", str(out_dir)])
    assert exit_code == 1
    assert (out_dir / "existing.txt").read_text(encoding="utf-8") == "keep"


def test_no_valid_rows_raises_analysis_error() -> None:
    """Набір без жодного придатного рядка викликає AnalysisError."""
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10",
                "y": "20",
            }
        ]
    )
    with pytest.raises(AnalysisError):
        analyze_records(raw_df)
