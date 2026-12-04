"""Початкове заповнення SQLite-бази навчальними даними."""

import json
import logging
import sqlite3
from contextlib import closing
from pathlib import Path

from labs.lab03.database import get_connection, initialize_database

logger = logging.getLogger(__name__)
SEED_DATA_PATH = Path(__file__).resolve().parent / "data" / "seed.json"


def seed_database() -> bool:
    """Заповнити базу початковими категоріями та записами з файлу seed.json.

    Повертає True, якщо дані були успішно додані, або False, якщо база вже непорожня.
    """
    initialize_database()

    if not SEED_DATA_PATH.exists():
        raise FileNotFoundError(f"Файл початкових даних не знайдено: {SEED_DATA_PATH}")

    with open(SEED_DATA_PATH, encoding="utf-8") as f:
        payload = json.load(f)

    categories = payload.get("categories", [])
    records = payload.get("records", [])

    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM categories")
        count_cat = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM records")
        count_rec = cursor.fetchone()[0]

        if count_cat > 0 or count_rec > 0:
            print(
                f"База даних уже містить дані ({count_cat} категорій, {count_rec} записів). Заповнення пропущено."
            )
            return False

        try:
            with conn:
                conn.executemany(
                    "INSERT INTO categories (id, name) VALUES (?, ?)",
                    [(cat["id"], cat["name"]) for cat in categories],
                )
                conn.executemany(
                    """
                    INSERT INTO records (code, title, category_id, value, status)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            rec["code"],
                            rec["title"],
                            rec["category_id"],
                            rec["value"],
                            rec["status"],
                        )
                        for rec in records
                    ],
                )
            print(
                f"Успішно імпортовано: {len(categories)} категорій та {len(records)} записів."
            )
            return True
        except sqlite3.IntegrityError as err:
            logger.error("Помилка цілісності під час імпорту: %s", err)
            print(f"Помилка заповнення бази (зміни скасовано): {err}")
            raise


if __name__ == "__main__":
    seed_database()
