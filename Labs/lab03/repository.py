"""Шар доступу до даних (Repository) з параметризованими SQL-запитами."""

import sqlite3
from contextlib import closing
from typing import Any

from labs.lab03.database import get_connection
from labs.lab03.schemas import CategoryCreate, RecordCreate, RecordReplace


def get_all_categories() -> list[dict[str, Any]]:
    """Отримати список усіх категорій за зростанням id."""
    with closing(get_connection()) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT id, name FROM categories ORDER BY id ASC")
        return [dict(row) for row in cursor.fetchall()]


def get_category_by_id(category_id: int) -> dict[str, Any] | None:
    """Отримати категорію за id або None."""
    with closing(get_connection()) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT id, name FROM categories WHERE id = ?", (category_id,))
        row = cursor.fetchone()
        return dict(row) if row else None


def get_category_by_name(name: str) -> dict[str, Any] | None:
    """Отримати категорію за назвою або None."""
    with closing(get_connection()) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT id, name FROM categories WHERE name = ?", (name,))
        row = cursor.fetchone()
        return dict(row) if row else None


def create_category(category: CategoryCreate) -> dict[str, Any]:
    """Створити нову категорію."""
    with closing(get_connection()) as conn:
        with conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO categories (name) VALUES (?)", (category.name,))
            new_id = cursor.lastrowid
        return {"id": new_id, "name": category.name}


def delete_category(category_id: int) -> bool:
    """Видалити порожню категорію за id.

    Якщо категорія містить записи, буде викликано sqlite3.IntegrityError через FOREIGN KEY RESTRICT.
    """
    with closing(get_connection()) as conn, conn:
        cursor = conn.cursor()
        # Перевіряємо чи існує
        cursor.execute("SELECT id FROM categories WHERE id = ?", (category_id,))
        if not cursor.fetchone():
            return False
        cursor.execute("DELETE FROM categories WHERE id = ?", (category_id,))
        return True


def get_record_by_id(record_id: int) -> dict[str, Any] | None:
    """Отримати один запис за його id разом із назвою категорії."""
    with closing(get_connection()) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT r.id, r.code, r.title, r.category_id, r.value, r.status, c.name AS category_name
            FROM records r
            JOIN categories c ON r.category_id = c.id
            WHERE r.id = ?
            """,
            (record_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None


def get_record_by_code(code: str) -> dict[str, Any] | None:
    """Отримати запис за кодом."""
    with closing(get_connection()) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT id, code FROM records WHERE code = ?", (code,))
        row = cursor.fetchone()
        return dict(row) if row else None


def get_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Отримати список записів із фільтрами та пагінацією."""
    conditions = []
    params: list[Any] = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)

    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)

    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)

    if q is not None and len(q) > 0:
        # Безпечний підрядок з урахуванням регістру без шаблонів % та _
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""

    query = f"""
        SELECT r.id, r.code, r.title, r.category_id, r.value, r.status, c.name AS category_name
        FROM records r
        JOIN categories c ON r.category_id = c.id
        {where_clause}
        ORDER BY r.id ASC
        LIMIT ? OFFSET ?
    """
    params.extend([limit, offset])

    with closing(get_connection()) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(query, tuple(params))
        return [dict(row) for row in cursor.fetchall()]


def create_record(record: RecordCreate) -> dict[str, Any]:
    """Додати один запис."""
    with closing(get_connection()) as conn, conn:
        cursor = conn.cursor()
        cursor.execute(
            """
                INSERT INTO records (code, title, category_id, value, status)
                VALUES (?, ?, ?, ?, ?)
                """,
            (
                record.code,
                record.title,
                record.category_id,
                record.value,
                record.status,
            ),
        )
        new_id = cursor.lastrowid
    return get_record_by_id(new_id)  # type: ignore[return-value]


def replace_record(record_id: int, record: RecordReplace) -> dict[str, Any] | None:
    """Повністю замінити змінювані поля наявного запису."""
    with closing(get_connection()) as conn, conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM records WHERE id = ?", (record_id,))
        if not cursor.fetchone():
            return None

        cursor.execute(
            """
                UPDATE records
                SET code = ?, title = ?, category_id = ?, value = ?, status = ?
                WHERE id = ?
                """,
            (
                record.code,
                record.title,
                record.category_id,
                record.value,
                record.status,
                record_id,
            ),
        )
    return get_record_by_id(record_id)


def delete_record(record_id: int) -> bool:
    """Видалити запис за id."""
    with closing(get_connection()) as conn, conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM records WHERE id = ?", (record_id,))
        return cursor.rowcount > 0


def create_records_bulk(records: list[RecordCreate]) -> list[dict[str, Any]]:
    """Пакетне додавання записів в одній неподільній транзакції."""
    with closing(get_connection()) as conn, conn:
        cursor = conn.cursor()
        created_ids = []
        for r in records:
            cursor.execute(
                """
                    INSERT INTO records (code, title, category_id, value, status)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                (r.code, r.title, r.category_id, r.value, r.status),
            )
            created_ids.append(cursor.lastrowid)

    # Отримуємо сформовані записи після успішного коміту транзакції
    result = []
    for item_id in created_ids:
        rec = get_record_by_id(item_id)
        if rec:
            result.append(rec)
    return result
