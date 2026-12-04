"""Головний модуль FastAPI-застосунку"""

import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03.config import (
    ALERT_THRESHOLD,
    DOMAIN_DESCRIPTION,
    DOMAIN_TITLE,
    VALUE_UNIT,
)
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from labs.lab03.schemas import StudentInfo
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("lab03")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Контекст життєвого циклу застосунку: ініціалізація схеми БД."""
    logger.info("Ініціалізація структури бази даних...")
    initialize_database()
    yield
    logger.info("Завершення роботи застосунку.")


app = FastAPI(
    title=f"ЛР №3: {DOMAIN_TITLE}",
    description=(
        f"{DOMAIN_DESCRIPTION}\n\n"
        f"- **Одиниця вимірювання (unit)**: `{VALUE_UNIT}` (діапазон 0.0 - 10.0)\n"
        f"- **Поріг попередження (threshold)**: `{ALERT_THRESHOLD}`"
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.get(
    "/ping",
    summary="Перевірка доступності сервісу",
    tags=["Service"],
)
def ping() -> dict[str, str]:
    """Службовий маршрут для моніторингу працездатності API."""
    return {"status": "ok"}


@app.get(
    "/student",
    response_model=StudentInfo,
    summary="Дані про автора лабораторної роботи",
    tags=["Service"],
)
def student() -> dict:
    """Повернути інформацію про студента з модуля shared/student.py."""
    return {
        "student_name": STUDENT_NAME,
        "group_name": GROUP_NAME,
        "variant_number": VARIANT_NUMBER,
    }
