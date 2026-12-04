"""Маршрути для роботи з категоріями."""

import sqlite3
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, status

from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["Categories"])


@router.get(
    "",
    response_model=list[CategoryRead],
    summary="Отримати список усіх категорій",
    description="Повертає список категорій, відсортований за зростанням id.",
)
def get_categories() -> list[dict]:
    """Повернути всі зареєстровані категорії."""
    return repository.get_all_categories()


@router.post(
    "",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити нову категорію",
    responses={
        409: {"description": "Категорія з такою назвою вже існує"},
    },
)
def create_category(category: CategoryCreate) -> dict:
    """Створити нову категорію з валідацією унікальності назви."""
    if repository.get_category_by_name(category.name):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Категорія з назвою '{category.name}' уже існує.",
        )
    try:
        return repository.create_category(category)
    except sqlite3.IntegrityError as err:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Помилка обмеження унікальності категорії: {err}",
        ) from err


@router.delete(
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити порожню категорію",
    responses={
        404: {"description": "Категорію не знайдено"},
        409: {
            "description": "Неможливо видалити категорію, оскільки вона містить записи"
        },
    },
)
def delete_category(
    category_id: Annotated[
        int, Path(gt=0, description="Додатний числовий id категорії")
    ],
) -> None:
    """Видалити категорію за id за умови відсутності пов'язаних записів."""
    try:
        deleted = repository.delete_category(category_id)
        if not deleted:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Категорію з id {category_id} не знайдено.",
            )
    except sqlite3.IntegrityError as err:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Категорія містить пов'язані записи та не може бути видалена.",
        ) from err
