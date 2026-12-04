"""Маршрути для роботи із записами реєстру знахідок."""

import sqlite3
from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query, status

from labs.lab03 import repository
from labs.lab03.config import MAX_VALUE, MIN_VALUE
from labs.lab03.schemas import RecordCreate, RecordRead, RecordReplace, StatusType

router = APIRouter(prefix="/records", tags=["Records"])


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Отримати список записів із фільтрацією",
    description="Повертає записи з можливістю комбінування фільтрів за AND та пагінацією за id ASC.",
)
def list_records(
    category_id: Annotated[
        int | None, Query(gt=0, description="Фільтр за id категорії")
    ] = None,
    status_filter: Annotated[
        StatusType | None, Query(alias="status", description="Фільтр за статусом")
    ] = None,
    min_value: Annotated[
        float | None,
        Query(
            ge=MIN_VALUE,
            le=MAX_VALUE,
            description="Мінімальна оцінка небезпеки (value >= min_value)",
        ),
    ] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=120,
            description="Буквальний пошук підрядка в title (чутливий до регістру)",
        ),
    ] = None,
    limit: Annotated[
        int, Query(ge=1, le=100, description="Максимальна кількість записів")
    ] = 20,
    offset: Annotated[int, Query(ge=0, description="Кількість пропущених записів")] = 0,
) -> list[dict]:
    """Отримати відфільтровані записи."""
    return repository.get_records(
        category_id=category_id,
        status=status_filter,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати один запис за id",
    responses={404: {"description": "Запис не знайдено"}},
)
def get_record(
    record_id: Annotated[int, Path(gt=0, description="Ідентифікатор запису")],
) -> dict:
    """Отримати деталі запису за id."""
    record = repository.get_record_by_id(record_id)
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Запис з id {record_id} не знайдено.",
        )
    return record


@router.post(
    "",
    response_model=RecordRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити новий запис",
    responses={
        404: {"description": "Вказана категорія не існує"},
        409: {"description": "Запис із таким кодом уже існує"},
    },
)
def create_record(record: RecordCreate) -> dict:
    """Створити окремий запис."""
    if not repository.get_category_by_id(record.category_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Категорію з id {record.category_id} не знайдено.",
        )
    if repository.get_record_by_code(record.code):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Запис із кодом '{record.code}' уже існує.",
        )
    try:
        return repository.create_record(record)
    except sqlite3.IntegrityError as err:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Помилка цілісності даних: {err}",
        ) from err


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Повністю замінити наявний запис",
    responses={
        404: {"description": "Запис або категорію не знайдено"},
        409: {"description": "Код уже зайнятий іншим записом"},
    },
)
def replace_record(
    record: RecordReplace,
    record_id: Annotated[int, Path(gt=0, description="Ідентифікатор запису")],
) -> dict:
    """Повна заміна змінюваних полів запису."""
    existing_record = repository.get_record_by_id(record_id)
    if not existing_record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Запис з id {record_id} не знайдено.",
        )
    if not repository.get_category_by_id(record.category_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Категорію з id {record.category_id} не знайдено.",
        )

    code_owner = repository.get_record_by_code(record.code)
    if code_owner and code_owner["id"] != record_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Код '{record.code}' уже використовується іншим записом.",
        )

    updated = repository.replace_record(record_id, record)
    if not updated:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Запис з id {record_id} не знайдено.",
        )
    return updated


@router.delete(
    "/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити запис",
    responses={404: {"description": "Запис не знайдено"}},
)
def delete_record(
    record_id: Annotated[int, Path(gt=0, description="Ідентифікатор запису")],
) -> None:
    """Видалити запис за його id."""
    deleted = repository.delete_record(record_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Запис з id {record_id} не знайдено.",
        )


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
    summary="Пакетне створення записів",
    responses={
        404: {
            "description": "Один або більше записів посилаються на неіснуючу категорію"
        },
        409: {"description": "Дублікат коду в межах пакета або в базі"},
        422: {"description": "Некоректний розмір пакета або невалідні поля"},
    },
)
def create_records_bulk(
    records: Annotated[
        list[RecordCreate],
        Body(min_length=1, max_length=100, description="Масив записів (від 1 до 100)"),
    ],
) -> list[dict]:
    """Атомарне додавання масиву записів в одній транзакції."""
    codes_seen = set()
    for rec in records:
        if rec.code in codes_seen:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Дублікат коду '{rec.code}' всередині переданого пакета.",
            )
        codes_seen.add(rec.code)

        if not repository.get_category_by_id(rec.category_id):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Категорію з id {rec.category_id} для запису '{rec.code}' не знайдено.",
            )

        if repository.get_record_by_code(rec.code):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Запис із кодом '{rec.code}' уже існує в базі.",
            )

    try:
        return repository.create_records_bulk(records)
    except sqlite3.IntegrityError as err:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Помилка транзакції пакетного додавання: {err}",
        ) from err
