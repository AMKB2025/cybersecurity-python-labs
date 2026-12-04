"""Pydantic-моделі запитів і відповідей для FastAPI"""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

StatusType = Literal["new", "in_progress", "done"]


class CategoryBase(BaseModel):
    """Базова схема категорії."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )
    name: str = Field(min_length=2, max_length=40, description="Назва категорії")


class CategoryCreate(CategoryBase):
    """Схема створення нової категорії."""


class CategoryRead(CategoryBase):
    """Схема відповіді для категорії з id."""

    id: int = Field(gt=0, description="Унікальний ідентифікатор")


class RecordCreate(BaseModel):
    """Схема створення та повної заміни запису."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )
    code: str = Field(min_length=3, max_length=40, description="Унікальний шифр запису")
    title: str = Field(min_length=3, max_length=120, description="Опис знахідки")
    category_id: int = Field(gt=0, description="Ідентифікатор наявної категорії")
    value: float = Field(
        ge=0.0,
        le=10.0,
        allow_inf_nan=False,
        description="Оцінка небезпеки від 0 до 10",
    )
    status: StatusType = Field(description="Стан опрацювання знахідки")


class RecordReplace(RecordCreate):
    """Схема заміни запису для PUT-запиту (усі поля обов'язкові)."""


class RecordRead(RecordCreate):
    """Схема відповіді із системними та пов'язаними полями."""

    id: int = Field(gt=0, description="Унікальний ідентифікатор запису")
    category_name: str = Field(description="Назва прив'язаної категорії")


class StudentInfo(BaseModel):
    """Схема інформації про студента."""

    student_name: str
    group_name: str
    variant_number: int
