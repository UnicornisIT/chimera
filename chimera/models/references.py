"""Учебные справочники и календарь: годы, периоды, программы и единые справочники."""

from __future__ import annotations

from datetime import date
from enum import StrEnum

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from chimera.core.db import Base, TimestampMixin, enum_column
from chimera.core.tenancy import OrgScoped
from chimera.models.organization import Division


class AcademicPeriodKind(StrEnum):
    SEMESTER = "semester"
    TRIMESTER = "trimester"
    MODULE = "module"
    PRACTICE = "practice"
    VACATION = "vacation"
    OTHER = "other"


class ReferenceKind(StrEnum):
    STUDY_FORM = "study_form"
    STUDY_BASIS = "study_basis"
    MOVEMENT_REASON = "movement_reason"
    SOCIAL_CATEGORY = "social_category"
    EVENT_TYPE = "event_type"
    INDIVIDUAL_WORK_CATEGORY = "individual_work_category"
    DORMITORY = "dormitory"
    ABSENCE_REASON = "absence_reason"
    POSITION = "position"


class AcademicYear(OrgScoped, TimestampMixin, Base):
    """Учебный год организации."""

    __tablename__ = "academic_years"
    __table_args__ = (
        UniqueConstraint("organization_id", "code"),
        CheckConstraint("start_date < end_date", name="date_order"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(120))
    start_date: Mapped[date] = mapped_column(Date)
    end_date: Mapped[date] = mapped_column(Date)
    is_current: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)

    periods: Mapped[list[AcademicPeriod]] = relationship(
        back_populates="academic_year",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="AcademicPeriod.start_date, AcademicPeriod.sort_order, AcademicPeriod.id",
    )

    def __repr__(self) -> str:
        return f"<AcademicYear {self.id} {self.code!r}>"


class AcademicPeriod(OrgScoped, TimestampMixin, Base):
    """Учебный период (семестр, триместр, модуль, практика, каникулы) внутри года."""

    __tablename__ = "academic_periods"
    __table_args__ = (
        UniqueConstraint("academic_year_id", "code"),
        CheckConstraint("start_date <= end_date", name="date_order"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    academic_year_id: Mapped[int] = mapped_column(
        ForeignKey("academic_years.id", ondelete="CASCADE"), index=True
    )
    code: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(120))
    kind: Mapped[AcademicPeriodKind] = mapped_column(
        enum_column(AcademicPeriodKind, "academic_period_kind")
    )
    start_date: Mapped[date] = mapped_column(Date)
    end_date: Mapped[date] = mapped_column(Date)
    sort_order: Mapped[int] = mapped_column(Integer, default=1)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)

    academic_year: Mapped[AcademicYear] = relationship(back_populates="periods")

    def __repr__(self) -> str:
        return f"<AcademicPeriod {self.id} y={self.academic_year_id} {self.code!r}>"


class AcademicProgram(OrgScoped, TimestampMixin, Base):
    """Специальность или направление подготовки с кодом и периодом действия."""

    __tablename__ = "academic_programs"
    __table_args__ = (UniqueConstraint("organization_id", "code"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(300))
    short_name: Mapped[str | None] = mapped_column(String(100))
    division_id: Mapped[int | None] = mapped_column(
        ForeignKey("divisions.id", ondelete="SET NULL"), index=True
    )
    qualification: Mapped[str | None] = mapped_column(String(200))
    valid_from: Mapped[date | None] = mapped_column(Date)
    valid_to: Mapped[date | None] = mapped_column(Date)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)

    division: Mapped[Division | None] = relationship()

    def __repr__(self) -> str:
        return f"<AcademicProgram {self.id} {self.code!r}>"


class ReferenceItem(OrgScoped, TimestampMixin, Base):
    """Универсальный элемент справочника организации."""

    __tablename__ = "reference_items"
    __table_args__ = (UniqueConstraint("organization_id", "kind", "code"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[ReferenceKind] = mapped_column(
        enum_column(ReferenceKind, "reference_kind"), index=True
    )
    code: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    sort_order: Mapped[int] = mapped_column(Integer, default=100)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)

    def __repr__(self) -> str:
        return f"<ReferenceItem {self.id} {self.kind.value}:{self.code!r}>"


__all__ = [
    "AcademicPeriod",
    "AcademicPeriodKind",
    "AcademicProgram",
    "AcademicYear",
    "ReferenceItem",
    "ReferenceKind",
]
