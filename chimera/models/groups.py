"""Учебные группы и история назначений кураторов."""

from __future__ import annotations

from datetime import date

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from chimera.core.db import Base, TimestampMixin
from chimera.core.tenancy import OrgScoped
from chimera.models.organization import Division
from chimera.models.references import AcademicProgram, ReferenceItem
from chimera.models.user import User


class StudyGroup(OrgScoped, TimestampMixin, Base):
    """Учебная группа организации.

    Поле `default_study_basis_id` задаёт только необязательный шаблон основы
    обучения для новых записей студентов; итоговый признак «бюджет/платно»
    хранится на уровне отдельного обучения студента.
    """

    __tablename__ = "study_groups"
    __table_args__ = (
        UniqueConstraint("organization_id", "name"),
        CheckConstraint(
            "admission_year >= 1950 AND admission_year <= 2100",
            name="admission_year_range",
        ),
        CheckConstraint(
            "graduation_year >= admission_year AND graduation_year <= 2110",
            name="graduation_year_order",
        ),
        CheckConstraint(
            "course_override IS NULL OR (course_override >= 1 AND course_override <= 8)",
            name="course_override_range",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    division_id: Mapped[int] = mapped_column(
        ForeignKey("divisions.id", ondelete="RESTRICT"), index=True
    )
    program_id: Mapped[int] = mapped_column(
        ForeignKey("academic_programs.id", ondelete="RESTRICT"), index=True
    )
    study_form_id: Mapped[int | None] = mapped_column(
        ForeignKey("reference_items.id", ondelete="RESTRICT"), index=True
    )
    default_study_basis_id: Mapped[int | None] = mapped_column(
        ForeignKey("reference_items.id", ondelete="RESTRICT"), index=True
    )
    admission_year: Mapped[int] = mapped_column(Integer)
    graduation_year: Mapped[int] = mapped_column(Integer)
    course_override: Mapped[int | None] = mapped_column(Integer)
    course_override_note: Mapped[str | None] = mapped_column(String(300))
    starosta_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    is_archived: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str | None] = mapped_column(Text)

    division: Mapped[Division] = relationship()
    program: Mapped[AcademicProgram] = relationship()
    study_form: Mapped[ReferenceItem | None] = relationship(foreign_keys=[study_form_id])
    default_study_basis: Mapped[ReferenceItem | None] = relationship(
        foreign_keys=[default_study_basis_id]
    )
    starosta_user: Mapped[User | None] = relationship(foreign_keys=[starosta_user_id])
    curator_assignments: Mapped[list[GroupCuratorAssignment]] = relationship(
        back_populates="group",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="GroupCuratorAssignment.started_at.desc(), GroupCuratorAssignment.id.desc()",
    )

    def __repr__(self) -> str:
        return f"<StudyGroup {self.id} {self.name!r}>"


class GroupCuratorAssignment(OrgScoped, TimestampMixin, Base):
    """Запись истории назначения куратора учебной группы."""

    __tablename__ = "group_curator_assignments"
    __table_args__ = (
        CheckConstraint(
            "ended_at IS NULL OR ended_at >= started_at",
            name="assignment_date_order",
        ),
        Index(
            "uq_group_curator_active_primary",
            "group_id",
            unique=True,
            sqlite_where=text("is_primary = 1 AND ended_at IS NULL"),
            postgresql_where=text("is_primary IS TRUE AND ended_at IS NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    group_id: Mapped[int] = mapped_column(
        ForeignKey("study_groups.id", ondelete="CASCADE"), index=True
    )
    curator_user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), index=True
    )
    is_primary: Mapped[bool] = mapped_column(Boolean, default=True)
    started_at: Mapped[date] = mapped_column(Date)
    ended_at: Mapped[date | None] = mapped_column(Date)
    reason: Mapped[str | None] = mapped_column(String(300))
    assigned_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )

    group: Mapped[StudyGroup] = relationship(back_populates="curator_assignments")
    curator: Mapped[User] = relationship(foreign_keys=[curator_user_id])
    assigned_by: Mapped[User | None] = relationship(foreign_keys=[assigned_by_user_id])

    @property
    def is_active(self) -> bool:
        return self.ended_at is None

    def __repr__(self) -> str:
        state = "active" if self.is_active else f"ended={self.ended_at}"
        return f"<GroupCuratorAssignment g={self.group_id} u={self.curator_user_id} {state}>"


__all__ = ["GroupCuratorAssignment", "StudyGroup"]
