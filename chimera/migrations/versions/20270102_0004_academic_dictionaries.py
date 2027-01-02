"""academic dictionaries and calendar

Revision ID: 0004
Revises: 0003
Create Date: 2027-01-02 22:12:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "academic_years",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("code", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("start_date", sa.Date(), nullable=False),
        sa.Column("end_date", sa.Date(), nullable=False),
        sa.Column("is_current", sa.Boolean(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("start_date < end_date", name=op.f("ck_academic_years_date_order")),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_academic_years_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_academic_years")),
        sa.UniqueConstraint(
            "organization_id",
            "code",
            name=op.f("uq_academic_years_organization_id_code"),
        ),
    )
    with op.batch_alter_table("academic_years", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_academic_years_organization_id"),
            ["organization_id"],
            unique=False,
        )

    op.create_table(
        "academic_periods",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("academic_year_id", sa.Integer(), nullable=False),
        sa.Column("code", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column(
            "kind",
            sa.Enum(
                "semester",
                "trimester",
                "module",
                "practice",
                "vacation",
                "other",
                name="academic_period_kind",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("start_date", sa.Date(), nullable=False),
        sa.Column("end_date", sa.Date(), nullable=False),
        sa.Column("sort_order", sa.Integer(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("start_date <= end_date", name=op.f("ck_academic_periods_date_order")),
        sa.ForeignKeyConstraint(
            ["academic_year_id"],
            ["academic_years.id"],
            name=op.f("fk_academic_periods_academic_year_id_academic_years"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_academic_periods_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_academic_periods")),
        sa.UniqueConstraint(
            "academic_year_id",
            "code",
            name=op.f("uq_academic_periods_academic_year_id_code"),
        ),
    )
    with op.batch_alter_table("academic_periods", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_academic_periods_academic_year_id"),
            ["academic_year_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_academic_periods_organization_id"),
            ["organization_id"],
            unique=False,
        )

    op.create_table(
        "academic_programs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=300), nullable=False),
        sa.Column("short_name", sa.String(length=100), nullable=True),
        sa.Column("division_id", sa.Integer(), nullable=True),
        sa.Column("qualification", sa.String(length=200), nullable=True),
        sa.Column("valid_from", sa.Date(), nullable=True),
        sa.Column("valid_to", sa.Date(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["division_id"],
            ["divisions.id"],
            name=op.f("fk_academic_programs_division_id_divisions"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_academic_programs_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_academic_programs")),
        sa.UniqueConstraint(
            "organization_id",
            "code",
            name=op.f("uq_academic_programs_organization_id_code"),
        ),
    )
    with op.batch_alter_table("academic_programs", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_academic_programs_division_id"),
            ["division_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_academic_programs_organization_id"),
            ["organization_id"],
            unique=False,
        )

    op.create_table(
        "reference_items",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column(
            "kind",
            sa.Enum(
                "study_form",
                "study_basis",
                "movement_reason",
                "social_category",
                "event_type",
                "individual_work_category",
                "dormitory",
                "absence_reason",
                "position",
                name="reference_kind",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("sort_order", sa.Integer(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_reference_items_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_reference_items")),
        sa.UniqueConstraint(
            "organization_id",
            "kind",
            "code",
            name=op.f("uq_reference_items_organization_id_kind_code"),
        ),
    )
    with op.batch_alter_table("reference_items", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_reference_items_kind"),
            ["kind"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_reference_items_organization_id"),
            ["organization_id"],
            unique=False,
        )


def downgrade() -> None:
    with op.batch_alter_table("reference_items", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_reference_items_organization_id"))
        batch_op.drop_index(batch_op.f("ix_reference_items_kind"))

    op.drop_table("reference_items")

    with op.batch_alter_table("academic_programs", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_academic_programs_organization_id"))
        batch_op.drop_index(batch_op.f("ix_academic_programs_division_id"))

    op.drop_table("academic_programs")

    with op.batch_alter_table("academic_periods", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_academic_periods_organization_id"))
        batch_op.drop_index(batch_op.f("ix_academic_periods_academic_year_id"))

    op.drop_table("academic_periods")

    with op.batch_alter_table("academic_years", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_academic_years_organization_id"))

    op.drop_table("academic_years")
