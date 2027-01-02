"""study groups and curator assignment history

Revision ID: 0005
Revises: 0004
Create Date: 2027-01-02 23:32:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "study_groups",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("division_id", sa.Integer(), nullable=False),
        sa.Column("program_id", sa.Integer(), nullable=False),
        sa.Column("study_form_id", sa.Integer(), nullable=True),
        sa.Column("default_study_basis_id", sa.Integer(), nullable=True),
        sa.Column("admission_year", sa.Integer(), nullable=False),
        sa.Column("graduation_year", sa.Integer(), nullable=False),
        sa.Column("course_override", sa.Integer(), nullable=True),
        sa.Column("course_override_note", sa.String(length=300), nullable=True),
        sa.Column("starosta_user_id", sa.Integer(), nullable=True),
        sa.Column("is_archived", sa.Boolean(), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "admission_year >= 1950 AND admission_year <= 2100",
            name=op.f("ck_study_groups_admission_year_range"),
        ),
        sa.CheckConstraint(
            "course_override IS NULL OR (course_override >= 1 AND course_override <= 8)",
            name=op.f("ck_study_groups_course_override_range"),
        ),
        sa.CheckConstraint(
            "graduation_year >= admission_year AND graduation_year <= 2110",
            name=op.f("ck_study_groups_graduation_year_order"),
        ),
        sa.ForeignKeyConstraint(
            ["default_study_basis_id"],
            ["reference_items.id"],
            name=op.f("fk_study_groups_default_study_basis_id_reference_items"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["division_id"],
            ["divisions.id"],
            name=op.f("fk_study_groups_division_id_divisions"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_study_groups_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["program_id"],
            ["academic_programs.id"],
            name=op.f("fk_study_groups_program_id_academic_programs"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["starosta_user_id"],
            ["users.id"],
            name=op.f("fk_study_groups_starosta_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["study_form_id"],
            ["reference_items.id"],
            name=op.f("fk_study_groups_study_form_id_reference_items"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_study_groups")),
        sa.UniqueConstraint(
            "organization_id",
            "name",
            name=op.f("uq_study_groups_organization_id_name"),
        ),
    )
    with op.batch_alter_table("study_groups", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_study_groups_default_study_basis_id"),
            ["default_study_basis_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_study_groups_division_id"),
            ["division_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_study_groups_organization_id"),
            ["organization_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_study_groups_program_id"),
            ["program_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_study_groups_starosta_user_id"),
            ["starosta_user_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_study_groups_study_form_id"),
            ["study_form_id"],
            unique=False,
        )

    op.create_table(
        "group_curator_assignments",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("group_id", sa.Integer(), nullable=False),
        sa.Column("curator_user_id", sa.Integer(), nullable=False),
        sa.Column("is_primary", sa.Boolean(), nullable=False),
        sa.Column("started_at", sa.Date(), nullable=False),
        sa.Column("ended_at", sa.Date(), nullable=True),
        sa.Column("reason", sa.String(length=300), nullable=True),
        sa.Column("assigned_by_user_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "ended_at IS NULL OR ended_at >= started_at",
            name=op.f("ck_group_curator_assignments_assignment_date_order"),
        ),
        sa.ForeignKeyConstraint(
            ["assigned_by_user_id"],
            ["users.id"],
            name=op.f("fk_group_curator_assignments_assigned_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["curator_user_id"],
            ["users.id"],
            name=op.f("fk_group_curator_assignments_curator_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["group_id"],
            ["study_groups.id"],
            name=op.f("fk_group_curator_assignments_group_id_study_groups"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_group_curator_assignments_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_group_curator_assignments")),
    )
    with op.batch_alter_table("group_curator_assignments", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_group_curator_assignments_assigned_by_user_id"),
            ["assigned_by_user_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_group_curator_assignments_curator_user_id"),
            ["curator_user_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_group_curator_assignments_group_id"),
            ["group_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_group_curator_assignments_organization_id"),
            ["organization_id"],
            unique=False,
        )

    op.create_index(
        "uq_group_curator_active_primary",
        "group_curator_assignments",
        ["group_id"],
        unique=True,
        sqlite_where=sa.text("is_primary = 1 AND ended_at IS NULL"),
        postgresql_where=sa.text("is_primary IS TRUE AND ended_at IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_group_curator_active_primary", table_name="group_curator_assignments")

    with op.batch_alter_table("group_curator_assignments", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_group_curator_assignments_organization_id"))
        batch_op.drop_index(batch_op.f("ix_group_curator_assignments_group_id"))
        batch_op.drop_index(batch_op.f("ix_group_curator_assignments_curator_user_id"))
        batch_op.drop_index(batch_op.f("ix_group_curator_assignments_assigned_by_user_id"))

    op.drop_table("group_curator_assignments")

    with op.batch_alter_table("study_groups", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_study_groups_study_form_id"))
        batch_op.drop_index(batch_op.f("ix_study_groups_starosta_user_id"))
        batch_op.drop_index(batch_op.f("ix_study_groups_program_id"))
        batch_op.drop_index(batch_op.f("ix_study_groups_organization_id"))
        batch_op.drop_index(batch_op.f("ix_study_groups_division_id"))
        batch_op.drop_index(batch_op.f("ix_study_groups_default_study_basis_id"))

    op.drop_table("study_groups")
