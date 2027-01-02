"""flexible role and member permissions

Revision ID: 0003
Revises: 0002
Create Date: 2027-01-02 21:20:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "org_role_permissions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column(
            "role",
            sa.Enum(
                "admin",
                "head",
                "curator",
                "starosta",
                "viewer",
                name="org_role_permission_role",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("permission", sa.String(length=64), nullable=False),
        sa.Column("is_granted", sa.Boolean(), nullable=False),
        sa.Column("granted_by_user_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["granted_by_user_id"],
            ["users.id"],
            name=op.f("fk_org_role_permissions_granted_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_org_role_permissions_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_org_role_permissions")),
        sa.UniqueConstraint(
            "organization_id",
            "role",
            "permission",
            name=op.f("uq_org_role_permissions_organization_id_role_permission"),
        ),
    )
    with op.batch_alter_table("org_role_permissions", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_org_role_permissions_granted_by_user_id"),
            ["granted_by_user_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_org_role_permissions_organization_id"),
            ["organization_id"],
            unique=False,
        )

    op.create_table(
        "membership_permissions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("membership_id", sa.Integer(), nullable=False),
        sa.Column("permission", sa.String(length=64), nullable=False),
        sa.Column("is_granted", sa.Boolean(), nullable=False),
        sa.Column("granted_by_user_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["granted_by_user_id"],
            ["users.id"],
            name=op.f("fk_membership_permissions_granted_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id"],
            ["memberships.id"],
            name=op.f("fk_membership_permissions_membership_id_memberships"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_membership_permissions_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_membership_permissions")),
        sa.UniqueConstraint(
            "membership_id",
            "permission",
            name=op.f("uq_membership_permissions_membership_id_permission"),
        ),
    )
    with op.batch_alter_table("membership_permissions", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_membership_permissions_granted_by_user_id"),
            ["granted_by_user_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_membership_permissions_membership_id"),
            ["membership_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_membership_permissions_organization_id"),
            ["organization_id"],
            unique=False,
        )


def downgrade() -> None:
    with op.batch_alter_table("membership_permissions", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_membership_permissions_organization_id"))
        batch_op.drop_index(batch_op.f("ix_membership_permissions_membership_id"))
        batch_op.drop_index(batch_op.f("ix_membership_permissions_granted_by_user_id"))

    op.drop_table("membership_permissions")

    with op.batch_alter_table("org_role_permissions", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_org_role_permissions_organization_id"))
        batch_op.drop_index(batch_op.f("ix_org_role_permissions_granted_by_user_id"))

    op.drop_table("org_role_permissions")
