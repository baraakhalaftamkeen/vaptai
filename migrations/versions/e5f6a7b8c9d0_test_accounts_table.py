"""test_accounts table

Creates the `test_accounts` table backing the run page's Credentials tab. The
TestAccount ORM model was added without a migration, so Alembic-migrated databases
never got the table and `GET /runs/{id}/test-accounts` 500s with
"Table 'test_accounts' doesn't exist" for every run. Creates the table only if it
is absent, so this is a no-op on dev DBs built with create_all.

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-12-22 15:30:00.000000
"""
from alembic import op
import sqlalchemy as sa

revision = "e5f6a7b8c9d0"
down_revision = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def _has_table(name: str) -> bool:
    bind = op.get_bind()
    try:
        return sa.inspect(bind).has_table(name)
    except Exception:
        # Offline (--sql) mode has no live connection to inspect; assume the table
        # is absent so the CREATE is emitted.
        return False


def upgrade() -> None:
    if _has_table("test_accounts"):
        return
    op.create_table(
        "test_accounts",
        sa.Column("id", sa.CHAR(length=36), nullable=False),
        sa.Column("run_id", sa.CHAR(length=36), nullable=False),
        sa.Column("login_url", sa.String(length=1000), nullable=False, server_default=""),
        sa.Column("username", sa.String(length=300), nullable=False, server_default=""),
        sa.Column("email", sa.String(length=300), nullable=False, server_default=""),
        sa.Column("password", sa.String(length=300), nullable=False, server_default=""),
        sa.Column("role", sa.String(length=50), nullable=False, server_default="user"),
        sa.Column("source", sa.String(length=50), nullable=False, server_default="self_registration"),
        sa.Column("note", sa.String(length=500), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(), nullable=False,
                  server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.ForeignKeyConstraint(["run_id"], ["runs.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_test_accounts_run_id", "test_accounts", ["run_id"])


def downgrade() -> None:
    if _has_table("test_accounts"):
        try:
            op.drop_index("ix_test_accounts_run_id", table_name="test_accounts")
        except Exception:
            pass
        op.drop_table("test_accounts")
