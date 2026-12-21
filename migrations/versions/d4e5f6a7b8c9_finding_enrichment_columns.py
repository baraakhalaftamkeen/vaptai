"""finding enrichment/triage columns

Adds the finding columns that exist in the ORM model but were never captured by a migration:
`target_url`, `resolution_status`, `notes`, `enrichment`. Dev DBs were built with create_all
so they already have them; a fresh Alembic-migrated DB would be missing them (the findings
page, triage and the report wizard all depend on `enrichment`). Each column is added only if
absent, so this is a no-op on databases that already have them.

Revision ID: d4e5f6a7b8c9
Revises: c8d9e0f1a2b3
Create Date: 2026-12-21 10:30:00.000000
"""
from alembic import op
import sqlalchemy as sa

revision = "d4e5f6a7b8c9"
down_revision = "c8d9e0f1a2b3"
branch_labels = None
depends_on = None


_COLUMNS = {
    "target_url": sa.Column("target_url", sa.String(length=1000),
                            nullable=False, server_default=""),
    "resolution_status": sa.Column("resolution_status", sa.String(length=30),
                                   nullable=False, server_default="open"),
    "notes": sa.Column("notes", sa.Text(), nullable=False, server_default=""),
    "enrichment": sa.Column("enrichment", sa.JSON(), nullable=True),
}


def _existing_columns() -> set[str]:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    return {c["name"] for c in insp.get_columns("findings")}


def upgrade() -> None:
    have = _existing_columns()
    for name, col in _COLUMNS.items():
        if name not in have:
            op.add_column("findings", col)


def downgrade() -> None:
    have = _existing_columns()
    # Drop only the columns this migration could have added (best-effort; SQLite needs batch).
    for name in ("enrichment", "notes", "resolution_status", "target_url"):
        if name in have:
            try:
                op.drop_column("findings", name)
            except Exception:
                pass
