"""run_event tamper-evident hash chain columns

Adds `prev_hash` + `entry_hash` to `run_events` for the append-only, hash-chained
audit ledger (see vapt_persistence.ledger.verify_chain). Both nullable so events
written before this column existed stay readable and are treated as chain-exempt.
Dev DBs built with create_all already have them; added only if absent → no-op there.

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-12-23 14:00:00.000000
"""
from alembic import op
import sqlalchemy as sa

revision = "f6a7b8c9d0e1"
down_revision = "e5f6a7b8c9d0"
branch_labels = None
depends_on = None


_COLUMNS = {
    "prev_hash": sa.Column("prev_hash", sa.String(length=64), nullable=True),
    "entry_hash": sa.Column("entry_hash", sa.String(length=64), nullable=True),
}


def _existing_columns() -> set[str]:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    return {c["name"] for c in insp.get_columns("run_events")}


def upgrade() -> None:
    have = _existing_columns()
    for name, col in _COLUMNS.items():
        if name not in have:
            op.add_column("run_events", col)
    # Index entry_hash (chain-tip lookups). Best-effort; ignore if it already exists.
    try:
        op.create_index("ix_run_events_entry_hash", "run_events", ["entry_hash"])
    except Exception:
        pass


def downgrade() -> None:
    try:
        op.drop_index("ix_run_events_entry_hash", table_name="run_events")
    except Exception:
        pass
    have = _existing_columns()
    for name in ("entry_hash", "prev_hash"):
        if name in have:
            try:
                op.drop_column("run_events", name)
            except Exception:
                pass
