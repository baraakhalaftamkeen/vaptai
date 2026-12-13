"""Add exploration_facts table for ARTEX-inspired exploration graph.

Cross-phase knowledge store: every tool execution records structured facts
(observations, findings, coverage artifacts) so the intra-phase planner can
read what has been tried and what was found.

Revision ID: b7c8d9e0f1a2
Revises: a1b2c3d4e5f6
Create Date: 2026-12-02
"""
from alembic import op
import sqlalchemy as sa


revision = 'b7c8d9e0f1a2'
down_revision = 'a1b2c3d4e5f6'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'exploration_facts',
        sa.Column('id', sa.CHAR(36), primary_key=True),
        sa.Column('run_id', sa.CHAR(36), sa.ForeignKey('runs.id'), nullable=False, index=True),
        sa.Column('phase', sa.String(30), nullable=False),
        sa.Column('kind', sa.String(30), nullable=False, server_default='fact'),
        sa.Column('summary', sa.String(1000), nullable=False),
        sa.Column('detail', sa.Text(), server_default=''),
        sa.Column('evidence', sa.Text(), server_default=''),
        sa.Column('confidence', sa.String(30), server_default='observed'),
        sa.Column('source', sa.String(30), server_default='tool_output'),
        sa.Column('source_tool', sa.String(100), nullable=True),
        sa.Column('tags', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table('exploration_facts')
