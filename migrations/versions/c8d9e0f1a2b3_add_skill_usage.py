"""Add skill_usage table for tracking which skills influenced each run.

Skills are advisory prompt enrichment — they shape the LLM planner's decisions
but never execute directly. This table records when a skill's hints are included
in a planning call, linking skill_id + phase + influenced tool_ids so the UI can
show "Skills used" on run detail pages and skill usage counts on the skills page.

Revision ID: c8d9e0f1a2b3
Revises: b7c8d9e0f1a2
Create Date: 2026-12-02
"""
from alembic import op
import sqlalchemy as sa


revision = 'c8d9e0f1a2b3'
down_revision = 'b7c8d9e0f1a2'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'skill_usage',
        sa.Column('id', sa.CHAR(36), primary_key=True),
        sa.Column('run_id', sa.CHAR(36), sa.ForeignKey('runs.id'), nullable=False, index=True),
        sa.Column('skill_id', sa.String(100), nullable=False),
        sa.Column('phase', sa.String(30), nullable=False),
        sa.Column('tool_ids', sa.Text(), server_default=''),
        sa.Column('influence', sa.Text(), server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table('skill_usage')
