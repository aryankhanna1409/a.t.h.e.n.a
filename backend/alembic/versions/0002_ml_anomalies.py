"""ml anomalies (learned detectors)

Revision ID: 0002
Revises: 0001
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = '0002'
down_revision: str | None = '0001'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        'ml_anomalies',
        sa.Column('anomaly_id', sa.String(length=40), nullable=False),
        sa.Column('run_id', sa.Integer(), nullable=False),
        sa.Column('detector', sa.String(length=24), nullable=False),
        sa.Column('cell_id', sa.String(length=32), nullable=False),
        sa.Column('node_id', sa.String(length=32), nullable=False),
        sa.Column('start_epoch', sa.BigInteger(), nullable=False),
        sa.Column('end_epoch', sa.BigInteger(), nullable=False),
        sa.Column('points', sa.Integer(), nullable=False),
        sa.Column('anomaly_score', sa.Float(), nullable=False),
        sa.Column('top_metrics', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'),
                  nullable=False),
        sa.ForeignKeyConstraint(['run_id'], ['pipeline_runs.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('anomaly_id'),
    )
    op.create_index('ix_ml_anomalies_run_id', 'ml_anomalies', ['run_id'])
    op.create_index('ix_ml_anomalies_cell_id', 'ml_anomalies', ['cell_id'])
    op.create_index('ix_ml_anomalies_start_epoch', 'ml_anomalies', ['start_epoch'])


def downgrade() -> None:
    op.drop_table('ml_anomalies')
