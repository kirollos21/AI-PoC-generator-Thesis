"""Add enhanced validation fields to exploit_attempts

Revision ID: 002
Revises: 001
Create Date: 2026-01-24

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

# revision identifiers, used by Alembic.
revision = '002'
down_revision = '001'
branch_labels = None
depends_on = None


def upgrade():
    """Add new enhanced validation fields."""
    # Add new columns to exploit_attempts table
    op.add_column('exploit_attempts', sa.Column('validation_score', sa.Float(), nullable=True))
    op.add_column('exploit_attempts', sa.Column('validation_stage', sa.String(50), nullable=True))
    op.add_column('exploit_attempts', sa.Column('monitoring_data', JSONB, nullable=True))
    op.add_column('exploit_attempts', sa.Column('success_confidence', sa.Float(), nullable=True))
    op.add_column('exploit_attempts', sa.Column('network_mode_used', sa.String(20), nullable=True))
    op.add_column('exploit_attempts', sa.Column('enhanced_monitoring_enabled', sa.Boolean(), default=False))
    op.add_column('exploit_attempts', sa.Column('refinement_iteration', sa.Integer(), default=0))

    # Create indexes for better query performance
    op.create_index('idx_exploit_attempts_validation_score', 'exploit_attempts', ['validation_score'])
    op.create_index('idx_exploit_attempts_refinement_iteration', 'exploit_attempts', ['refinement_iteration'])


def downgrade():
    """Remove enhanced validation fields."""
    # Drop indexes
    op.drop_index('idx_exploit_attempts_refinement_iteration', table_name='exploit_attempts')
    op.drop_index('idx_exploit_attempts_validation_score', table_name='exploit_attempts')

    # Drop columns
    op.drop_column('exploit_attempts', 'refinement_iteration')
    op.drop_column('exploit_attempts', 'enhanced_monitoring_enabled')
    op.drop_column('exploit_attempts', 'network_mode_used')
    op.drop_column('exploit_attempts', 'success_confidence')
    op.drop_column('exploit_attempts', 'monitoring_data')
    op.drop_column('exploit_attempts', 'validation_stage')
    op.drop_column('exploit_attempts', 'validation_score')
