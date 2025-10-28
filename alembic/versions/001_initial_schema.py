"""Initial schema

Revision ID: 001
Revises: 
Create Date: 2025-10-26

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '001'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    # Enable pgvector extension
    op.execute('CREATE EXTENSION IF NOT EXISTS vector')

    # Create vulnerabilities table
    op.create_table(
        'vulnerabilities',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('cve_id', sa.String(length=50), nullable=False),
        sa.Column('summary', sa.Text(), nullable=True),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('description_embedding', postgresql.ARRAY(sa.Float()), nullable=True),
        sa.Column('vulnerability_type', sa.String(length=100), nullable=True),
        sa.Column('cwe_id', sa.String(length=50), nullable=True),
        sa.Column('cwe_name', sa.String(length=255), nullable=True),
        sa.Column('cvss_version', sa.String(length=10), nullable=True),
        sa.Column('cvss_score', sa.Float(), nullable=True),
        sa.Column('cvss_vector', sa.String(length=255), nullable=True),
        sa.Column('severity', sa.String(length=20), nullable=True),
        sa.Column('affected_product', sa.String(length=255), nullable=True),
        sa.Column('affected_vendor', sa.String(length=255), nullable=True),
        sa.Column('affected_versions', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column('references', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column('nvd_data', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column('github_advisory_data', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column('published_date', sa.DateTime(), nullable=True),
        sa.Column('last_modified_date', sa.DateTime(), nullable=True),
        sa.Column('exploitation_status', sa.String(length=50), nullable=True),
        sa.Column('created_at', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_vulnerabilities_cve_id'), 'vulnerabilities', ['cve_id'], unique=True)
    op.create_index(op.f('ix_vulnerabilities_vulnerability_type'), 'vulnerabilities', ['vulnerability_type'])
    op.create_index(op.f('ix_vulnerabilities_severity'), 'vulnerabilities', ['severity'])
    op.create_index(op.f('ix_vulnerabilities_published_date'), 'vulnerabilities', ['published_date'])

    # Create source_code table
    op.create_table(
        'source_code',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('cve_id', sa.String(length=50), nullable=False),
        sa.Column('repository_url', sa.String(length=500), nullable=True),
        sa.Column('repository_type', sa.String(length=50), nullable=True),
        sa.Column('commit_hash', sa.String(length=100), nullable=True),
        sa.Column('branch', sa.String(length=100), nullable=True),
        sa.Column('file_path', sa.String(length=500), nullable=True),
        sa.Column('file_name', sa.String(length=255), nullable=True),
        sa.Column('language', sa.String(length=50), nullable=True),
        sa.Column('source_code', sa.Text(), nullable=True),
        sa.Column('vulnerable_function', sa.String(length=255), nullable=True),
        sa.Column('line_number', sa.Integer(), nullable=True),
        sa.Column('code_snippet', sa.Text(), nullable=True),
        sa.Column('is_patched', sa.Boolean(), default=False, nullable=False),
        sa.Column('patch_diff', sa.Text(), nullable=True),
        sa.Column('analysis_metadata', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column('created_at', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_source_code_cve_id'), 'source_code', ['cve_id'])

    # Create exploit_attempts table
    op.create_table(
        'exploit_attempts',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('cve_id', sa.String(length=50), nullable=False),
        sa.Column('attempt_number', sa.Integer(), default=1, nullable=False),
        sa.Column('exploit_code', sa.Text(), nullable=True),
        sa.Column('exploit_language', sa.String(length=50), nullable=True),
        sa.Column('exploit_type', sa.String(length=100), nullable=True),
        sa.Column('generated_by_agent', sa.String(length=100), nullable=True),
        sa.Column('llm_provider', sa.String(length=50), nullable=True),
        sa.Column('llm_model', sa.String(length=100), nullable=True),
        sa.Column('generation_prompt', sa.Text(), nullable=True),
        sa.Column('validation_status', sa.String(length=50), nullable=True),
        sa.Column('validation_evidence', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column('validation_logs', sa.Text(), nullable=True),
        sa.Column('validation_errors', sa.Text(), nullable=True),
        sa.Column('feedback_received', sa.Text(), nullable=True),
        sa.Column('refinement_suggestions', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column('container_id', sa.String(length=100), nullable=True),
        sa.Column('docker_image', sa.String(length=255), nullable=True),
        sa.Column('execution_time_seconds', sa.Float(), nullable=True),
        sa.Column('is_successful', sa.Boolean(), default=False, nullable=False),
        sa.Column('success_indicators', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column('started_at', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.Column('completed_at', sa.DateTime(), nullable=True),
        sa.Column('created_at', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_exploit_attempts_cve_id'), 'exploit_attempts', ['cve_id'])
    op.create_index(op.f('ix_exploit_attempts_validation_status'), 'exploit_attempts', ['validation_status'])

    # Create reports table
    op.create_table(
        'reports',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('cve_id', sa.String(length=50), nullable=False),
        sa.Column('report_type', sa.String(length=50), nullable=False),
        sa.Column('title', sa.String(length=500), nullable=False),
        sa.Column('executive_summary', sa.Text(), nullable=True),
        sa.Column('vulnerability_details', sa.Text(), nullable=True),
        sa.Column('exploit_documentation', sa.Text(), nullable=True),
        sa.Column('validation_evidence', sa.Text(), nullable=True),
        sa.Column('remediation_guidance', sa.Text(), nullable=True),
        sa.Column('file_path', sa.String(length=500), nullable=True),
        sa.Column('file_size_bytes', sa.Integer(), nullable=True),
        sa.Column('successful_exploit_attempt_id', sa.Integer(), nullable=True),
        sa.Column('generation_metadata', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column('generated_at', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.Column('created_at', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_reports_cve_id'), 'reports', ['cve_id'])

    # Create audit_logs table
    op.create_table(
        'audit_logs',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('event_type', sa.String(length=100), nullable=False),
        sa.Column('event_category', sa.String(length=50), nullable=False),
        sa.Column('event_description', sa.Text(), nullable=False),
        sa.Column('cve_id', sa.String(length=50), nullable=True),
        sa.Column('agent_id', sa.String(length=100), nullable=True),
        sa.Column('user_id', sa.String(length=100), nullable=True),
        sa.Column('event_data', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column('severity', sa.String(length=20), default='info', nullable=False),
        sa.Column('success', sa.Boolean(), default=True, nullable=False),
        sa.Column('error_message', sa.Text(), nullable=True),
        sa.Column('timestamp', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_audit_logs_event_type'), 'audit_logs', ['event_type'])
    op.create_index(op.f('ix_audit_logs_event_category'), 'audit_logs', ['event_category'])
    op.create_index(op.f('ix_audit_logs_timestamp'), 'audit_logs', ['timestamp'])


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table('audit_logs')
    op.drop_table('reports')
    op.drop_table('exploit_attempts')
    op.drop_table('source_code')
    op.drop_table('vulnerabilities')
    op.execute('DROP EXTENSION IF EXISTS vector')
