"""Initial migration

Revision ID: 001
Revises: 
Create Date: 2024-01-01 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID, JSONB

# revision identifiers, used by Alembic.
revision = '001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'repositories',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('github_id', sa.Integer(), unique=True, nullable=False, index=True),
        sa.Column('full_name', sa.String(500), nullable=False, index=True),
        sa.Column('owner', sa.String(255), nullable=False),
        sa.Column('name', sa.String(255), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('html_url', sa.String(1000), nullable=False),
        sa.Column('clone_url', sa.String(1000), nullable=False),
        sa.Column('ssh_url', sa.String(1000), nullable=False),
        sa.Column('default_branch', sa.String(255), default='main'),
        sa.Column('language', sa.String(100), nullable=True),
        sa.Column('stars', sa.Integer(), default=0),
        sa.Column('forks', sa.Integer(), default=0),
        sa.Column('size_kb', sa.Integer(), default=0),
        sa.Column('is_private', sa.Boolean(), default=False),
        sa.Column('is_fork', sa.Boolean(), default=False),
        sa.Column('is_archived', sa.Boolean(), default=False),
        sa.Column('topics', JSONB(), default=list),
        sa.Column('license', sa.String(255), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.Column('pushed_at', sa.DateTime(), nullable=True),
        sa.Column('status', sa.Enum('pending', 'cloning', 'cloned', 'failed', 'deleted', name='repositorystatus'), default='pending', nullable=False),
        sa.Column('local_path', sa.String(1000), nullable=True),
        sa.Column('last_analyzed_at', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_repositories_owner_name', 'repositories', ['owner', 'name'])
    op.create_index('ix_repositories_status', 'repositories', ['status'])

    op.create_table(
        'analyses',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('repository_id', UUID(as_uuid=True), sa.ForeignKey('repositories.id', ondelete='CASCADE'), nullable=False, index=True),
        sa.Column('commit_sha', sa.String(40), nullable=False),
        sa.Column('status', sa.Enum('pending', 'running', 'completed', 'failed', 'cancelled', name='analysisstatus'), default='pending', nullable=False),
        sa.Column('risk_score', sa.Float(), nullable=True),
        sa.Column('risk_level', sa.Enum('low', 'medium', 'high', 'critical', 'unknown', name='risklevel'), default='unknown', nullable=False),
        sa.Column('summary', sa.Text(), nullable=True),
        sa.Column('details', JSONB(), default=dict),
        sa.Column('started_at', sa.DateTime(), nullable=True),
        sa.Column('completed_at', sa.DateTime(), nullable=True),
        sa.Column('duration_seconds', sa.Float(), nullable=True),
        sa.Column('error_message', sa.Text(), nullable=True),
    )
    op.create_index('ix_analyses_repository_status', 'analyses', ['repository_id', 'status'])
    op.create_index('ix_analyses_completed_at', 'analyses', ['completed_at'])

    op.create_table(
        'findings',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('analysis_id', UUID(as_uuid=True), sa.ForeignKey('analyses.id', ondelete='CASCADE'), nullable=False, index=True),
        sa.Column('category', sa.Enum('secret', 'obfuscation', 'network', 'dependency', 'suspicious_pattern', 'static_analysis', 'llm_analysis', name='findingcategory'), nullable=False),
        sa.Column('severity', sa.Enum('info', 'low', 'medium', 'high', 'critical', name='findingseverity'), nullable=False),
        sa.Column('title', sa.String(500), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('file_path', sa.String(1000), nullable=True),
        sa.Column('line_start', sa.Integer(), nullable=True),
        sa.Column('line_end', sa.Integer(), nullable=True),
        sa.Column('code_snippet', sa.Text(), nullable=True),
        sa.Column('rule_id', sa.String(255), nullable=True),
        sa.Column('tool', sa.String(100), nullable=True),
        sa.Column('confidence', sa.Float(), nullable=True),
        sa.Column('metadata', JSONB(), default=dict),
    )
    op.create_index('ix_findings_analysis_category', 'findings', ['analysis_id', 'category'])
    op.create_index('ix_findings_severity', 'findings', ['severity'])

    op.create_table(
        'reports',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('analysis_id', UUID(as_uuid=True), sa.ForeignKey('analyses.id', ondelete='CASCADE'), nullable=False, unique=True, index=True),
        sa.Column('executive_summary', sa.Text(), nullable=False),
        sa.Column('technical_summary', sa.Text(), nullable=False),
        sa.Column('risk_factors', JSONB(), default=list),
        sa.Column('recommendations', JSONB(), default=list),
        sa.Column('explanation', JSONB(), default=dict),
        sa.Column('charts_data', JSONB(), default=dict),
        sa.Column('html_content', sa.Text(), nullable=True),
        sa.Column('pdf_path', sa.String(1000), nullable=True),
        sa.Column('json_path', sa.String(1000), nullable=True),
        sa.Column('generated_at', sa.DateTime(), default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table('reports')
    op.drop_table('findings')
    op.drop_table('analyses')
    op.drop_table('repositories')
    op.execute('DROP TYPE repositorystatus')
    op.execute('DROP TYPE analysisstatus')
    op.execute('DROP TYPE risklevel')
    op.execute('DROP TYPE findingcategory')
    op.execute('DROP TYPE findingseverity')