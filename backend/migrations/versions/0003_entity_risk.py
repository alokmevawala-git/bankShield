"""Entity risk (P5): score per user, address and account, and system notes on incidents."""
from alembic import op
import sqlalchemy as sa

revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('entity_risk',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('kind', sa.String(length=20), nullable=False),
    sa.Column('value', sa.String(length=255), nullable=False),
    sa.Column('as_of', sa.DateTime(timezone=True), nullable=True),
    sa.Column('sources', sa.JSON(), nullable=False),
    sa.Column('chain', sa.Float(), nullable=False),
    sa.Column('alert_events', sa.Integer(), nullable=False),
    sa.Column('score', sa.Float(), nullable=False),
    sa.Column('level', sa.String(length=20), nullable=False),
    sa.Column('rank', sa.Float(), nullable=False),
    sa.Column('incident_id', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('kind', 'value')
    )
    op.create_index(op.f('ix_entity_risk_rank'), 'entity_risk', ['rank'], unique=False)
    op.create_table('risk_contributions',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('event_id', sa.Integer(), nullable=False),
    sa.Column('detection_id', sa.Integer(), nullable=True),
    sa.Column('kind', sa.String(length=20), nullable=False),
    sa.Column('value', sa.String(length=255), nullable=False),
    sa.Column('rule_name', sa.String(length=100), nullable=False),
    sa.Column('tactic', sa.String(length=40), nullable=True),
    sa.Column('points', sa.Float(), nullable=False),
    sa.Column('chain_tactics', sa.Integer(), nullable=False),
    sa.Column('score_after', sa.Float(), nullable=False),
    sa.Column('event_time', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['detection_id'], ['detections.id'], ),
    sa.ForeignKeyConstraint(['event_id'], ['security_events.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('event_id', 'kind', 'value')
    )
    op.create_index('ix_risk_contributions_entity', 'risk_contributions', ['kind', 'value', 'event_time'], unique=False)
    op.alter_column('incident_notes', 'author_id', existing_type=sa.Integer(), nullable=True)


def downgrade() -> None:
    op.execute("DELETE FROM incident_notes WHERE author_id IS NULL")
    op.alter_column('incident_notes', 'author_id', existing_type=sa.Integer(), nullable=False)
    op.drop_table('risk_contributions')
    op.drop_table('entity_risk')
