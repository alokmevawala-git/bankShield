"""Correlation (P4): incident members, detection entities and links, and the new incident columns."""
from alembic import op
import sqlalchemy as sa

revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('detection_entities',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('detection_id', sa.Integer(), nullable=False),
    sa.Column('kind', sa.String(length=20), nullable=False),
    sa.Column('value', sa.String(length=255), nullable=False),
    sa.Column('strong', sa.Boolean(), nullable=False),
    sa.Column('rule_name', sa.String(length=100), nullable=False),
    sa.Column('tactic', sa.String(length=40), nullable=True),
    sa.Column('event_time', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['detection_id'], ['detections.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('detection_id', 'kind', 'value')
    )
    op.create_index('ix_detection_entities_lookup', 'detection_entities', ['kind', 'value', 'event_time'], unique=False)
    op.create_table('detection_links',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('from_id', sa.Integer(), nullable=False),
    sa.Column('to_id', sa.Integer(), nullable=False),
    sa.Column('shared', sa.String(length=100), nullable=False),
    sa.Column('strong', sa.Boolean(), nullable=False),
    sa.Column('plausible', sa.Boolean(), nullable=False),
    sa.Column('gap_seconds', sa.Float(), nullable=False),
    sa.ForeignKeyConstraint(['from_id'], ['detections.id'], ),
    sa.ForeignKeyConstraint(['to_id'], ['detections.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('from_id', 'to_id')
    )
    op.create_index(op.f('ix_detection_links_to_id'), 'detection_links', ['to_id'], unique=False)
    op.create_table('incident_members',
    sa.Column('detection_id', sa.Integer(), autoincrement=False, nullable=False),
    sa.Column('incident_id', sa.Integer(), nullable=False),
    sa.Column('added_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
    sa.ForeignKeyConstraint(['detection_id'], ['detections.id'], ),
    sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], ),
    sa.PrimaryKeyConstraint('detection_id')
    )
    op.create_index(op.f('ix_incident_members_incident_id'), 'incident_members', ['incident_id'], unique=False)
    op.add_column('incidents', sa.Column('first_seen', sa.DateTime(timezone=True), nullable=True))
    op.add_column('incidents', sa.Column('last_seen', sa.DateTime(timezone=True), nullable=True))
    op.add_column('incidents', sa.Column('detection_count', sa.Integer(), server_default='1', nullable=False))
    op.add_column('incidents', sa.Column('stages', sa.JSON(), nullable=True))
    op.add_column('incidents', sa.Column('merged_into_id', sa.Integer(), nullable=True))
    op.create_index(op.f('ix_incidents_merged_into_id'), 'incidents', ['merged_into_id'], unique=False)
    op.create_foreign_key('fk_incidents_merged_into_id', 'incidents', 'incidents', ['merged_into_id'], ['id'])
    # Existing incidents have exactly one alert each. Old alerts get no entities, so new alerts are not linked to them.
    op.execute("INSERT INTO incident_members (detection_id, incident_id) SELECT detection_id, id FROM incidents")
    op.execute("UPDATE incidents SET first_seen = e.timestamp, last_seen = e.timestamp FROM detections d "
               "JOIN security_events e ON e.id = d.event_id WHERE d.id = incidents.detection_id")


def downgrade() -> None:
    op.drop_constraint('fk_incidents_merged_into_id', 'incidents', type_='foreignkey')
    op.drop_index(op.f('ix_incidents_merged_into_id'), table_name='incidents')
    op.drop_column('incidents', 'merged_into_id')
    op.drop_column('incidents', 'stages')
    op.drop_column('incidents', 'detection_count')
    op.drop_column('incidents', 'last_seen')
    op.drop_column('incidents', 'first_seen')
    op.drop_index(op.f('ix_incident_members_incident_id'), table_name='incident_members')
    op.drop_table('incident_members')
    op.drop_index(op.f('ix_detection_links_to_id'), table_name='detection_links')
    op.drop_table('detection_links')
    op.drop_index('ix_detection_entities_lookup', table_name='detection_entities')
    op.drop_table('detection_entities')
