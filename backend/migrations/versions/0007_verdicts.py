"""Verdict of an analyst on an incident (P7.3), and an index that finds the events of a user whatever the spelling (G67)."""
from alembic import op
import sqlalchemy as sa

revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('incidents', sa.Column('verdict', sa.String(length=20), nullable=True))
    op.add_column('incidents', sa.Column('verdict_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('incidents', sa.Column('verdict_by', sa.String(length=50), nullable=True))
    op.create_index('ix_security_events_user_time', 'security_events', [sa.text('lower(username)'), 'timestamp'])


def downgrade() -> None:
    op.drop_index('ix_security_events_user_time', 'security_events')
    op.drop_column('incidents', 'verdict_by')
    op.drop_column('incidents', 'verdict_at')
    op.drop_column('incidents', 'verdict')
