"""Remember which events were not completely analysed (P6.1), so that they are analysed later.

Events stored before this upgrade count as done: whether a rule crashed on them was never recorded.
"""
from alembic import op
import sqlalchemy as sa

revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('security_events', sa.Column('analysis', sa.String(length=10), server_default='done', nullable=False))
    op.create_index('ix_security_events_unfinished', 'security_events', ['id'], postgresql_where=sa.text("analysis <> 'done'"))


def downgrade() -> None:
    op.drop_index('ix_security_events_unfinished', table_name='security_events')
    op.drop_column('security_events', 'analysis')
