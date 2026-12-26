"""Tamper-evident audit log (X2): every row carries its own hash and the hash of the row before it.

Existing rows are chained in the order of their ids. That only proves that nobody changed them after this upgrade, so the
upgrade is recorded as a row of its own.
"""
from datetime import datetime, timezone
from types import SimpleNamespace

from alembic import op
import sqlalchemy as sa

from app.audit.chain import CHAIN_STARTED, GENESIS, row_hash

revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None

LOG = sa.table('audit_logs', sa.column('id', sa.Integer), sa.column('timestamp', sa.DateTime(timezone=True)),
               sa.column('actor_username', sa.String), sa.column('action', sa.String), sa.column('resource', sa.String),
               sa.column('result', sa.String), sa.column('ip_address', sa.String), sa.column('details', sa.JSON),
               sa.column('prev_hash', sa.String), sa.column('hash', sa.String))


def upgrade() -> None:
    # Adding a column locks the table, so nobody can write rows during the upgrade.
    op.add_column('audit_logs', sa.Column('prev_hash', sa.String(length=64), nullable=True))
    op.add_column('audit_logs', sa.Column('hash', sa.String(length=64), nullable=True))
    connection, now = op.get_bind(), datetime.now(timezone.utc)
    # A row without a time cannot be hashed.
    connection.execute(sa.update(LOG).where(LOG.c.timestamp.is_(None)).values(timestamp=now))
    last, count, previous, update = 0, 0, GENESIS, sa.update(LOG).where(LOG.c.id == sa.bindparam('row_id'))
    while rows := connection.execute(sa.select(LOG).where(LOG.c.id > last).order_by(LOG.c.id).limit(1000)).all():
        values = []
        for row in rows:
            values.append({'row_id': row.id, 'prev_hash': previous, 'hash': row_hash(previous, row)})
            previous = values[-1]['hash']
        connection.execute(update.values(prev_hash=sa.bindparam('prev_hash'), hash=sa.bindparam('hash')), values)
        last, count = rows[-1].id, count + len(rows)
    op.alter_column('audit_logs', 'prev_hash', nullable=False)
    op.alter_column('audit_logs', 'hash', nullable=False)

    start = {'id': last + 1, 'timestamp': now, 'actor_username': 'system:migration', 'action': CHAIN_STARTED, 'resource': 'audit_logs',
             'result': 'SUCCESS', 'ip_address': '127.0.0.1',
             'details': {'older_rows': count, 'note': 'Older rows are protected only from this moment on.'}}
    connection.execute(sa.insert(LOG).values(**start, prev_hash=previous, hash=row_hash(previous, SimpleNamespace(**start))))


def downgrade() -> None:
    op.drop_column('audit_logs', 'hash')
    op.drop_column('audit_logs', 'prev_hash')
    # From 0004 on the application numbers the rows itself, so the sequence is behind.
    op.execute("SELECT setval(pg_get_serial_sequence('audit_logs', 'id'), (SELECT coalesce(max(id), 0) + 1 FROM audit_logs), false)")
