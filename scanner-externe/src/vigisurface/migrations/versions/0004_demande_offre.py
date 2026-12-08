"""offre choisie dans les demandes du site public

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-08 15:00:00
"""
from alembic import op
import sqlalchemy as sa


revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('demandes', schema=None) as batch_op:
        batch_op.add_column(sa.Column('offre', sa.String(length=20), server_default='audit', nullable=False))
        batch_op.add_column(sa.Column('telephone', sa.String(length=40), server_default='', nullable=False))


def downgrade() -> None:
    with op.batch_alter_table('demandes', schema=None) as batch_op:
        batch_op.drop_column('telephone')
        batch_op.drop_column('offre')
