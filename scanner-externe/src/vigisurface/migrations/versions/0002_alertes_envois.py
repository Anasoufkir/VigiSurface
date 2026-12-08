"""alertes et envois

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-08 11:41:13.420952
"""
from alembic import op
import sqlalchemy as sa


revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('alertes',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('scan_id', sa.String(length=40), nullable=False),
    sa.Column('client_id', sa.Integer(), nullable=True),
    sa.Column('gravite', sa.String(length=20), nullable=False),
    sa.Column('titre', sa.String(length=300), nullable=False),
    sa.Column('detail', sa.Text(), nullable=False),
    sa.Column('cle', sa.String(length=400), nullable=False),
    sa.Column('envoyee_le', sa.DateTime(timezone=True), nullable=True),
    sa.Column('cree_le', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['scan_id'], ['scans.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('alertes', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_alertes_client_id'), ['client_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_alertes_cree_le'), ['cree_le'], unique=False)
        batch_op.create_index(batch_op.f('ix_alertes_scan_id'), ['scan_id'], unique=False)

    op.create_table('envois',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('type', sa.String(length=20), nullable=False),
    sa.Column('destinataire', sa.String(length=254), nullable=False),
    sa.Column('sujet', sa.String(length=300), nullable=False),
    sa.Column('statut', sa.String(length=20), nullable=False),
    sa.Column('erreur', sa.String(length=400), nullable=False),
    sa.Column('client_id', sa.Integer(), nullable=True),
    sa.Column('scan_id', sa.String(length=40), nullable=True),
    sa.Column('cree_le', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['scan_id'], ['scans.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('envois', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_envois_client_id'), ['client_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_envois_cree_le'), ['cree_le'], unique=False)
        batch_op.create_index(batch_op.f('ix_envois_scan_id'), ['scan_id'], unique=False)

    with op.batch_alter_table('autorisations', schema=None) as batch_op:
        batch_op.add_column(sa.Column('rappel_envoye_le', sa.DateTime(timezone=True), nullable=True))

    with op.batch_alter_table('clients', schema=None) as batch_op:
        batch_op.add_column(sa.Column('alertes', sa.Boolean(), server_default='1', nullable=False))



def downgrade() -> None:
    with op.batch_alter_table('clients', schema=None) as batch_op:
        batch_op.drop_column('alertes')

    with op.batch_alter_table('autorisations', schema=None) as batch_op:
        batch_op.drop_column('rappel_envoye_le')

    with op.batch_alter_table('envois', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_envois_scan_id'))
        batch_op.drop_index(batch_op.f('ix_envois_cree_le'))
        batch_op.drop_index(batch_op.f('ix_envois_client_id'))

    op.drop_table('envois')
    with op.batch_alter_table('alertes', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_alertes_scan_id'))
        batch_op.drop_index(batch_op.f('ix_alertes_cree_le'))
        batch_op.drop_index(batch_op.f('ix_alertes_client_id'))

    op.drop_table('alertes')
