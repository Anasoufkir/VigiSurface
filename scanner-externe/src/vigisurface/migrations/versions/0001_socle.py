"""socle : clients, autorisations, cibles, scans

Revision ID: 0001
Revises:
Create Date: 2026-12-08 11:34:17.559009
"""
from alembic import op
import sqlalchemy as sa


revision = '0001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('clients',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('nom', sa.String(length=200), nullable=False),
    sa.Column('email', sa.String(length=254), nullable=False),
    sa.Column('offre', sa.String(length=20), nullable=False),
    sa.Column('niveau', sa.String(length=20), nullable=False),
    sa.Column('partenaire_id', sa.Integer(), nullable=True),
    sa.Column('marque', sa.String(length=60), nullable=True),
    sa.Column('serveurs', sa.Integer(), nullable=False),
    sa.Column('statut', sa.String(length=20), nullable=False),
    sa.Column('notes', sa.Text(), nullable=False),
    sa.Column('cree_le', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['partenaire_id'], ['clients.id'], ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('clients', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_clients_email'), ['email'], unique=False)
        batch_op.create_index(batch_op.f('ix_clients_partenaire_id'), ['partenaire_id'], unique=False)

    op.create_table('autorisations',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('reference', sa.String(length=40), nullable=False),
    sa.Column('client_id', sa.Integer(), nullable=True),
    sa.Column('client_nom', sa.String(length=200), nullable=False),
    sa.Column('domaines', sa.JSON(), nullable=False),
    sa.Column('ips', sa.JSON(), nullable=False),
    sa.Column('debut', sa.Date(), nullable=False),
    sa.Column('fin', sa.Date(), nullable=False),
    sa.Column('signee', sa.Boolean(), nullable=False),
    sa.Column('document', sa.String(length=300), nullable=False),
    sa.Column('cree_le', sa.DateTime(timezone=True), nullable=False),
    sa.Column('revoquee_le', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('reference')
    )
    with op.batch_alter_table('autorisations', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_autorisations_client_id'), ['client_id'], unique=False)

    op.create_table('cibles',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('client_id', sa.Integer(), nullable=False),
    sa.Column('valeur', sa.String(length=253), nullable=False),
    sa.Column('mode', sa.String(length=10), nullable=False),
    sa.Column('mensuel', sa.Boolean(), nullable=False),
    sa.Column('jour', sa.Integer(), nullable=False),
    sa.Column('prochain_scan', sa.DateTime(timezone=True), nullable=True),
    sa.Column('cree_le', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('client_id', 'valeur', name='uq_cible_client_valeur')
    )
    with op.batch_alter_table('cibles', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_cibles_client_id'), ['client_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_cibles_prochain_scan'), ['prochain_scan'], unique=False)

    op.create_table('scans',
    sa.Column('id', sa.String(length=40), nullable=False),
    sa.Column('client_id', sa.Integer(), nullable=True),
    sa.Column('cible_id', sa.Integer(), nullable=True),
    sa.Column('cible', sa.String(length=253), nullable=False),
    sa.Column('mode', sa.String(length=10), nullable=False),
    sa.Column('origine', sa.String(length=20), nullable=False),
    sa.Column('statut', sa.String(length=20), nullable=False),
    sa.Column('message', sa.String(length=400), nullable=False),
    sa.Column('marque', sa.String(length=60), nullable=False),
    sa.Column('operateur', sa.String(length=80), nullable=False),
    sa.Column('note', sa.String(length=1), nullable=True),
    sa.Column('score', sa.Integer(), nullable=True),
    sa.Column('critiques', sa.Integer(), nullable=False),
    sa.Column('hautes', sa.Integer(), nullable=False),
    sa.Column('constats', sa.Integer(), nullable=False),
    sa.Column('autorisation_ref', sa.String(length=40), nullable=True),
    sa.Column('resultat', sa.JSON(), nullable=True),
    sa.Column('cree_le', sa.DateTime(timezone=True), nullable=False),
    sa.Column('debut', sa.DateTime(timezone=True), nullable=True),
    sa.Column('fin', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['cible_id'], ['cibles.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_scans_cible'), ['cible'], unique=False)
        batch_op.create_index(batch_op.f('ix_scans_cible_id'), ['cible_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_scans_client_id'), ['client_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_scans_cree_le'), ['cree_le'], unique=False)
        batch_op.create_index(batch_op.f('ix_scans_statut'), ['statut'], unique=False)



def downgrade() -> None:
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_scans_statut'))
        batch_op.drop_index(batch_op.f('ix_scans_cree_le'))
        batch_op.drop_index(batch_op.f('ix_scans_client_id'))
        batch_op.drop_index(batch_op.f('ix_scans_cible_id'))
        batch_op.drop_index(batch_op.f('ix_scans_cible'))

    op.drop_table('scans')
    with op.batch_alter_table('cibles', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_cibles_prochain_scan'))
        batch_op.drop_index(batch_op.f('ix_cibles_client_id'))

    op.drop_table('cibles')
    with op.batch_alter_table('autorisations', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_autorisations_client_id'))

    op.drop_table('autorisations')
    with op.batch_alter_table('clients', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_clients_partenaire_id'))
        batch_op.drop_index(batch_op.f('ix_clients_email'))

    op.drop_table('clients')
