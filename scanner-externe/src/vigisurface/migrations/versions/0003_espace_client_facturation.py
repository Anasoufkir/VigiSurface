"""espace client et facturation

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-08 11:44:15.998330
"""
from alembic import op
import sqlalchemy as sa


revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('evenements_stripe',
    sa.Column('id', sa.String(length=80), nullable=False),
    sa.Column('type', sa.String(length=60), nullable=False),
    sa.Column('recu_le', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('demandes',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('nom', sa.String(length=200), nullable=False),
    sa.Column('entreprise', sa.String(length=200), nullable=False),
    sa.Column('email', sa.String(length=254), nullable=False),
    sa.Column('domaine', sa.String(length=253), nullable=False),
    sa.Column('message', sa.Text(), nullable=False),
    sa.Column('ip', sa.String(length=64), nullable=False),
    sa.Column('statut', sa.String(length=20), nullable=False),
    sa.Column('client_id', sa.Integer(), nullable=True),
    sa.Column('cree_le', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('demandes', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_demandes_cree_le'), ['cree_le'], unique=False)

    op.create_table('jetons_connexion',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('client_id', sa.Integer(), nullable=False),
    sa.Column('empreinte', sa.String(length=64), nullable=False),
    sa.Column('expire_le', sa.DateTime(timezone=True), nullable=False),
    sa.Column('utilise_le', sa.DateTime(timezone=True), nullable=True),
    sa.Column('ip', sa.String(length=64), nullable=False),
    sa.Column('cree_le', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('empreinte')
    )
    with op.batch_alter_table('jetons_connexion', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_jetons_connexion_client_id'), ['client_id'], unique=False)

    with op.batch_alter_table('clients', schema=None) as batch_op:
        batch_op.add_column(sa.Column('periodicite', sa.String(length=10), server_default='mensuel', nullable=False))
        batch_op.add_column(sa.Column('mois_offert', sa.Boolean(), server_default='0', nullable=False))
        batch_op.add_column(sa.Column('stripe_customer_id', sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column('stripe_abonnement_id', sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column('abonnement_statut', sa.String(length=20), nullable=True))
        batch_op.create_index(batch_op.f('ix_clients_stripe_abonnement_id'), ['stripe_abonnement_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_clients_stripe_customer_id'), ['stripe_customer_id'], unique=False)



def downgrade() -> None:
    with op.batch_alter_table('clients', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_clients_stripe_customer_id'))
        batch_op.drop_index(batch_op.f('ix_clients_stripe_abonnement_id'))
        batch_op.drop_column('abonnement_statut')
        batch_op.drop_column('stripe_abonnement_id')
        batch_op.drop_column('stripe_customer_id')
        batch_op.drop_column('mois_offert')
        batch_op.drop_column('periodicite')

    with op.batch_alter_table('jetons_connexion', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_jetons_connexion_client_id'))

    op.drop_table('jetons_connexion')
    with op.batch_alter_table('demandes', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_demandes_cree_le'))

    op.drop_table('demandes')
    op.drop_table('evenements_stripe')
