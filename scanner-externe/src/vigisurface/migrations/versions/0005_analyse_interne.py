"""analyse interne et agent

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-08 15:51:03.346393
"""
from alembic import op
import sqlalchemy as sa


revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('serveurs',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('client_id', sa.Integer(), nullable=False),
    sa.Column('nom', sa.String(length=100), nullable=False),
    sa.Column('hote', sa.String(length=253), nullable=False),
    sa.Column('port', sa.Integer(), nullable=False),
    sa.Column('utilisateur', sa.String(length=64), nullable=False),
    sa.Column('methode', sa.String(length=10), nullable=False),
    sa.Column('mode_ssh', sa.String(length=10), nullable=False),
    sa.Column('mensuel', sa.Boolean(), nullable=False),
    sa.Column('prochaine_analyse', sa.DateTime(timezone=True), nullable=True),
    sa.Column('agent_jeton_hash', sa.String(length=64), nullable=True),
    sa.Column('agent_dernier_contact', sa.DateTime(timezone=True), nullable=True),
    sa.Column('agent_silence_signale', sa.Boolean(), nullable=False),
    sa.Column('reference_le', sa.DateTime(timezone=True), nullable=True),
    sa.Column('cree_le', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('agent_jeton_hash'),
    sa.UniqueConstraint('client_id', 'nom', name='uq_serveur_client_nom')
    )
    with op.batch_alter_table('serveurs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_serveurs_client_id'), ['client_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_serveurs_prochaine_analyse'), ['prochaine_analyse'], unique=False)

    op.create_table('analyses_internes',
    sa.Column('id', sa.String(length=40), nullable=False),
    sa.Column('serveur_id', sa.Integer(), nullable=False),
    sa.Column('client_id', sa.Integer(), nullable=False),
    sa.Column('source', sa.String(length=10), nullable=False),
    sa.Column('statut', sa.String(length=20), nullable=False),
    sa.Column('message', sa.String(length=400), nullable=False),
    sa.Column('operateur', sa.String(length=80), nullable=False),
    sa.Column('verdict', sa.String(length=20), nullable=True),
    sa.Column('verdict_label', sa.String(length=40), nullable=True),
    sa.Column('hote_declare', sa.String(length=253), nullable=False),
    sa.Column('vuln', sa.Integer(), nullable=False),
    sa.Column('kev', sa.Integer(), nullable=False),
    sa.Column('p1', sa.Integer(), nullable=False),
    sa.Column('compromission', sa.Integer(), nullable=False),
    sa.Column('correctifs', sa.Integer(), nullable=False),
    sa.Column('collecte_sha256', sa.String(length=64), nullable=False),
    sa.Column('resultat', sa.JSON(), nullable=True),
    sa.Column('cree_le', sa.DateTime(timezone=True), nullable=False),
    sa.Column('fin', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['serveur_id'], ['serveurs.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('analyses_internes', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_analyses_internes_client_id'), ['client_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_analyses_internes_cree_le'), ['cree_le'], unique=False)
        batch_op.create_index(batch_op.f('ix_analyses_internes_serveur_id'), ['serveur_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_analyses_internes_statut'), ['statut'], unique=False)

    with op.batch_alter_table('alertes', schema=None) as batch_op:
        batch_op.add_column(sa.Column('analyse_id', sa.String(length=40), nullable=True))
        batch_op.alter_column('scan_id',
               existing_type=sa.VARCHAR(length=40),
               nullable=True)
        batch_op.create_index(batch_op.f('ix_alertes_analyse_id'), ['analyse_id'], unique=False)
        batch_op.create_foreign_key('fk_alertes_analyse_id', 'analyses_internes', ['analyse_id'], ['id'], ondelete='CASCADE')

    with op.batch_alter_table('clients', schema=None) as batch_op:
        batch_op.add_column(sa.Column('rapports_email', sa.Boolean(), server_default='1', nullable=False))



def downgrade() -> None:
    op.execute("DELETE FROM alertes WHERE scan_id IS NULL")
    with op.batch_alter_table('clients', schema=None) as batch_op:
        batch_op.drop_column('rapports_email')

    with op.batch_alter_table('alertes', schema=None) as batch_op:
        batch_op.drop_constraint('fk_alertes_analyse_id', type_='foreignkey')
        batch_op.drop_index(batch_op.f('ix_alertes_analyse_id'))
        batch_op.alter_column('scan_id',
               existing_type=sa.VARCHAR(length=40),
               nullable=False)
        batch_op.drop_column('analyse_id')

    with op.batch_alter_table('analyses_internes', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_analyses_internes_statut'))
        batch_op.drop_index(batch_op.f('ix_analyses_internes_serveur_id'))
        batch_op.drop_index(batch_op.f('ix_analyses_internes_cree_le'))
        batch_op.drop_index(batch_op.f('ix_analyses_internes_client_id'))

    op.drop_table('analyses_internes')
    with op.batch_alter_table('serveurs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_serveurs_prochaine_analyse'))
        batch_op.drop_index(batch_op.f('ix_serveurs_client_id'))

    op.drop_table('serveurs')
