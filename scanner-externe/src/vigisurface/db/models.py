from __future__ import annotations

from datetime import date, datetime, timezone

from sqlalchemy import JSON, Boolean, Date, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Client(Base):
    __tablename__ = "clients"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    nom: Mapped[str] = mapped_column(String(200))
    email: Mapped[str] = mapped_column(String(254), index=True)
    offre: Mapped[str] = mapped_column(String(20), default="audit")
    niveau: Mapped[str] = mapped_column(String(20), default="essentiel")
    partenaire_id: Mapped[int | None] = mapped_column(ForeignKey("clients.id", ondelete="RESTRICT"), index=True)
    marque: Mapped[str | None] = mapped_column(String(60))
    serveurs: Mapped[int] = mapped_column(Integer, default=0)
    statut: Mapped[str] = mapped_column(String(20), default="actif")
    notes: Mapped[str] = mapped_column(Text, default="")
    alertes: Mapped[bool] = mapped_column(Boolean, default=True, server_default="1")
    periodicite: Mapped[str] = mapped_column(String(10), default="mensuel", server_default="mensuel")
    mois_offert: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    stripe_customer_id: Mapped[str | None] = mapped_column(String(64), index=True)
    stripe_abonnement_id: Mapped[str | None] = mapped_column(String(64), index=True)
    abonnement_statut: Mapped[str | None] = mapped_column(String(20))
    cree_le: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    partenaire: Mapped["Client | None"] = relationship(remote_side="Client.id", back_populates="clients_finaux")
    clients_finaux: Mapped[list["Client"]] = relationship(back_populates="partenaire")
    cibles: Mapped[list["Cible"]] = relationship(back_populates="client", cascade="all, delete-orphan")
    autorisations: Mapped[list["Autorisation"]] = relationship(back_populates="client_obj")

    @property
    def est_partenaire(self) -> bool:
        return self.offre == "partenaire"

    @property
    def offre_effective(self) -> str:
        return self.niveau if self.partenaire_id else self.offre

    @property
    def marque_rapport(self) -> str:
        if self.partenaire is not None and self.partenaire.marque:
            return self.partenaire.marque
        return self.marque or "VigiSurface"

    @property
    def abonne(self) -> bool:
        if self.statut != "actif":
            return False
        if self.partenaire is not None:
            return self.partenaire.abonne
        return self.offre in ("essentiel", "complet", "continu", "partenaire")


class Autorisation(Base):
    __tablename__ = "autorisations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    reference: Mapped[str] = mapped_column(String(40), unique=True)
    client_id: Mapped[int | None] = mapped_column(ForeignKey("clients.id", ondelete="SET NULL"), index=True)
    client_nom: Mapped[str] = mapped_column(String(200))
    domaines: Mapped[list] = mapped_column(JSON, default=list)
    ips: Mapped[list] = mapped_column(JSON, default=list)
    debut: Mapped[date] = mapped_column(Date)
    fin: Mapped[date] = mapped_column(Date)
    signee: Mapped[bool] = mapped_column(Boolean, default=False)
    document: Mapped[str] = mapped_column(String(300), default="")
    cree_le: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoquee_le: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    rappel_envoye_le: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    client_obj: Mapped[Client | None] = relationship(back_populates="autorisations")


class Cible(Base):
    __tablename__ = "cibles"
    __table_args__ = (UniqueConstraint("client_id", "valeur", name="uq_cible_client_valeur"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    valeur: Mapped[str] = mapped_column(String(253))
    mode: Mapped[str] = mapped_column(String(10), default="actif")
    mensuel: Mapped[bool] = mapped_column(Boolean, default=True)
    jour: Mapped[int] = mapped_column(Integer, default=1)
    prochain_scan: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    cree_le: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    client: Mapped[Client] = relationship(back_populates="cibles")


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    client_id: Mapped[int | None] = mapped_column(ForeignKey("clients.id", ondelete="SET NULL"), index=True)
    cible_id: Mapped[int | None] = mapped_column(ForeignKey("cibles.id", ondelete="SET NULL"), index=True)
    cible: Mapped[str] = mapped_column(String(253), index=True)
    mode: Mapped[str] = mapped_column(String(10))
    origine: Mapped[str] = mapped_column(String(20), default="manuel")
    statut: Mapped[str] = mapped_column(String(20), default="en_attente", index=True)
    message: Mapped[str] = mapped_column(String(400), default="")
    marque: Mapped[str] = mapped_column(String(60), default="VigiSurface")
    operateur: Mapped[str] = mapped_column(String(80), default="")
    note: Mapped[str | None] = mapped_column(String(1))
    score: Mapped[int | None] = mapped_column(Integer)
    critiques: Mapped[int] = mapped_column(Integer, default=0)
    hautes: Mapped[int] = mapped_column(Integer, default=0)
    constats: Mapped[int] = mapped_column(Integer, default=0)
    autorisation_ref: Mapped[str | None] = mapped_column(String(40))
    resultat: Mapped[dict | None] = mapped_column(JSON)
    cree_le: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    debut: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    fin: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    client: Mapped[Client | None] = relationship()
    cible_obj: Mapped[Cible | None] = relationship()

    def result_model(self):
        from ..models import ScanResult

        return ScanResult.model_validate(self.resultat) if self.resultat else None


class Alerte(Base):
    __tablename__ = "alertes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[int | None] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    gravite: Mapped[str] = mapped_column(String(20))
    titre: Mapped[str] = mapped_column(String(300))
    detail: Mapped[str] = mapped_column(Text, default="")
    cle: Mapped[str] = mapped_column(String(400))
    envoyee_le: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cree_le: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    scan: Mapped[Scan] = relationship()


class Envoi(Base):
    __tablename__ = "envois"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    type: Mapped[str] = mapped_column(String(20))
    destinataire: Mapped[str] = mapped_column(String(254))
    sujet: Mapped[str] = mapped_column(String(300))
    statut: Mapped[str] = mapped_column(String(20))
    erreur: Mapped[str] = mapped_column(String(400), default="")
    client_id: Mapped[int | None] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[str | None] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    cree_le: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class JetonConnexion(Base):
    __tablename__ = "jetons_connexion"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    empreinte: Mapped[str] = mapped_column(String(64), unique=True)
    expire_le: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    utilise_le: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ip: Mapped[str] = mapped_column(String(64), default="")
    cree_le: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Demande(Base):
    __tablename__ = "demandes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    nom: Mapped[str] = mapped_column(String(200))
    entreprise: Mapped[str] = mapped_column(String(200))
    email: Mapped[str] = mapped_column(String(254))
    domaine: Mapped[str] = mapped_column(String(253))
    offre: Mapped[str] = mapped_column(String(20), default="audit", server_default="audit")
    telephone: Mapped[str] = mapped_column(String(40), default="", server_default="")
    message: Mapped[str] = mapped_column(Text, default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    statut: Mapped[str] = mapped_column(String(20), default="nouvelle")
    client_id: Mapped[int | None] = mapped_column(ForeignKey("clients.id", ondelete="SET NULL"))
    cree_le: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class EvenementStripe(Base):
    __tablename__ = "evenements_stripe"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    type: Mapped[str] = mapped_column(String(60))
    recu_le: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
