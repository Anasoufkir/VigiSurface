from __future__ import annotations

import json
import os
from datetime import date

import typer

from .authz import Authorization, AuthorizationStore, DbAuthorizationStore
from .config import get_settings
from .journal import Journal
from .models import Mode, ScanResult
from .report import write_pdf
from .scanner import scan_dir

app = typer.Typer(help="VigiSurface : exposition Internet non intrusive et rapport dirigeant.",
                  no_args_is_help=True)
auth_app = typer.Typer(help="Gérer les autorisations de scan.", no_args_is_help=True)
app.add_typer(auth_app, name="autorisation")
db_app = typer.Typer(help="Base de données.", no_args_is_help=True)
app.add_typer(db_app, name="db")
client_app = typer.Typer(help="Gérer les clients.", no_args_is_help=True)
app.add_typer(client_app, name="client")
cible_app = typer.Typer(help="Gérer les cibles surveillées.", no_args_is_help=True)
app.add_typer(cible_app, name="cible")


@app.command()
def scan(
    cible: str = typer.Argument(..., help="Domaine ou adresse IP"),
    mode: Mode = typer.Option(Mode.passif, "--mode", "-m", help="passif ou actif"),
    marque: str = typer.Option("VigiSurface", "--marque", help="Nom affiché (marque blanche)"),
    client_id: int = typer.Option(0, "--client-id", help="Rattacher le scan à un client"),
) -> None:
    """Lancer un scan maintenant (passif par défaut ; actif seulement avec une autorisation valide)."""
    from .db import session_scope
    from .db.models import Client, Scan
    from .planning import new_scan_row
    from .taches import execute_scan

    settings = get_settings()
    with session_scope(settings) as s:
        client = s.get(Client, client_id) if client_id else None
        row = new_scan_row(cible, mode.value, "cli", client,
                           marque=marque if marque != "VigiSurface" or not client else None,
                           operateur=os.environ.get("USER", "cli"))
        s.add(row)
        scan_id = row.id
    etat = execute_scan(scan_id)
    with session_scope(settings) as s:
        row = s.get(Scan, scan_id)
        if etat != "terminé":
            typer.secho(f"Scan {etat} : {row.message}", fg=typer.colors.RED, err=True)
            raise typer.Exit(2)
        typer.echo(f"Note {row.note} ({row.score}/100), {row.constats} constat(s) certain(s)")
    out = scan_dir(settings, scan_id)
    typer.echo(f"Rapport : {out / 'rapport.pdf'}")
    typer.echo(f"Résultat : {out / 'resultat.json'}")


@app.command()
def rapport(scan_id: str, marque: str = typer.Option("VigiSurface", "--marque"),
            annexe: bool = typer.Option(True, "--annexe/--sans-annexe")) -> None:
    """Régénérer le PDF d'un scan existant."""
    settings = get_settings()
    out = scan_dir(settings, scan_id)
    result = ScanResult.model_validate_json((out / "resultat.json").read_text(encoding="utf-8"))
    typer.echo(str(write_pdf(result, out / "rapport.pdf", marque, annexe)))


@app.command()
def journal(limite: int = typer.Option(20, "--limite", "-n")) -> None:
    """Afficher les dernières entrées du journal des scans."""
    for e in Journal(get_settings().journal_file).read(limite):
        typer.echo(json.dumps(e, ensure_ascii=False))


@auth_app.command("ajouter")
def auth_add(
    reference: str = typer.Option(..., "--reference", help="AUT-AAAA-NNN"),
    client: str = typer.Option(..., "--client"),
    domaine: list[str] = typer.Option([], "--domaine", "-d"),
    ip: list[str] = typer.Option([], "--ip", "-i"),
    debut: str = typer.Option(..., "--debut", help="AAAA-MM-JJ"),
    fin: str = typer.Option(..., "--fin", help="AAAA-MM-JJ"),
    signee: bool = typer.Option(False, "--signee", help="Confirme que l'autorisation est signée"),
    document: str = typer.Option("", "--document", help="Chemin du PDF signé"),
    client_id: int = typer.Option(0, "--client-id", help="Client propriétaire"),
) -> None:
    """Enregistrer une autorisation signée."""
    auth = Authorization(reference=reference, client=client, domaines=domaine, ips=ip,
                         debut=date.fromisoformat(debut), fin=date.fromisoformat(fin),
                         signee=signee, document=document)
    settings = get_settings()
    DbAuthorizationStore(settings).add(auth, client_id or None)
    Journal(settings.journal_file).write("autorisation_ajoutee", reference=auth.reference,
                                         client=auth.client, domaines=auth.domaines, ips=auth.ips,
                                         debut=auth.debut, fin=auth.fin, signee=auth.signee)
    typer.echo(f"{auth.reference} enregistrée{'' if signee else ' (NON signée : scan actif bloqué)'}")


@auth_app.command("lister")
def auth_list() -> None:
    """Lister les autorisations."""
    today = date.today()
    for a in DbAuthorizationStore(get_settings()).load():
        etat = "valide" if a.is_valid_on(today) else "inactive"
        typer.echo(f"{a.reference}  {a.client}  {a.debut}→{a.fin}  {etat}  "
                   f"domaines={','.join(a.domaines)}  ips={','.join(a.ips)}")


@auth_app.command("supprimer")
def auth_remove(reference: str) -> None:
    """Supprimer (révoquer) une autorisation."""
    settings = get_settings()
    if DbAuthorizationStore(settings).remove(reference):
        Journal(settings.journal_file).write("autorisation_revoquee", reference=reference.upper())
        typer.echo(f"{reference.upper()} supprimée")
    else:
        typer.echo("Référence inconnue")
        raise typer.Exit(1)


@db_app.command("migrer")
def db_upgrade() -> None:
    """Appliquer les migrations Alembic (création ou mise à jour du schéma)."""
    from .db.migrate import upgrade

    upgrade(get_settings())
    typer.echo("Schéma à jour")


@db_app.command("importer-yaml")
def db_import_yaml() -> None:
    """Importer data/autorisations.yaml (étape 1) dans la base."""
    settings = get_settings()
    items = AuthorizationStore(settings.authorizations_file).load()
    store = DbAuthorizationStore(settings)
    for a in items:
        store.add(a)
    if items:
        settings.authorizations_file.rename(settings.authorizations_file.with_suffix(".yaml.importe"))
    typer.echo(f"{len(items)} autorisation(s) importée(s)")


@client_app.command("ajouter")
def client_add(
    nom: str = typer.Option(..., "--nom"),
    email: str = typer.Option(..., "--email"),
    offre: str = typer.Option("audit", "--offre", help="audit, essentiel, complet, continu, partenaire"),
    partenaire_id: int = typer.Option(0, "--partenaire-id", help="Client final d'une ESN partenaire"),
    niveau: str = typer.Option("essentiel", "--niveau", help="Niveau du client final ESN"),
    marque: str = typer.Option("", "--marque"),
) -> None:
    """Créer un client."""
    from .db import session_scope
    from .db.models import Client

    with session_scope(get_settings()) as s:
        c = Client(nom=nom, email=email.strip().lower(), offre="final" if partenaire_id else offre,
                   niveau=niveau, partenaire_id=partenaire_id or None, marque=marque or None)
        s.add(c)
        s.flush()
        typer.echo(f"Client {c.id} créé")


@client_app.command("lister")
def client_list() -> None:
    """Lister les clients."""
    from sqlalchemy import select

    from .db import session_scope
    from .db.models import Client

    with session_scope(get_settings()) as s:
        for c in s.scalars(select(Client).order_by(Client.id)):
            typer.echo(f"{c.id}  {c.nom}  {c.email}  {c.offre_effective}  {c.statut}"
                       f"{'  partenaire=' + str(c.partenaire_id) if c.partenaire_id else ''}")


@cible_app.command("ajouter")
def cible_add(
    client_id: int = typer.Option(..., "--client-id"),
    valeur: str = typer.Option(..., "--valeur", help="Domaine ou IP"),
    mode: Mode = typer.Option(Mode.actif, "--mode"),
    jour: int = typer.Option(1, "--jour", help="Jour du mois (1-28)"),
    mensuel: bool = typer.Option(True, "--mensuel/--ponctuel"),
) -> None:
    """Ajouter une cible et planifier son scan mensuel."""
    from .authz import validate_target
    from .db import session_scope
    from .db.models import Cible
    from .planning import activate_schedule

    settings = get_settings()
    with session_scope(settings) as s:
        c = Cible(client_id=client_id, valeur=validate_target(valeur), mode=mode.value,
                  jour=max(1, min(jour, 28)), mensuel=mensuel)
        activate_schedule(settings, c)
        s.add(c)
        s.flush()
        typer.echo(f"Cible {c.id} ; prochain scan : {c.prochain_scan or 'aucun'}")


@app.command()
def planificateur(
    une_fois: bool = typer.Option(False, "--une-fois", help="Un seul passage puis sortie"),
    intervalle: int = typer.Option(60, "--intervalle", help="Secondes entre deux passages"),
) -> None:
    """Créer les scans mensuels arrivés à échéance et appliquer la conservation RGPD."""
    import time
    from datetime import datetime, timezone

    from .interne import silent_agents
    from .planning import heartbeat, schedule_due, schedule_internal

    settings = get_settings()
    last_daily = None
    while True:
        now = datetime.now(timezone.utc)
        try:
            created = schedule_due(settings, now)
            if created:
                typer.echo(f"{now:%Y-%m-%d %H:%M} : {len(created)} scan(s) planifié(s)")
            internes = schedule_internal(settings, now)
            if internes:
                typer.echo(f"{now:%Y-%m-%d %H:%M} : {len(internes)} analyse(s) interne(s) planifiée(s)")
            if now.minute % 15 == 0:
                silent_agents(settings, now)
            if last_daily != now.date():
                daily(settings, now)
                last_daily = now.date()
            heartbeat(settings)
        except Exception as exc:  # noqa: BLE001
            typer.secho(f"Erreur du planificateur : {exc}", fg=typer.colors.RED, err=True)
        if une_fois:
            return
        time.sleep(intervalle)


def daily(settings, now) -> None:
    from .alertes import authorization_reminders
    from .planning import purge

    purge(settings, now)
    authorization_reminders(settings, now.date())


@app.command()
def worker(
    file: str = typer.Option("scans", "--file", help="scans (scans externes) ou interne (analyses internes)"),
) -> None:
    """Exécuter les tâches d'une file Redis (une à la fois)."""
    from redis import Redis
    from rq import Queue, Worker

    from .taches import QUEUE_INTERNE, QUEUE_NAME

    settings = get_settings()
    if not settings.redis_url:
        typer.secho("VS_REDIS_URL manquant", fg=typer.colors.RED, err=True)
        raise typer.Exit(2)
    conn = Redis.from_url(settings.redis_url)
    name = QUEUE_INTERNE if file == "interne" else QUEUE_NAME
    Worker([Queue(name, connection=conn)], connection=conn).work(with_scheduler=False)


@app.command()
def web(
    host: str = typer.Option("0.0.0.0", "--host"),
    port: int = typer.Option(4443, "--port"),
    cert: str = typer.Option("", "--cert", envvar="VS_TLS_CERT"),
    key: str = typer.Option("", "--key", envvar="VS_TLS_KEY"),
) -> None:
    """Démarrer l'interface web (HTTPS)."""
    import uvicorn

    if not os.environ.get("VS_WEB_TOKEN"):
        typer.secho("VS_WEB_TOKEN manquant : définissez un jeton d'accès.", fg=typer.colors.RED, err=True)
        raise typer.Exit(2)
    kwargs = {"ssl_certfile": cert, "ssl_keyfile": key} if cert and key else {}
    uvicorn.run("vigisurface.web.app:app", host=host, port=port, proxy_headers=False, **kwargs)


if __name__ == "__main__":
    app()
