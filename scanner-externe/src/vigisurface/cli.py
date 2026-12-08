from __future__ import annotations

import json
import os
from datetime import date

import typer

from .authz import Authorization, AuthorizationStore
from .config import get_settings
from .journal import Journal
from .models import Mode, ScanResult
from .report import write_pdf
from .scanner import ScanRefused, run_scan, scan_dir

app = typer.Typer(help="VigiSurface : exposition Internet non intrusive et rapport dirigeant.",
                  no_args_is_help=True)
auth_app = typer.Typer(help="Gérer les autorisations de scan.", no_args_is_help=True)
app.add_typer(auth_app, name="autorisation")


@app.command()
def scan(
    cible: str = typer.Argument(..., help="Domaine ou adresse IP"),
    mode: Mode = typer.Option(Mode.passif, "--mode", "-m", help="passif ou actif"),
    pdf: bool = typer.Option(True, "--pdf/--sans-pdf"),
    marque: str = typer.Option("VigiSurface", "--marque", help="Nom affiché (marque blanche)"),
    annexe: bool = typer.Option(True, "--annexe/--sans-annexe", help="Annexe technique dans le PDF"),
) -> None:
    """Lancer un scan (passif par défaut ; actif seulement si une autorisation valide existe)."""
    settings = get_settings()
    try:
        result = run_scan(cible, mode, settings, operator=os.environ.get("USER", "cli"),
                          progress=lambda m: typer.echo(f"· {m}"))
    except ScanRefused as exc:
        typer.secho(f"Scan refusé : {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2)
    typer.echo(f"Note {result.grade} ({result.score}/100), {len(result.findings)} constat(s)")
    for f in result.sorted_findings()[:10]:
        typer.echo(f"  [{f.severity.value}] {f.title} ({f.status.value})")
    out = scan_dir(settings, result.scan_id)
    if pdf:
        path = write_pdf(result, out / "rapport.pdf", marque, annexe)
        typer.echo(f"Rapport : {path}")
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
) -> None:
    """Enregistrer une autorisation signée."""
    auth = Authorization(reference=reference, client=client, domaines=domaine, ips=ip,
                         debut=date.fromisoformat(debut), fin=date.fromisoformat(fin),
                         signee=signee, document=document)
    settings = get_settings()
    AuthorizationStore(settings.authorizations_file).add(auth)
    Journal(settings.journal_file).write("autorisation_ajoutee", reference=auth.reference,
                                         client=auth.client, domaines=auth.domaines, ips=auth.ips,
                                         debut=auth.debut, fin=auth.fin, signee=auth.signee)
    typer.echo(f"{auth.reference} enregistrée{'' if signee else ' (NON signée : scan actif bloqué)'}")


@auth_app.command("lister")
def auth_list() -> None:
    """Lister les autorisations."""
    today = date.today()
    for a in AuthorizationStore(get_settings().authorizations_file).load():
        etat = "valide" if a.is_valid_on(today) else "inactive"
        typer.echo(f"{a.reference}  {a.client}  {a.debut}→{a.fin}  {etat}  "
                   f"domaines={','.join(a.domaines)}  ips={','.join(a.ips)}")


@auth_app.command("supprimer")
def auth_remove(reference: str) -> None:
    """Supprimer (révoquer) une autorisation."""
    settings = get_settings()
    if AuthorizationStore(settings.authorizations_file).remove(reference):
        Journal(settings.journal_file).write("autorisation_revoquee", reference=reference.upper())
        typer.echo(f"{reference.upper()} supprimée")
    else:
        typer.echo("Référence inconnue")
        raise typer.Exit(1)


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
