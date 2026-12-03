# =============================================================================
# Démonstration check_sec pour Windows (PowerShell) - équivalent de demo.sh
#
#   powershell -ExecutionPolicy Bypass -File .\demo.ps1           démonstration
#   powershell -ExecutionPolicy Bypass -File .\demo.ps1 -Clean    arrête et supprime le laboratoire
#
# Prérequis : Docker Desktop installé ET démarré (icône baleine : "Engine running").
# =============================================================================
param([switch]$Clean)

$ErrorActionPreference = 'Continue'
Set-Location -Path $PSScriptRoot

function Step([string]$Text) { Write-Host ""; Write-Host "== $Text" -ForegroundColor Cyan }
function Die([string]$Text)  { Write-Host ""; Write-Host "[ERREUR] $Text" -ForegroundColor Red; exit 3 }

if ($Clean) {
    docker compose --profile tools down -v --remove-orphans
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue reports, baselines
    Write-Host "Laboratoire supprimé."
    exit 0
}

Step "Vérifications"
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Die "Docker Desktop n'est pas installé : https://www.docker.com/products/docker-desktop/"
}
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Die "Docker Desktop ne tourne pas : lancez-le et attendez 'Engine running', puis relancez ce script."
}
docker compose version *> $null
if ($LASTEXITCODE -ne 0) { Die "'docker compose' est indisponible : mettez Docker Desktop à jour." }
Write-Host "[OK] $(docker --version)"

Step "0. Construction des images (première fois : 3 à 10 minutes)"
docker compose --profile tools build
if ($LASTEXITCODE -ne 0) { Die "La construction a échoué (voir les messages ci-dessus)." }
New-Item -ItemType Directory -Force -Path reports, baselines | Out-Null

Step "1. Démarrage de la cible (Debian 12 + SSH + nginx)"
docker compose up -d target
if ($LASTEXITCODE -ne 0) { Die "Impossible de démarrer la cible." }
$ready = $false
for ($i = 0; $i -lt 90; $i++) {
    $logs = docker compose logs target 2>&1 | Out-String
    if ($logs -match 'READY') { $ready = $true; break }
    Start-Sleep -Seconds 1
}
if (-not $ready) { docker compose logs --tail 30 target; Die "La cible n'a pas démarré (journal ci-dessus)." }
docker compose ps

Step "2. Premier scan SSH (lecture seule)"
docker compose run --rm bastion scan
if ($LASTEXITCODE -gt 2) { Die "Échec du scan." }

Step "3. Validation de la référence"
docker compose run --rm bastion baseline "Serveur sain, validé lors de la démo"
if ($LASTEXITCODE -ne 0) { Die "Échec de la validation de la référence." }

Step "4. Compromission simulée de la cible"
docker compose exec -T target /lab/compromise.sh

Step "5. Nouveau scan"
docker compose run --rm bastion scan
$code = $LASTEXITCODE

Step "6. Vue du périmètre (inventaire du labo : la cible + un serveur jamais audité)"
docker compose run --rm --no-deps bastion perimetre
Write-Host ""
if ($code -eq 2) { Write-Host "[OK] Résultat attendu : ÉCART SUSPECT (code 2)" -ForegroundColor Green }
else { Write-Host "[!] Code inattendu : $code" -ForegroundColor Yellow }

$reports = Get-ChildItem -Path reports -Filter *.html | Sort-Object LastWriteTime -Descending
$perimetre = $reports | Where-Object { $_.Name -like "perimetre-*" } | Select-Object -First 1
Write-Host ""
Write-Host "Rapports :"
$reports | Select-Object -First 3 | ForEach-Object { Write-Host "  $($_.FullName)" }
$serveur = $reports | Where-Object { $_.Name -notlike "perimetre-*" } | Select-Object -First 1
if ($serveur)   { Write-Host "Ouverture du rapport du serveur...";  Start-Process $serveur.FullName }
if ($perimetre) { Write-Host "Ouverture de la vue du périmètre..."; Start-Process $perimetre.FullName }
Write-Host ""
Write-Host "La cible tourne toujours : docker compose ps   |   nettoyage : .\demo.ps1 -Clean"
