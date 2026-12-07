# =============================================================================
# Veille quotidienne check_sec pour Windows (Docker Desktop) - équivalent de deploy/cron/checksec-cron.sh veille
#
#   powershell -ExecutionPolicy Bypass -File .\checksec-veille.ps1
#   powershell -ExecutionPolicy Bypass -File .\checksec-veille.ps1 -EnvFile C:\chemin\checksec.env
#
# Planification : installer-tache-veille.ps1 (tâche planifiée quotidienne).
# Configuration et secrets : même format que deploy/cron/checksec.env.example (CLE="valeur"),
# par défaut %ProgramData%\check_sec\checksec.env, lisible par vous seul (voir docs/veille.md).
# Codes de sortie : 0 rien de neuf · 1 changements · 2 urgent (KEV, P1) · 3 problème
# =============================================================================
param([string]$EnvFile = (Join-Path $env:ProgramData 'check_sec\checksec.env'))

$ErrorActionPreference = 'Stop'
$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$LogDir = Join-Path $env:ProgramData 'check_sec\logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$Log = Join-Path $LogDir 'veille.log'

function Write-Log([string]$Text) { Add-Content -Path $Log -Value $Text -Encoding UTF8; Write-Host $Text }

# Lecture de la configuration (CLE="valeur" ; lignes vides et commentaires ignorés)
$conf = @{}
if (Test-Path $EnvFile) {
    foreach ($line in Get-Content -Path $EnvFile -Encoding UTF8) {
        if ($line -match '^\s*([A-Z_][A-Z0-9_]*)\s*=\s*"?(.*?)"?\s*$') { $conf[$Matches[1]] = $Matches[2] }
    }
} else {
    Write-Log "Configuration absente ($EnvFile) : veille sans notification."
}
function Get-Conf([string]$Name, [string]$Default = '') {
    if ($conf.ContainsKey($Name) -and $conf[$Name] -ne '') { return $conf[$Name] } else { return $Default }
}

# Secrets et options globales : transmis au conteneur par l'environnement, jamais en argument
$env:CHECKSEC_WEBHOOK       = Get-Conf 'CHECKSEC_WEBHOOK'
$env:CHECKSEC_SMTP_PASSWORD = Get-Conf 'CHECKSEC_SMTP_PASSWORD'
$env:CHECKSEC_OPTS          = Get-Conf 'CHECKSEC_OPTIONS'

$a = @('veille')
if (Get-Conf 'CHECKSEC_SURVEILLER') { $a += @('--surveiller', (Get-Conf 'CHECKSEC_SURVEILLER')) }
if ((Get-Conf 'CHECKSEC_MASQUER' '0') -eq '1') { $a += '--masquer-hotes' }
if ((Get-Conf 'CHECKSEC_NOTIFIER' 'changements') -eq 'urgent') { $a += '--seulement-urgent' }
if ((Get-Date).DayOfWeek -eq 'Monday') { $a += '--toujours' }       # preuve hebdomadaire de bon fonctionnement
if (Get-Conf 'CHECKSEC_MAIL_TO') {
    $a += @('--mail-to', (Get-Conf 'CHECKSEC_MAIL_TO'), '--smtp-host', (Get-Conf 'CHECKSEC_SMTP_HOST' 'localhost'),
            '--smtp-port', (Get-Conf 'CHECKSEC_SMTP_PORT' '587'), '--smtp-tls', (Get-Conf 'CHECKSEC_SMTP_TLS' 'starttls'))
    if (Get-Conf 'CHECKSEC_MAIL_FROM') { $a += @('--mail-from', (Get-Conf 'CHECKSEC_MAIL_FROM')) }
    if (Get-Conf 'CHECKSEC_SMTP_USER') { $a += @('--smtp-user', (Get-Conf 'CHECKSEC_SMTP_USER')) }
}
if ($env:CHECKSEC_WEBHOOK) { $a += @('--webhook-format', (Get-Conf 'CHECKSEC_WEBHOOK_FORMAT' 'slack')) }

$ErrorActionPreference = 'Continue'      # les messages de docker sur stderr ne sont pas des erreurs fatales
Write-Log ("== {0} checksec veille" -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
docker info *> $null
if ($LASTEXITCODE -ne 0) { Write-Log "Docker Desktop ne tourne pas : veille impossible."; exit 3 }

& docker compose -f (Join-Path $Repo 'compose.yaml') run --rm -T --no-deps bastion @a 2>&1 |
    ForEach-Object { Write-Log "$_" }
$code = $LASTEXITCODE
Write-Log "== fin (code $code : 0 rien de neuf · 1 changements · 2 urgent · 3 problème)"
exit $code
