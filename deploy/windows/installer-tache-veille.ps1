# =============================================================================
# Installe (ou supprime) la tâche planifiée Windows de la veille check_sec : chaque jour à 7 h 13.
#
#   powershell -ExecutionPolicy Bypass -File .\installer-tache-veille.ps1
#   powershell -ExecutionPolicy Bypass -File .\installer-tache-veille.ps1 -Heure 08:30
#   powershell -ExecutionPolicy Bypass -File .\installer-tache-veille.ps1 -Supprimer
#
# La tâche tourne sous votre compte, session ouverte : Docker Desktop ne démarre qu'avec la session.
# Si l'ordinateur était éteint à l'heure prévue, elle s'exécute dès que possible.
# =============================================================================
param([string]$Heure = '07:13', [string]$EnvFile = (Join-Path $env:ProgramData 'check_sec\checksec.env'),
      [switch]$Supprimer)

$ErrorActionPreference = 'Stop'
$Nom = 'check_sec - veille quotidienne'

if ($Supprimer) {
    Unregister-ScheduledTask -TaskName $Nom -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "Tâche « $Nom » supprimée."
    exit 0
}

$Script = Join-Path $PSScriptRoot 'checksec-veille.ps1'
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Script`" -EnvFile `"$EnvFile`""
$trigger = New-ScheduledTaskTrigger -Daily -At $Heure
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RunOnlyIfNetworkAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Hours 1)
$principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) `
    -LogonType Interactive -RunLevel Limited

Register-ScheduledTask -TaskName $Nom -Action $action -Trigger $trigger -Settings $settings `
    -Principal $principal -Description 'check_sec : nouvelles failles (OSV, CISA KEV, FIRST EPSS)' -Force | Out-Null
Write-Host "Tâche « $Nom » installée : chaque jour à $Heure."
Write-Host "Essai immédiat : Start-ScheduledTask -TaskName '$Nom'"
Write-Host "Journal       : $(Join-Path $env:ProgramData 'check_sec\logs\veille.log')"
