# Advanced PowerShell: Sigma Rule Export & SIEM Integration
# Converts the current host's security posture into Sigma rules
# for import into SIEM platforms.
#
# Usage: .\export_sigma_rules.ps1 [-OutputDir ".\sigma_export"]

param(
    [string]$OutputDir = ".\sigma_export"
)

$ErrorActionPreference = "SilentlyContinue"
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

Write-Host "=== Sigma Rule Export for SIEM Integration ===" -ForegroundColor Cyan

$rules = @()
$date = Get-Date -Format "yyyy-MM-dd"

# ── Rule 1: Unusual Listening Ports ──
$listeningPorts = Get-NetTCPConnection -State Listen |
    Where-Object { $_.LocalPort -notin @(80,443,3389,5985,5986,22,445,135,139) }

if ($listeningPorts) {
    $rules += @{
        title = "Unusual Listening Ports Detected"
        id = "acd-net-001"
        status = "experimental"
        description = "Non-standard ports in listening state on $env:COMPUTERNAME"
        date = $date
        tags = @("attack.t1571", "attack.command_and_control")
        logsource = @{category = "network_connection"; product = "windows"}
        detection = @{
            selection = @{DestinationPort = ($listeningPorts.LocalPort | Sort-Object -Unique)}
            condition = "selection"
        }
        level = "medium"
    }
}

# ── Rule 2: Unsigned Binaries ──
$unsigned = @()
Get-Process | ForEach-Object {
    try {
        $path = $_.Path
        if ($path -and (Test-Path $path)) {
            $sig = Get-AuthenticodeSignature $path -EA SilentlyContinue
            if ($sig.Status -ne "Valid") {
                $unsigned += $_.ProcessName
            }
        }
    } catch {}
}
$unsigned = $unsigned | Sort-Object -Unique

if ($unsigned.Count -gt 2) {
    $rules += @{
        title = "Multiple Unsigned Processes Running"
        id = "acd-proc-001"
        status = "experimental"
        description = "$($unsigned.Count) processes with invalid/missing code signatures on $env:COMPUTERNAME"
        date = $date
        tags = @("attack.t1574.002", "attack.defense_evasion")
        logsource = @{category = "process_creation"; product = "windows"}
        detection = @{
            keywords = $unsigned
            condition = "keywords"
        }
        level = "medium"
    }
}

# ── Rule 3: AppData DLL Loading ──
$appDataDlls = @()
Get-Process | ForEach-Object {
    try {
        $_.Modules | Where-Object { $_.FileName -match "\\Users\\" -and $_.FileName -match "\.dll$" } |
            ForEach-Object { $appDataDlls += Split-Path $_.FileName -Leaf }
    } catch {}
}
$appDataDlls = $appDataDlls | Sort-Object -Unique

if ($appDataDlls.Count -gt 3) {
    $rules += @{
        title = "User-Space DLLs Loaded in Processes"
        id = "acd-dll-001"
        status = "experimental"
        description = "$($appDataDlls.Count) unique DLLs loaded from user-space paths"
        date = $date
        tags = @("attack.t1574.002", "attack.persistence")
        logsource = @{category = "image_load"; product = "windows"}
        detection = @{
            selection = @{ImageLoaded|contains = "\Users\"}
            condition = "selection"
        }
        level = "low"
    }
}

# ── Export ──
$rules | ForEach-Object {
    $filename = "$($_.id).yml"
    $filepath = Join-Path $OutputDir $filename
    
    # Manual YAML serialization (no module dependency)
    $yaml = @"
title: $($_.title)
id: $($_.id)
status: $($_.status)
description: $($_.description)
date: $($_.date)
tags:
$($_.tags | ForEach-Object { "  - $_" } | Out-String)
logsource:
  category: $($_.logsource.category)
  product: $($_.logsource.product)
detection:
  $($_.detection | ConvertTo-Json -Depth 3)
level: $($_.level)
"@
    $yaml | Out-File -FilePath $filepath -Encoding UTF8
}

Write-Host "Exported $($rules.Count) Sigma rules to: $OutputDir" -ForegroundColor Green
Write-Host "Import these into your SIEM (Splunk, Elastic, Sentinel, etc.)" -ForegroundColor Cyan
