# Advanced PowerShell: Real-Time ETW Trace Session Startup
# Starts an ETW trace session for kernel-level security event collection.
# Requires: Administrator privileges
#
# Usage: .\start_etw_trace.ps1 [-DurationSeconds 60] [-OutputDir ".\outputs"]

param(
    [int]$DurationSeconds = 60,
    [string]$OutputDir = ".\outputs"
)

$ErrorActionPreference = "Stop"
$sessionName = "ActiveCyberDefense_ETW"
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$etlPath = Join-Path $OutputDir "etw_trace_$timestamp.etl"

# Ensure output directory exists
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

Write-Host "=== Starting ETW Trace Session ===" -ForegroundColor Cyan
Write-Host "Session: $sessionName"
Write-Host "Duration: $DurationSeconds seconds"
Write-Host "Output: $etlPath"

# Stop any existing session
try {
    logman stop $sessionName -ets 2>$null
    Start-Sleep -Seconds 2
} catch {}

# Create trace with key providers
# Kernel-Process: Process creation/termination
# Kernel-File: File I/O events
# Kernel-Network: TCP/UDP events
# Threat-Intelligence: Advanced security events (Win10 1809+)
# Sysmon: If installed, process/network/file/registry events

$providers = @(
    'Microsoft-Windows-Kernel-Process',
    'Microsoft-Windows-Kernel-Network',
    'Microsoft-Windows-Threat-Intelligence'
)

$providerArgs = ($providers | ForEach-Object { "-p `"$_`"" }) -join " "

$createCmd = @"
logman create trace $sessionName -o "$etlPath" $providerArgs -ets
"@

Write-Host "`nCreating trace session..."
Invoke-Expression $createCmd

if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to create ETW trace session."
    exit 1
}

Write-Host "Trace session started. Collecting for $DurationSeconds seconds..." -ForegroundColor Green

# Monitor for the specified duration
$elapsed = 0
while ($elapsed -lt $DurationSeconds) {
    Start-Sleep -Seconds 10
    $elapsed += 10
    Write-Host "  ... $elapsed / $DurationSeconds seconds"
}

# Stop the session
Write-Host "`nStopping trace session..."
logman stop $sessionName -ets

if (Test-Path $etlPath) {
    $size = (Get-Item $etlPath).Length
    Write-Host "Trace captured: $etlPath ($([math]::Round($size/1KB, 1)) KB)" -ForegroundColor Green
    
    # Convert to CSV for analysis
    $csvPath = $etlPath -replace '\.etl$', '.csv'
    Write-Host "Converting to CSV: $csvPath"
    tracerpt $etlPath -o $csvPath -of CSV -summary "$($etlPath -replace '\.etl$', '_summary.txt')"
    
    Write-Host "Done." -ForegroundColor Green
} else {
    Write-Warning "ETL file not found. Trace may have failed."
}
