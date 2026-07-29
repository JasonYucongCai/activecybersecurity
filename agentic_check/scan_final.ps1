Write-Host "=== FINAL SECURITY CHECKS ===" -ForegroundColor Cyan

# 1. Kaspersky scan check
Write-Host "`n--- Kaspersky AV Status ---" -ForegroundColor Yellow
$avpPath = "C:\Program Files (x86)\Kaspersky Lab\Kaspersky 21.25\avp.com"
if (Test-Path $avpPath) {
    Write-Host "Kaspersky installed at: $avpPath"
    # Try to get Kaspersky status  
    try {
        $result = & $avpPath status 2>&1
        Write-Host "Status: $result"
    } catch {
        Write-Host "Cannot query Kaspersky status: $_"
    }
} else {
    Write-Host "Kaspersky avp.com not found at expected path"
}

# 2. Browser Extensions Check
Write-Host "`n--- Chrome Extensions ---" -ForegroundColor Yellow
$chromeExt = "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Extensions"
if (Test-Path $chromeExt) {
    $extFolders = Get-ChildItem $chromeExt -Directory -ErrorAction SilentlyContinue
    foreach ($ext in $extFolders) {
        $manifestPath = Join-Path $ext.FullName "*\manifest.json"
        $manifests = Get-ChildItem $manifestPath -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($manifests) {
            try {
                $json = Get-Content $manifests.FullName -Raw | ConvertFrom-Json
                Write-Host "  ID: $($ext.Name)"
                Write-Host "    Name: $($json.name)"
                Write-Host "    Version: $($json.version)"
            } catch {}
        }
    }
} else {
    Write-Host "Chrome extensions folder not found"
}

# 3. Edge Extensions
Write-Host "`n--- Edge Extensions ---" -ForegroundColor Yellow
$edgeExt = "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Extensions"
if (Test-Path $edgeExt) {
    $extFolders = Get-ChildItem $edgeExt -Directory -ErrorAction SilentlyContinue
    foreach ($ext in $extFolders) {
        $manifestPath = Join-Path $ext.FullName "*\manifest.json"
        $manifests = Get-ChildItem $manifestPath -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($manifests) {
            try {
                $json = Get-Content $manifests.FullName -Raw | ConvertFrom-Json
                Write-Host "  ID: $($ext.Name)"
                Write-Host "    Name: $($json.name)"
                Write-Host "    Version: $($json.version)"
            } catch {}
        }
    }
} else {
    Write-Host "Edge extensions folder not found"
}

# 4. Check for recently created files in system directories
Write-Host "`n--- Recently Modified Files in System32 (last 7 days) ---" -ForegroundColor Yellow
$recent = Get-ChildItem "$env:SystemRoot\System32" -File -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-7) -and $_.Extension -in @('.exe','.dll','.sys','.bat','.ps1','.vbs','.js') } |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 20
if ($recent) {
    $recent | Select-Object Name, LastWriteTime, Length | Format-Table -AutoSize
} else {
    Write-Host "No unusual recent modifications found"
}

# 5. Check for suspicious named pipes
Write-Host "`n--- Named Pipes ---" -ForegroundColor Yellow
$pipes = [System.IO.Directory]::GetFiles("\\.\pipe\") | ForEach-Object { $_ -replace '\\\\.\\pipe\\', '' }
$suspicious = $pipes | Where-Object { $_ -notmatch '^atsvc|^epmapper|^lsarpc|^samr|^srvsvc|^winreg|^wkssvc|^spoolss|^scerpc|^netlogon|^protected_storage|^ntsvcs|^keysvc|^trkwks|^eventlog|^InitShutdown|^PIPE_EVENTROOT|^Winsock|^TermSrv|^ROUTER|^llsrpc|^net|^ProfMapApi|^TSVCPipe|^SessEnv|^PSHost|^Winsock2|^MsFteWds|^ntlanman|^browser|^spools|^winlogonrpc|^msgsvc|^wmi|^plugplay' }
Write-Host "Total pipes: $($pipes.Count)"
Write-Host "Non-standard pipes:"
$suspicious | ForEach-Object { Write-Host "  $_" }

# 6. Check AppCompatFlags for shim database exploits
Write-Host "`n--- AppCompat Shims (Custom) ---" -ForegroundColor Yellow
$shimDb = "$env:SystemRoot\AppPatch\sysmain.sdb"
if (Test-Path $shimDb) {
    Write-Host "System shim DB: $shimDb exists (normal)"
}
$customShim = "$env:SystemRoot\AppPatch\Custom\Custom64"
if (Test-Path $customShim) {
    Get-ChildItem $customShim -Filter "*.sdb" -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Host "Custom SDB found: $($_.Name)"
    }
} else {
    Write-Host "No custom shim databases found"
}

# 7. Check LSA packages
Write-Host "`n--- LSA Security Packages ---" -ForegroundColor Yellow
$lsa = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue
Write-Host "Security Packages: $($lsa.'Security Packages')"
Write-Host "Authentication Packages: $($lsa.'Authentication Packages')"
$lsaOsConfig = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig" -ErrorAction SilentlyContinue
if ($lsaOsConfig) {
    Write-Host "OSConfig Security Packages: $($lsaOsConfig.'Security Packages')"
}

# 8. Network providers
Write-Host "`n--- Network Providers ---" -ForegroundColor Yellow
$np = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order" -ErrorAction SilentlyContinue
Write-Host "Provider Order: $($np.ProviderOrder)"

Write-Host "`n=== ALL CHECKS COMPLETE ===" -ForegroundColor Green
