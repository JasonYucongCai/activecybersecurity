Write-Host "=== DEEP PROCESS ANALYSIS ===" -ForegroundColor Cyan
Write-Host ""

# 1. Processes running from temp/user-writable locations
Write-Host "--- Processes from TEMP / Downloads / AppData Local ---" -ForegroundColor Yellow
Get-Process | ForEach-Object {
    try {
        $path = $_.Path
        if ($path -and ($path -match "\\Temp\\|\\tmp\\|\\Downloads\\|\\AppData\\Local\\Temp\\")) {
            [PSCustomObject]@{
                PID = $_.Id
                Name = $_.ProcessName
                Path = $path
                Company = (Get-Item $path -ErrorAction SilentlyContinue).VersionInfo.CompanyName
            }
        }
    } catch {}
} | Format-Table -AutoSize

# 2. Processes without digital signatures (unsigned executables)
Write-Host "--- Unsigned Running Executables ---" -ForegroundColor Yellow
Get-Process | ForEach-Object {
    try {
        $path = $_.Path
        if ($path -and (Test-Path $path)) {
            $sig = Get-AuthenticodeSignature $path -ErrorAction SilentlyContinue
            if ($sig.Status -ne "Valid") {
                [PSCustomObject]@{
                    PID = $_.Id
                    Name = $_.ProcessName
                    Path = $path
                    SigStatus = $sig.Status
                }
            }
        }
    } catch {}
} | Format-Table -AutoSize

# 3. Check for processes with high handle count (possible injection)
Write-Host "--- Processes with High Handle Count (>2000) ---" -ForegroundColor Yellow
Get-Process | Where-Object { $_.HandleCount -gt 2000 } |
    Select-Object Id, ProcessName, HandleCount, @{N='CPU(s)';E={$_.CPU}}, WorkingSet64 |
    Sort-Object HandleCount -Descending |
    Format-Table -AutoSize

# 4. Check loaded modules/DLLs for non-standard paths
Write-Host "--- Non-System32 DLLs in Critical Processes ---" -ForegroundColor Yellow
$critical = @("lsass", "winlogon", "svchost", "explorer", "csrss")
foreach ($pname in $critical) {
    $proc = Get-Process -Name $pname -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($proc) {
        $modules = $proc.Modules | Where-Object { $_.FileName -notmatch "System32|SysWOW64|WinSxS|Program Files|WindowsApps" }
        if ($modules) {
            Write-Host "--- $pname (PID: $($proc.Id)) unusual modules: ---" -ForegroundColor Red
            $modules | Select-Object ModuleName, FileName | Format-Table -AutoSize
        }
    }
}

Write-Host ""
Write-Host "=== SENSITIVE REGISTRY PATHS ===" -ForegroundColor Cyan
# Check Image File Execution Options (debugger hijack)
$ifeo = Get-Item "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*" -ErrorAction SilentlyContinue |
    Where-Object { $_.GetValue("Debugger") }
if ($ifeo) {
    Write-Host "!!! IFEO Debugger entries found (potential persistence):" -ForegroundColor Red
    $ifeo | ForEach-Object { Write-Host "  $($_.PSChildName): $($_.GetValue('Debugger'))" }
} else {
    Write-Host "IFEO Debugger: Clean" -ForegroundColor Green
}

# Check AppInit_DLLs
$appinit = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" -ErrorAction SilentlyContinue
if ($appinit.AppInit_DLLs) {
    Write-Host "!!! AppInit_DLLs set: $($appinit.AppInit_DLLs)" -ForegroundColor Red
} else {
    Write-Host "AppInit_DLLs: Clean" -ForegroundColor Green
}

# Check Winlogon shell
$shell = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
Write-Host "Winlogon Shell: $($shell.Shell)"
Write-Host "Winlogon Userinit: $($shell.Userinit)"
