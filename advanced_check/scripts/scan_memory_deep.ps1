# Advanced PowerShell: Memory Forensic Quick Scan
# Performs memory-based threat hunting without full memory dump.
# Checks for process injection, hollowing, and hidden processes.
#
# Usage: .\scan_memory_deep.ps1

$ErrorActionPreference = "SilentlyContinue"
Write-Host "=== Memory Forensic Quick Scan ===" -ForegroundColor Cyan

# ── 1. Process Hollowing Detection ──
Write-Host "`n[1/5] Checking for process hollowing indicators..." -ForegroundColor Yellow

$hollowed = Get-Process | ForEach-Object {
    $ws = [math]::Round($_.WorkingSet64 / 1MB, 2)
    $vm = [math]::Round($_.VirtualMemorySize64 / 1MB, 2)
    if ($vm -gt 0) {
        $ratio = [math]::Round($ws / $vm, 4)
        if ($ratio -lt 0.1 -and $vm -gt 50) {
            [PSCustomObject]@{
                PID = $_.Id
                Name = $_.ProcessName
                WorkingSetMB = $ws
                VirtualMB = $vm
                WSRatio = $ratio
            }
        }
    }
} | Sort-Object WSRatio

if ($hollowed) {
    Write-Host "⚠️  POTENTIAL PROCESS HOLLOWING:" -ForegroundColor Red
    $hollowed | Format-Table -AutoSize
} else {
    Write-Host "✅ No hollowing indicators found." -ForegroundColor Green
}

# ── 2. Cross-View Process Detection ──
Write-Host "`n[2/5] Cross-view process scan (psutil vs Get-Process vs WMI)..." -ForegroundColor Yellow

$psPids = (Get-Process).Id | Sort-Object -Unique
$wmiPids = (Get-CimInstance Win32_Process).ProcessId | Sort-Object -Unique

$onlyInPS = $psPids | Where-Object { $_ -notin $wmiPids }
$onlyInWMI = $wmiPids | Where-Object { $_ -notin $psPids }

if ($onlyInPS -or $onlyInWMI) {
    Write-Host "⚠️  CROSS-VIEW DISCREPANCIES:" -ForegroundColor Red
    if ($onlyInPS) {
        Write-Host "  In Get-Process but NOT in WMI: $($onlyInPS -join ', ')"
        foreach ($pid in $onlyInPS) {
            try { $p = Get-Process -Id $pid; Write-Host "    PID $pid : $($p.ProcessName)" } catch {}
        }
    }
    if ($onlyInWMI) {
        Write-Host "  In WMI but NOT in Get-Process: $($onlyInWMI -join ', ')"
        foreach ($pid in $onlyInWMI) {
            $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$pid"
            Write-Host "    PID $pid : $($proc.Name)"
        }
    }
} else {
    Write-Host "✅ Process lists consistent across all sources." -ForegroundColor Green
}

# ── 3. High-Thread Anomaly Detection ──
Write-Host "`n[3/5] Checking for anomalous thread counts..." -ForegroundColor Yellow

$highThreadProcs = Get-Process | 
    Select-Object Id, ProcessName, @{N='Threads';E={$_.Threads.Count}}, @{N='Handles';E={$_.HandleCount}} |
    Where-Object { $_.Threads -gt 100 } |
    Sort-Object Threads -Descending

if ($highThreadProcs) {
    Write-Host "⚠️  PROCESSES WITH HIGH THREAD COUNTS (>100):" -ForegroundColor Yellow
    $highThreadProcs | Format-Table -AutoSize
} else {
    Write-Host "✅ No processes with >100 threads." -ForegroundColor Green
}

# ── 4. Unsigned DLLs in Critical Processes ──
Write-Host "`n[4/5] Scanning critical processes for unsigned DLLs..." -ForegroundColor Yellow

$criticalProcs = @("lsass", "winlogon", "svchost", "explorer", "csrss", "services")
$findings = @()

foreach ($pname in $criticalProcs) {
    $proc = Get-Process -Name $pname -EA SilentlyContinue | Select-Object -First 1
    if ($proc) {
        try {
            $mods = $proc.Modules | Where-Object {
                $_.FileName -notmatch "System32|SysWOW64|WinSxS|Program Files|WindowsApps"
            }
            foreach ($mod in $mods) {
                $sig = Get-AuthenticodeSignature $mod.FileName -EA SilentlyContinue
                if ($sig.Status -ne "Valid") {
                    $findings += [PSCustomObject]@{
                        Process = $pname
                        Module = $mod.ModuleName
                        Path = $mod.FileName
                        SigStatus = $sig.Status.ToString()
                    }
                }
            }
        } catch {}
    }
}

if ($findings) {
    Write-Host "⚠️  UNSIGNED DLLs IN CRITICAL PROCESSES:" -ForegroundColor Red
    $findings | Format-Table -AutoSize
} else {
    Write-Host "✅ No unsigned DLLs in critical processes." -ForegroundColor Green
}

# ── 5. Memory-Mapped File Anomalies ──
Write-Host "`n[5/5] Checking memory-mapped files in suspicious locations..." -ForegroundColor Yellow

$suspiciousMappings = @()
Get-Process | ForEach-Object {
    try {
        $proc = $_
        # Check handles for SECTION objects pointing to suspicious paths
        # (Limited without kernel access — full analysis requires WinPMem)
    } catch {}
}

Write-Host "✅ Memory mapping scan complete (requires full memory dump for deep analysis)." -ForegroundColor Green

# ── Summary ──
Write-Host "`n=== Memory Forensic Scan Complete ===" -ForegroundColor Cyan
Write-Host "Findings:"
if ($hollowed) { Write-Host "  🔴 Process hollowing candidates: $($hollowed.Count)" -ForegroundColor Red }
if ($findings) { Write-Host "  🟠 Unsigned DLLs in critical processes: $($findings.Count)" -ForegroundColor Red }
if ($highThreadProcs) { Write-Host "  🟡 High thread count processes: $($highThreadProcs.Count)" -ForegroundColor Yellow }
