Write-Host "=== SECURITY LOG DEEP DIVE ===" -ForegroundColor Cyan

# Check if security log exists
Write-Host "`n--- Checking Security Log Availability ---" -ForegroundColor Yellow
try {
    $log = Get-WinEvent -ListLog Security -ErrorAction Stop
    Write-Host "Log exists: Yes"
    Write-Host "Record count: $($log.RecordCount)"
    Write-Host "Is enabled: $($log.IsEnabled)"
    Write-Host "Log size: $($log.FileSize) bytes"
} catch {
    Write-Host "Security log not accessible: $_"
}

# Check PowerShell operational log
Write-Host "`n--- PowerShell Operational Log (last 10 events) ---" -ForegroundColor Yellow
try {
    $psEvents = Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 10 -ErrorAction SilentlyContinue
    foreach ($e in $psEvents) {
        Write-Host "[$($e.TimeCreated)] ID=$($e.Id): $($e.Message.Substring(0, [Math]::Min(200, $e.Message.Length)))"
    }
} catch {
    Write-Host "PowerShell log not accessible or empty"
}

# Check for new user account creations (Event ID 4720)
Write-Host "`n--- Recent User Account Creations (Event 4720, last 30 days) ---" -ForegroundColor Yellow
try {
    $newUsers = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720; StartTime=(Get-Date).AddDays(-30)} -MaxEvents 10 -ErrorAction SilentlyContinue
    if ($newUsers) {
        $newUsers | Select-Object TimeCreated, 
            @{N='NewUser';E={$_.Properties[0].Value}},
            @{N='ByUser';E={$_.Properties[4].Value}} |
            Format-Table -AutoSize
    } else {
        Write-Host "No new user accounts created recently"
    }
} catch {
    Write-Host "Cannot query: $_"
}

# Check for privilege escalation (Event 4672)
Write-Host "`n--- Recent Special Privilege Assignments (Event 4672, last 3 days) ---" -ForegroundColor Yellow
try {
    $privs = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4672; StartTime=(Get-Date).AddDays(-3)} -MaxEvents 20 -ErrorAction SilentlyContinue
    if ($privs) {
        foreach ($p in $privs) {
            Write-Host "[$($p.TimeCreated)] User: $($p.Properties[1].Value), Privileges: $($p.Properties[4].Value)"
        }
    } else {
        Write-Host "No privilege assignments found in search range"
    }
} catch {
    Write-Host "Cannot query: $_"
}

# Check Windows Defender event log
Write-Host "`n--- Windows Defender Operational Log (last 10) ---" -ForegroundColor Yellow
try {
    $defEvents = Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 10 -ErrorAction SilentlyContinue
    foreach ($e in $defEvents) {
        Write-Host "[$($e.TimeCreated)] ID=$($e.Id)"
    }
} catch {
    Write-Host "Defender log not available (likely managed by Kaspersky)"
}

# Check Kaspersky Event log
Write-Host "`n--- Kaspersky Event Log (last 10) ---" -ForegroundColor Yellow
try {
    $kasEvents = Get-WinEvent -LogName "Kaspersky Event Log" -MaxEvents 10 -ErrorAction SilentlyContinue
    foreach ($e in $kasEvents) {
        Write-Host "[$($e.TimeCreated)] ID=$($e.Id)"
    }
} catch {
    Write-Host "Kaspersky log not accessible: $_"
}

# Check Application log for errors/warnings
Write-Host "`n--- Application Log Errors (last 50) ---" -ForegroundColor Yellow
Get-WinEvent -LogName Application -MaxEvents 50 -ErrorAction SilentlyContinue |
    Where-Object { $_.LevelDisplayName -in @('Error','Critical') } |
    Select-Object TimeCreated, Id, ProviderName,
        @{N='Message';E={$_.Message.Substring(0, [Math]::Min(150, $_.Message.Length))}} |
    Format-Table -AutoSize -Wrap
