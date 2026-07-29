Write-Host "=== PERSISTENCE DEEP SCAN ===" -ForegroundColor Cyan

# 1. All Run/RunOnce keys
Write-Host "`n--- Registry Run Keys ---" -ForegroundColor Yellow
$runPaths = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
)

foreach ($rp in $runPaths) {
    try {
        $items = Get-ItemProperty $rp -ErrorAction SilentlyContinue
        if ($items) {
            $items.PSObject.Properties | Where-Object { $_.Name -notin @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider') } | ForEach-Object {
                Write-Host "[$rp] $($_.Name) = $($_.Value)"
            }
        }
    } catch {}
}

# 2. Services with unusual paths
Write-Host "`n--- Services NOT in System32/Program Files ---" -ForegroundColor Yellow
Get-CimInstance Win32_Service | Where-Object { 
    $_.PathName -and $_.PathName -notmatch 'System32|Program Files|Windows Defender' -and $_.StartMode -eq 'Auto'
} | Select-Object Name, StartMode, State, PathName | Format-Table -AutoSize

# 3. WMI Event subscriptions
Write-Host "`n--- WMI Permanent Event Consumers ---" -ForegroundColor Yellow
try {
    $filters = Get-CimInstance -Namespace root/subscription -Class __EventFilter -ErrorAction SilentlyContinue
    Write-Host "Event Filters: $($filters.Count)"
    $filters | ForEach-Object { Write-Host "  Name: $($_.Name), Query: $($_.QueryLanguage) - $($_.Query)" }
    
    $consumers = Get-CimInstance -Namespace root/subscription -Class __EventConsumer -ErrorAction SilentlyContinue
    Write-Host "Event Consumers: $($consumers.Count)"
    $consumers | ForEach-Object { Write-Host "  Name: $($_.Name), Type: $($_.CommandLineTemplate)" }
    
    $bindings = Get-CimInstance -Namespace root/subscription -Class __FilterToConsumerBinding -ErrorAction SilentlyContinue
    Write-Host "Bindings: $($bindings.Count)"
} catch {
    Write-Host "Cannot query WMI subscriptions (may need admin): $_"
}

# 4. Startup folder contents
Write-Host "`n--- Startup Folders ---" -ForegroundColor Yellow
$startupPaths = @(
    [Environment]::GetFolderPath('Startup'),
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
)
foreach ($sp in $startupPaths) {
    Write-Host "Path: $sp"
    if (Test-Path $sp) {
        Get-ChildItem $sp | ForEach-Object { Write-Host "  $($_.Name)" }
    } else {
        Write-Host "  (does not exist)"
    }
}

# 5. Check for .LNK files in startup pointing to unusual locations
Write-Host "`n--- Startup LNK Target Analysis ---" -ForegroundColor Yellow
foreach ($sp in $startupPaths) {
    if (Test-Path $sp) {
        $links = Get-ChildItem $sp -Filter "*.lnk" -ErrorAction SilentlyContinue
        foreach ($link in $links) {
            $sh = New-Object -ComObject WScript.Shell
            $target = $sh.CreateShortcut($link.FullName).TargetPath
            Write-Host "  $($link.Name) -> $target"
        }
    }
}
