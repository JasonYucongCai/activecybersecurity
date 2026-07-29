Write-Host "=== INSTALLED PROGRAMS ===" -ForegroundColor Cyan
$progs = Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" | Where-Object { $_.DisplayName }
Write-Host "Total: $($progs.Count)"
$progs | Select-Object DisplayName, Publisher | Sort-Object DisplayName | Format-Table -AutoSize
