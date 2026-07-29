Write-Host "=== FIREWALL INBOUND RULES - Non-Microsoft ===" -ForegroundColor Cyan
Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True |
    Where-Object { $_.DisplayName -notmatch "Microsoft|Windows|Core|Delivery|Diag|DHCP|DNS|File|mDNS|Network|Wifi|Firewall|Net" } |
    Select-Object DisplayName, Profile, Program |
    Format-Table -AutoSize -Wrap
Write-Host ""
Write-Host "=== FIREWALL OUTBOUND RULES - Blocked ===" -ForegroundColor Yellow
Get-NetFirewallRule -Direction Outbound -Action Block -Enabled True |
    Select-Object DisplayName, Profile |
    Format-Table -AutoSize
