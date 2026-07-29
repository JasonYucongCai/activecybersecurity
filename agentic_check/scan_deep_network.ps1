Write-Host "=== NETWORK DEEP ANALYSIS ===" -ForegroundColor Cyan

# 1. Active TCP connections to unusual ports
Write-Host "--- Active TCP Connections: Non-443/80 destinations ---" -ForegroundColor Yellow
Get-NetTCPConnection -State Established | 
    Where-Object { $_.RemotePort -notin @(443, 80, 8080, 8443) } |
    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort,
        @{N='Process';E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}},
        OwningProcess |
    Sort-Object RemotePort -Unique |
    Format-Table -AutoSize

# 2. Listening ports
Write-Host "--- Listening TCP Ports ---" -ForegroundColor Yellow
Get-NetTCPConnection -State Listen |
    Select-Object LocalAddress, LocalPort,
        @{N='Process';E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}},
        OwningProcess |
    Sort-Object LocalPort |
    Format-Table -AutoSize

# 3. DNS cache - check for suspicious domains
Write-Host "--- DNS Cache Entries (non-Microsoft/common) ---" -ForegroundColor Yellow
$dns = Get-DnsClientCache -ErrorAction SilentlyContinue |
    Where-Object { $_.Entry -notmatch "microsoft|windows|msft|azure|office|bing|live|msn|akamai|cloudflare|amazon|google|youtube|facebook|twitter|github|npm|pypi|conda|anaconda|docker|jetbrains|stackoverflow" }
Write-Host "DNS cache entries: $($dns.Count)"
$dns | Select-Object Entry, RecordName, Data, Type | Sort-Object Entry -Unique | Format-Table -AutoSize

# 4. Check hosts file for entries
Write-Host "--- HOSTS File Entries ---" -ForegroundColor Yellow
$hosts = Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue |
    Where-Object { $_ -notmatch '^\s*#' -and $_ -match '\S' }
if ($hosts) {
    $hosts | ForEach-Object { Write-Host $_ }
} else {
    Write-Host "No custom hosts entries" -ForegroundColor Green
}

# 5. Check for proxy / WPAD config
Write-Host "--- Proxy Configuration ---" -ForegroundColor Yellow
$proxy = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
Write-Host "ProxyEnable: $($proxy.ProxyEnable)"
Write-Host "ProxyServer: $($proxy.ProxyServer)"
Write-Host "AutoConfigURL: $($proxy.AutoConfigURL)"

# 6. Check WinHTTP proxy
Write-Host "--- WinHTTP Proxy ---" -ForegroundColor Yellow
netsh winhttp show proxy
