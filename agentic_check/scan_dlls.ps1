Write-Host "=== SUSPICIOUS DLL INVESTIGATION ===" -ForegroundColor Cyan

$dlls = @(
    "backup_shell_x64.dll",
    "qingnse64.dll", 
    "kbaseconfigcenter64.dll"
)

foreach ($dllName in $dlls) {
    Write-Host "`n--- Searching for: $dllName ---" -ForegroundColor Yellow
    $found = Get-ChildItem -Path "C:\Users\xuanh" -Filter $dllName -Recurse -ErrorAction SilentlyContinue -Depth 5 | Select-Object -First 3
    foreach ($f in $found) {
        Write-Host "Path: $($f.FullName)" -ForegroundColor White
        Write-Host "  Size: $($f.Length) bytes"
        Write-Host "  Created: $($f.CreationTime)"
        Write-Host "  Modified: $($f.LastWriteTime)"
        
        # Check digital signature
        $sig = Get-AuthenticodeSignature $f.FullName -ErrorAction SilentlyContinue
        Write-Host "  Signature Status: $($sig.Status)"
        Write-Host "  Signer: $($sig.SignerCertificate.Subject)"
        
        # Get file version info
        $vi = (Get-Item $f.FullName -ErrorAction SilentlyContinue).VersionInfo
        Write-Host "  Product: $($vi.ProductName)"
        Write-Host "  Company: $($vi.CompanyName)"
        Write-Host "  Description: $($vi.FileDescription)"
        
        # Check VirusTotal hash
        $hash = (Get-FileHash $f.FullName -Algorithm SHA256).Hash
        Write-Host "  SHA256: $hash"
        Write-Host "  VT Link: https://www.virustotal.com/gui/file/$hash"
    }
}

# Also check shell extensions
Write-Host "`n=== SHELL EXTENSIONS (Context Menu Handlers) ===" -ForegroundColor Cyan
$shellExKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved"
)
foreach ($key in $shellExKeys) {
    Write-Host "`n--- $key ---" -ForegroundColor Yellow
    try {
        $items = Get-ItemProperty "$key\*" -ErrorAction SilentlyContinue
        foreach ($item in $items.PSObject.Properties) {
            if ($item.Name -eq '(default)' -and $item.Value) {
                Write-Host "  $($item.Value)"
            }
        }
    } catch {
        Write-Host "  (cannot enumerate)"
    }
}
