Write-Host "=== DLL SEARCH RESULTS ===" -ForegroundColor Cyan

$targets = @("backup_shell_x64.dll", "qingnse64.dll", "kbaseconfigcenter64.dll")

foreach ($dllName in $targets) {
    Write-Host "`n--- $dllName ---" -ForegroundColor Yellow
    $results = Get-ChildItem -Path "C:\Users\xuanh\AppData" -Filter $dllName -Recurse -Depth 10 -ErrorAction SilentlyContinue
    if (-not $results) {
        Write-Host "  NOT FOUND in AppData" -ForegroundColor Red
        # Try wider search
        $results = Get-ChildItem -Path "C:\Users\xuanh" -Filter $dllName -Recurse -Depth 6 -ErrorAction SilentlyContinue
    }
    if (-not $results) {
        Write-Host "  NOT FOUND anywhere in C:\Users\xuanh" -ForegroundColor Red
        continue
    }
    foreach ($f in $results) {
        Write-Host "  PATH: $($f.FullName)" -ForegroundColor White
        Write-Host "    Size: $($f.Length) bytes"
        Write-Host "    Created: $($f.CreationTime)"
        Write-Host "    Modified: $($f.LastWriteTime)"
        
        $sig = Get-AuthenticodeSignature $f.FullName -ErrorAction SilentlyContinue
        Write-Host "    Signature: $($sig.Status)"
        if ($sig.SignerCertificate) {
            Write-Host "    Signer: $($sig.SignerCertificate.Subject)"
            Write-Host "    Issuer: $($sig.SignerCertificate.Issuer)"
        }
        
        $vi = $f.VersionInfo
        if ($vi) {
            Write-Host "    Product: $($vi.ProductName)"
            Write-Host "    Company: $($vi.CompanyName)"
            Write-Host "    Description: $($vi.FileDescription)"
            Write-Host "    Version: $($vi.FileVersion)"
        }
        
        $hash = (Get-FileHash $f.FullName -Algorithm SHA256).Hash
        Write-Host "    SHA256: $hash"
        Write-Host "    VirusTotal: https://www.virustotal.com/gui/file/$hash"
    }
}
