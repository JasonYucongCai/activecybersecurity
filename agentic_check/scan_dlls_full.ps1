Write-Host "=== FULL DLL PATH LOOKUP ===" -ForegroundColor Cyan

# Get the exact full paths from explorer's loaded modules
$explorer = Get-Process -Name explorer -ErrorAction SilentlyContinue | Select-Object -First 1
if ($explorer) {
    $modules = $explorer.Modules | Where-Object { 
        $_.FileName -match "backup_shell|qingnse|kbaseconfigcenter" 
    }
    foreach ($mod in $modules) {
        Write-Host "Module: $($mod.ModuleName)" -ForegroundColor Yellow
        Write-Host "Full Path: $($mod.FileName)" -ForegroundColor White
        Write-Host "Base Address: $($mod.BaseAddress)"
        Write-Host "Size: $($mod.ModuleMemorySize) bytes"
        
        if (Test-Path $mod.FileName) {
            $fi = Get-Item $mod.FileName
            $sig = Get-AuthenticodeSignature $mod.FileName -ErrorAction SilentlyContinue
            $hash = (Get-FileHash $mod.FileName -Algorithm SHA256).Hash
            Write-Host "File Size: $($fi.Length) bytes"
            Write-Host "Created: $($fi.CreationTime)"
            Write-Host "Modified: $($fi.LastWriteTime)"
            Write-Host "Sig Status: $($sig.Status)"
            Write-Host "Signer: $($sig.SignerCertificate.Subject)"
            Write-Host "Product: $($fi.VersionInfo.ProductName)"
            Write-Host "Company: $($fi.VersionInfo.CompanyName)"
            Write-Host "Desc: $($fi.VersionInfo.FileDescription)"
            Write-Host "SHA256: $hash"
            Write-Host "VT: https://www.virustotal.com/gui/file/$hash"
            Write-Host ""
        }
    }
}

# Also check all AppData DLLs loaded in any process
Write-Host "`n=== ALL AppData-Located DLLs in Running Processes ===" -ForegroundColor Cyan
$seen = @{}
Get-Process | ForEach-Object {
    try {
        $_.Modules | Where-Object { $_.FileName -match "\\Users\\" -and $_.FileName -match "\.dll$" } | ForEach-Object {
            $fn = $_.FileName
            if (-not $seen[$fn]) {
                $seen[$fn] = $true
                $sig = Get-AuthenticodeSignature $fn -ErrorAction SilentlyContinue
                [PSCustomObject]@{
                    DLL = Split-Path $fn -Leaf
                    Path = $fn
                    Process = $_.ModuleName
                    SigStatus = $sig.Status
                    Signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "None" }
                }
            }
        }
    } catch {}
} | Format-Table -AutoSize -Wrap
