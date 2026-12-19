# Start the Kali WSL core HTTP service using the single project venv.
$ErrorActionPreference = "Stop"
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$python = Join-Path $repoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    throw "Project venv not found at $python. Create cyber_security\.venv first."
}
$core = Join-Path $PSScriptRoot "python\kali_core.py"
& $python $core serve --host 127.0.0.1 --port 8765 @args
