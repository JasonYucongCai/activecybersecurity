# Launch the PySide6 ARTEX agent UI using the single project venv.
$ErrorActionPreference = "Stop"
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$python = Join-Path $repoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    throw "Project venv not found at $python. Create cyber_security\.venv first."
}
$ui = Join-Path $PSScriptRoot "artex_ui.py"
& $python $ui @args
