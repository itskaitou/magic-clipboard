# Non-destructive installer for The Magic Clipboard on Windows (PowerShell 5.1+ / 7+).
# Installs the Python package in editable/user mode and adds a silent Startup shortcut.
param(
    [switch]$NoStartup
)

$ErrorActionPreference = "Stop"
$RepoDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Error "Python 3.9+ is required. Install from https://www.python.org/downloads/ or winget install Python.Python.3.12"
    exit 1
}

python -c "import sys; assert sys.version_info >= (3, 9), 'Python 3.9+ required'"
python -m pip install --user --no-deps "$RepoDir"

Write-Host "Installed magic-clipboard for current user."

if (-not $NoStartup) {
    $StartupDir = [Environment]::GetFolderPath("Startup")
    $VbsDest = Join-Path $StartupDir "magic-clipboard.vbs"
    Copy-Item (Join-Path $RepoDir "service\magic-clipboard-windows.vbs") $VbsDest -Force
    Write-Host "Installed silent startup launcher at $VbsDest"
    Write-Host "Start now with: magic-clipboard serve"
}
