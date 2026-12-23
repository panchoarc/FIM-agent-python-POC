param(
    [string]$Version = "0.1.0",
    [int]$Jobs = [int]$env:NUMBER_OF_PROCESSORS,
    [ValidateSet("no", "yes")]
    [string]$LtoMode = "no"
)

$ErrorActionPreference = "Stop"

if ($Jobs -le 0) { $Jobs = 4 }

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$WixProj = Join-Path $RepoRoot "packaging\windows\FIMAgent.wixproj"
$DistDir = Join-Path $RepoRoot "dist"
$BuildDir = Join-Path $RepoRoot "build"
$PyProject = Join-Path $RepoRoot "pyproject.toml"

Set-Location $RepoRoot

Write-Host "=== [1/3] Updating version in pyproject.toml and syncing with uv ===" -ForegroundColor Cyan
if (Test-Path $PyProject) {
    $Content = Get-Content $PyProject -Raw
    $Updated = [regex]::Replace($Content, '(?m)^version\s*=\s*"[^"]+"', "version = `"$Version`"", 1)
    Set-Content -Path $PyProject -Value $Updated -NoNewline
}

uv sync --group dev
if ($LASTEXITCODE -ne 0) { throw "Error syncing dependencies with uv." }

Write-Host "=== [2/3] Compilando binario con Nuitka (v$Version, jobs=$Jobs, lto=$LtoMode) ===" -ForegroundColor Cyan
if (Test-Path $BuildDir) { Remove-Item -Recurse -Force $BuildDir }
if (Test-Path $DistDir) { Remove-Item -Recurse -Force $DistDir }
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

$PeVersion = ($Version -replace '[^0-9.].*$', '') + ".0"

uv run python -m nuitka --standalone `
  --lto=$LtoMode `
  --jobs=$Jobs `
  --assume-yes-for-downloads `
  --update-check=never `
  --include-distribution-metadata=fim-python `
  --windows-console-mode=disable `
  --company-name="FIM Security" `
  --product-name="FIM Forensic Agent" `
  --file-version=$PeVersion `
  --product-version=$PeVersion `
  --output-dir=build `
  --output-filename=FIMAgent.exe `
  main.py

if ($LASTEXITCODE -ne 0) { throw "Nuitka compilation failed." }

Write-Host "=== [3/3] Building .msi installer with WiX Toolset ===" -ForegroundColor Cyan
dotnet build $WixProj `
  -c Release `
  -p:Version=$Version `
  -p:SourceDir="$RepoRoot" `
  -o $DistDir

if ($LASTEXITCODE -ne 0) { throw "Failed to build the MSI package with WiX." }

Get-ChildItem $DistDir -Filter "*.wixpdb" | Remove-Item -Force

Write-Host "=== Build completed. Artifacts in: $DistDir ===" -ForegroundColor Green
Get-ChildItem $DistDir -Filter "*.msi"