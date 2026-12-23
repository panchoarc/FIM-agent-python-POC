param(
    [string]$Version = "0.1.0",
    [int]$Jobs = 4,
    [ValidateSet("no", "yes")]
    [string]$LtoMode = "yes"
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$WixProj = Join-Path $RepoRoot "packaging\windows\FIMAgent.wixproj"
$DistDir = Join-Path $RepoRoot "dist"
$BuildDir = Join-Path $RepoRoot "build"

Set-Location $RepoRoot

Write-Host "=== [1/3] Sincronizando dependencias con uv ===" -ForegroundColor Cyan
uv sync --dev
if ($LASTEXITCODE -ne 0) { throw "Error sincronizando dependencias con uv." }

Write-Host "=== [2/3] Compilando binario con Nuitka (v$Version, jobs=$Jobs, lto=$LtoMode) ===" -ForegroundColor Cyan
if (Test-Path $BuildDir) { Remove-Item -Recurse -Force $BuildDir }
if (Test-Path $DistDir) { Remove-Item -Recurse -Force $DistDir }
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

# Extraer solo los primeros 3 dígitos numéricos para la versión de archivo PE de Windows (ej. 0.1.0.0)
$PeVersion = ($Version -replace '[^0-9.].*$', '') + ".0"

uv run python -m nuitka --standalone `
  --lto=$LtoMode `
  --jobs=$Jobs `
  --assume-yes-for-downloads `
  --update-check=never `
  --windows-console-mode=disable `
  --company-name="Tu Organizacion" `
  --product-name="FIM Forensic Agent" `
  --file-version=$PeVersion `
  --product-version=$PeVersion `
  --output-dir=build `
  --output-filename=FIMAgent.exe `
  main.py

if ($LASTEXITCODE -ne 0) { throw "Error en la compilacion de Nuitka." }

Write-Host "=== [3/3] Generando instalador .msi con WiX Toolset ===" -ForegroundColor Cyan
dotnet build $WixProj `
  -c Release `
  -p:Version=$Version `
  -p:SourceDir="$RepoRoot" `
  -o $DistDir

if ($LASTEXITCODE -ne 0) { throw "Error al generar el paquete MSI con WiX." }

# Eliminar símbolos de depuración .wixpdb para dejar dist/ limpio solo con el .msi
Get-ChildItem $DistDir -Filter "*.wixpdb" | Remove-Item -Force

Write-Host "=== Build finalizado. Artefactos en: $DistDir ===" -ForegroundColor Green
Get-ChildItem $DistDir -Filter "*.msi"
