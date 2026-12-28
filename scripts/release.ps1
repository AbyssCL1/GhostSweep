param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "Bumping GhostSweep to v$Version..." -ForegroundColor Cyan

# 1. package.json
$pkgPath = Join-Path $root 'package.json'
$pkg = Get-Content $pkgPath -Raw
$pkg = $pkg -replace '"version":\s*"[^"]+"', "`"version`": `"$Version`""
Set-Content -Path $pkgPath -Value $pkg -NoNewline

# 2. src-tauri/tauri.conf.json
$tauriPath = Join-Path $root 'src-tauri\tauri.conf.json'
$tauri = Get-Content $tauriPath -Raw
$tauri = $tauri -replace '"version":\s*"[^"]+"', "`"version`": `"$Version`""
Set-Content -Path $tauriPath -Value $tauri -NoNewline

# 3. src-tauri/Cargo.toml
$cargoPath = Join-Path $root 'src-tauri\Cargo.toml'
$cargo = Get-Content $cargoPath -Raw
$cargo = $cargo -replace '(?m)^version = "[^"]+"', "version = `"$Version`""
Set-Content -Path $cargoPath -Value $cargo -NoNewline

# 4. src-tauri/build.rs
$buildRsPath = Join-Path $root 'src-tauri\build.rs'
$buildRs = Get-Content $buildRsPath -Raw
$buildRs = $buildRs -replace 'version="\d+\.\d+\.\d+\.\d+"', "version=`"$Version.0`""
Set-Content -Path $buildRsPath -Value $buildRs -NoNewline

# 5. src/components/SettingsModal.tsx
$settingsPath = Join-Path $root 'src\components\SettingsModal.tsx'
$settings = Get-Content $settingsPath -Raw
$settings = $settings -replace 'const APP_VERSION = "GhostSweep v[^"]+";', "const APP_VERSION = `"GhostSweep v$Version`";"
Set-Content -Path $settingsPath -Value $settings -NoNewline

Write-Host "Committing and pushing tag v$Version to AbyssCL1/GhostSweep..." -ForegroundColor Cyan
git add package.json src-tauri/tauri.conf.json src-tauri/Cargo.toml src-tauri/build.rs src/components/SettingsModal.tsx
git commit -m "release: v$Version"
git tag "v$Version"
git push origin main --tags

Write-Host "Done! GitHub Actions will build GhostSweep.exe + SHA256SUMS.txt and publish v$Version automatically." -ForegroundColor Green
