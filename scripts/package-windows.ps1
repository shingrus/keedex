# Builds the Windows installer of the desktop app: dist\Keedex-<version>-x64-setup.exe
#
#   powershell -ExecutionPolicy Bypass -File scripts\package-windows.ps1
#
# Needs cargo with the MSVC toolchain, the Windows SDK, and Inno Setup 6
# (winget install --id JRSoftware.InnoSetup --scope user). Nothing is signed, and nothing is sent
# anywhere. See docs/packaging-windows.md.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# It would replace the flags in .cargo/config.toml, which link the C runtime into the program.
if ($env:RUSTFLAGS -or $env:CARGO_ENCODED_RUSTFLAGS) { throw 'unset RUSTFLAGS first' }

$iscc = @(
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 not found: winget install --id JRSoftware.InnoSetup --scope user' }

cargo build --locked --profile dist -p keedex-desktop
if ($LASTEXITCODE) { throw 'the build failed' }

$exe = Join-Path $root 'target\dist\keedex-desktop.exe'
$bytes = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($exe))
if ($bytes -match '(?i)vcruntime140\.dll') { throw 'the program needs VCRUNTIME140.dll: the C runtime is not linked in' }

& $iscc /Qp crates\desktop\packaging\windows\Keedex.iss
if ($LASTEXITCODE) { throw 'Inno Setup failed' }

$version = (Get-Item $exe).VersionInfo.ProductVersion
$setup = Get-Item (Join-Path $root "dist\Keedex-$version-x64-setup.exe")
''
"installer  $($setup.FullName)"
"size       $($setup.Length) bytes ($([math]::Round($setup.Length / 1e6, 1)) MB)"
"SHA-256    $((Get-FileHash $setup.FullName -Algorithm SHA256).Hash.ToLower())"
'signed     no'
