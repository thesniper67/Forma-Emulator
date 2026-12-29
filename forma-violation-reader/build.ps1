param(
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $root "build" }

function Find-VsDevCmd {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $install = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null | Select-Object -First 1
        if ($install) {
            $candidate = Join-Path $install "Common7\Tools\VsDevCmd.bat"
            if (Test-Path $candidate) { return $candidate }
        }
    }
    throw "Visual Studio C++ build tools were not found."
}

$devcmd = Find-VsDevCmd
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$src = Join-Path $root "src\main.cpp"
$exe = Join-Path $OutDir "ViolationReader.exe"
$cmd = "`"$devcmd`" -arch=amd64 -no_logo >nul && cd /d `"$OutDir`" && cl /nologo /std:c++17 /O2 /EHsc /W4 /DUNICODE /D_UNICODE `"$src`" /Fe:`"$exe`" /link /SUBSYSTEM:CONSOLE"
Write-Host "==> Building ViolationReader (Release | x64)"
cmd /c $cmd
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host ""
Write-Host "Build complete:"
Write-Host ("  ViolationReader.exe  " + $exe)
