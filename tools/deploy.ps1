param(
    [string]$Root = "C:\Users\marco\Downloads\OJBS-OPENCODE (3)",
    [string]$VersionDir = "C:\Users\marco\AppData\Local\Roblox\Versions\version-c1f9d027352b4852",
    [string]$ModuleList = "Module.dll, FormaModule.dll"
)
$ErrorActionPreference = "Stop"

function Deploy-File([string]$src, [string]$dst, [string]$label) {
    try {
        Copy-Item $src $dst -Force
        Write-Host ("deployed {0} ({1} B)" -f $label, (Get-Item $dst).Length)
    } catch {
        $pending = $dst + ".new"
        Copy-Item $src $pending -Force
        Write-Host ("{0} is in use (client running); staged at {1} ({2} B)" -f $label, $pending, (Get-Item $pending).Length)
        Write-Host ("  close Roblox, then run: Move-Item -Force '{0}' '{1}'" -f $pending, $dst)
    }
}

Deploy-File (Join-Path $Root "build\FormaModule.dll") (Join-Path $VersionDir "FormaModule.dll") "FormaModule.dll"
Deploy-File (Join-Path $Root "forma-module\build\bin\x64\Release\Module.dll") (Join-Path $VersionDir "Module.dll") "Module.dll"
$sigSrc = Join-Path $Root "forma-module\build\bin\x64\Release\Module.dll.sig"
if (Test-Path $sigSrc) { Copy-Item $sigSrc (Join-Path $VersionDir "Module.dll.sig") -Force; Write-Host "deployed Module.dll.sig" }
Deploy-File (Join-Path $Root "build\RobloxPlayerBeta.dll") (Join-Path $VersionDir "RobloxPlayerBeta.dll") "RobloxPlayerBeta.dll"

$ini = Get-Content (Join-Path $Root "forma.ini") -Raw
$ini = [regex]::Replace($ini, "(?m)^module_dll\s*=.*$", ("module_dll = " + $ModuleList))
Set-Content -Path (Join-Path $VersionDir "forma.ini") -Value $ini -Encoding ASCII -NoNewline
Write-Host ("deployed forma.ini (module_dll = {0})" -f $ModuleList)
