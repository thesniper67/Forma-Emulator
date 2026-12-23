param(
    [string]$Root = "C:\Users\marco\Downloads\OJBS-OPENCODE (3)",
    [string]$VersionDir = "C:\Users\marco\AppData\Local\Roblox\Versions\version-c1f9d027352b4852",
    [string]$TestDir = "C:\Users\marco\AppData\Local\Temp\forma_test_version"
)
$ErrorActionPreference = "Stop"
$instDir = Join-Path $env:LOCALAPPDATA "Forma\instances"

if (Test-Path $TestDir) { Remove-Item $TestDir -Recurse -Force }
New-Item -ItemType Directory -Path $TestDir | Out-Null
Write-Host "copying version folder to test dir..."
Copy-Item (Join-Path $VersionDir "*") $TestDir -Recurse -Force
Copy-Item (Join-Path $Root "build\RobloxPlayerBeta.dll") (Join-Path $TestDir "RobloxPlayerBeta.dll") -Force
Copy-Item (Join-Path $Root "build\FormaModule.dll") (Join-Path $TestDir "FormaModule.dll") -Force
Copy-Item (Join-Path $Root "forma.ini") (Join-Path $TestDir "forma.ini") -Force
$iniText = Get-Content (Join-Path $TestDir "forma.ini") -Raw
$iniText = [regex]::Replace($iniText, "(?m)^module_dll\s*=.*$", "module_dll = Module.dll, FormaModule.dll")
Set-Content -Path (Join-Path $TestDir "forma.ini") -Value $iniText -Encoding ASCII -NoNewline
Copy-Item (Join-Path $Root "forma-module\build\bin\x64\Release\Module.dll") (Join-Path $TestDir "Module.dll") -Force
Write-Host "deployed in test dir:"
Get-Item (Join-Path $TestDir "RobloxPlayerBeta.dll"), (Join-Path $TestDir "FormaModule.dll"), (Join-Path $TestDir "Module.dll"), (Join-Path $TestDir "forma.ini") | ForEach-Object { Write-Host ("  {0} {1} {2}" -f $_.Name, $_.Length, $_.LastWriteTime) }

New-Item -ItemType Directory -Path (Join-Path $env:APPDATA "Forma") -Force | Out-Null
Set-Content -Path (Join-Path $env:APPDATA "Forma\logs.on") -Value "" -Encoding ASCII
$proc = Start-Process -FilePath (Join-Path $TestDir "RobloxPlayerBeta.exe") -WorkingDirectory $TestDir -PassThru
Write-Host ("launched pid {0}" -f $proc.Id)

$json = $null
for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 500
    if ($proc.HasExited) { Write-Host ("process exited early code {0}" -f $proc.ExitCode); break }
    $cands = Get-ChildItem $instDir -Filter ("pid_" + $proc.Id + "_*.json") -ErrorAction SilentlyContinue
    $f = $cands | Where-Object { (Get-Content $_.FullName -Raw) -match '"version":"1\.6\.1"' } | Select-Object -First 1
    if (-not $f) { $f = $cands | Select-Object -First 1 }
    if ($f) { $json = $f; break }
}
if (-not $json) { Write-Host "NO INSTANCE JSON"; if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }; exit 1 }

$text = Get-Content $json.FullName -Raw
Write-Host ("instance file: {0}" -f $json.Name)
Write-Host ("instance json: {0}" -f $text.Trim())

$tokenPath = Join-Path $env:LOCALAPPDATA "Forma\port.token"
for ($i = 0; $i -lt 40; $i++) {
    if (Test-Path $tokenPath) { break }
    Start-Sleep -Milliseconds 500
}
if (Test-Path $tokenPath) {
    Write-Host ("port.token present: {0} bytes" -f (Get-Item $tokenPath).Length)
} else {
    Write-Host "port.token MISSING"
}

Start-Sleep -Seconds 3
$luaPath = Join-Path $env:TEMP "forma_exec_test.lua"
Set-Content -Path $luaPath -Value 'writefile("forma_exec_test.txt", "exec-ok " .. tostring(identifyexecutor()) .. " " .. tostring(getexecutorversion()))' -Encoding ASCII -NoNewline
Write-Host "pinging instance control port..."
& py -3 (Join-Path $Root "forma-module\tools\send_instance.py") --pid $proc.Id ping 2>&1 | ForEach-Object { Write-Host ("  " + $_) }
Write-Host "sending test script to instance control port..."
& py -3 (Join-Path $Root "forma-module\tools\send_instance.py") --pid $proc.Id --timeout 15 exec -f $luaPath 2>&1 | ForEach-Object { Write-Host ("  " + $_) }

Start-Sleep -Seconds 5
$candidates = @(
    (Join-Path (Split-Path $TestDir -Parent) "Forma\Workspace\forma_exec_test.txt"),
    (Join-Path $env:LOCALAPPDATA "Roblox\Versions\Forma\Workspace\forma_exec_test.txt"),
    (Join-Path $env:LOCALAPPDATA "Forma\Workspace\forma_exec_test.txt")
)
$found = $false
foreach ($c in $candidates) {
    if (Test-Path $c) {
        Write-Host ("EXEC RESULT: {0} => {1}" -f $c, (Get-Content $c -Raw).Trim())
        $found = $true
    }
}
if (-not $found) { Write-Host "EXEC RESULT: no workspace file written" }
$logPath = Join-Path $TestDir "Logs.log"
if (Test-Path $logPath) {
    Write-Host "==== Logs.log (tail) ===="
    Get-Content $logPath | Select-Object -Last 25 | ForEach-Object { Write-Host $_ }
}

if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force; Write-Host ("stopped pid {0}" -f $proc.Id) }
Start-Sleep -Milliseconds 800
Get-ChildItem $instDir -Filter ("pid_" + $proc.Id + "_*.json") -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
foreach ($n in @("boot.log", "detlog.jsonl", "forma_status.txt", "Logs.log")) {
    $p = Join-Path $TestDir $n
    if (Test-Path $p) { Remove-Item $p -Force; Write-Host ("removed {0}" -f $n) }
}
Remove-Item $TestDir -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path (Split-Path $TestDir -Parent) "Forma") -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "done"
