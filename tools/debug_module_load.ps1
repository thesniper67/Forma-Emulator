param(
    [string]$TestDir = "C:\Users\marco\AppData\Local\Temp\forma_test_version"
)
$ErrorActionPreference = "Stop"
$ini = Join-Path $TestDir "forma.ini"
$t = Get-Content $ini -Raw
$t = $t -replace "(?m)^debug_log\s*=\s*false", "debug_log = true"
Set-Content -Path $ini -Value $t -Encoding ASCII -NoNewline
foreach ($n in @("boot.log", "detlog.jsonl", "Logs.log")) {
    $p = Join-Path $TestDir $n
    if (Test-Path $p) { Remove-Item $p -Force }
}
$proc = Start-Process -FilePath (Join-Path $TestDir "RobloxPlayerBeta.exe") -WorkingDirectory $TestDir -PassThru
Write-Host ("launched pid {0}" -f $proc.Id)
Start-Sleep -Seconds 14
if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force; Write-Host "stopped" }
foreach ($n in @("boot.log", "Logs.log")) {
    $p = Join-Path $TestDir $n
    if (Test-Path $p) {
        Write-Host ("==== {0} ====" -f $n)
        Get-Content $p | Select-Object -Last 40 | ForEach-Object { Write-Host $_ }
    } else { Write-Host ("{0} missing" -f $n) }
}
