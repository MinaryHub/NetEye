# NetEye Windows dashboard launcher: ensures the NetEye service is running, reads the
# active URL (including automatic fallback port if 8000 was busy), and opens the browser.
$ErrorActionPreference = 'SilentlyContinue'

$urlFile = Join-Path $env:ProgramData 'NetEye\public\active-url.txt'
$fallback = 'http://127.0.0.1:8000/'

$svc = Get-Service -Name 'NetEye'
if ($svc -and $svc.Status -ne 'Running') {
    Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -Wait `
        -ArgumentList '-NoProfile', '-WindowStyle', 'Hidden', '-Command', 'Start-Service NetEye'
    for ($i = 0; $i -lt 25; $i++) {
        Start-Sleep -Milliseconds 300
        $svc = Get-Service -Name 'NetEye'
        if ($svc -and $svc.Status -eq 'Running' -and (Test-Path $urlFile)) {
            break
        }
    }
}

$url = $fallback
if (Test-Path $urlFile) {
    $raw = (Get-Content -Path $urlFile -TotalCount 1).Trim()
    if ($raw -match '^https?://') {
        $url = $raw
    }
}

Start-Process $url
