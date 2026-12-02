# Build the broker image and start it with no network, 4 CPUs, and 8 GB.
# Config is environment variables only. The script fails if the log shows a
# download, or if the process does not print its listen line.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root
New-Item -ItemType Directory -Force -Path results | Out-Null

Write-Host "== docker build =="
docker build -t ztbroker .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$tokenPath = Join-Path $Root ".sentinel\broker.token"
if (-not (Test-Path $tokenPath)) {
    Write-Host "missing .sentinel\broker.token; start the sandbox once so the token exists"
    exit 1
}
$token = (Get-Content -Raw $tokenPath).Trim()
$audit = Join-Path $Root "results\container-audit"
if (Test-Path $audit) { Remove-Item -Recurse -Force $audit }
New-Item -ItemType Directory -Force -Path $audit | Out-Null

Write-Host "== docker run (network none, 4 cpus, 8g) =="
$id = docker run -d --name ztbroker-check --network none --cpus 4 --memory 8g `
    -e SENTINEL_BROKER_TOKEN=$token `
    -e SENTINEL_UPSTREAM_URL=http://127.0.0.1:8100/mcp `
    -e SENTINEL_APPROVER_URL=http://127.0.0.1:8102/approve `
    -e SENTINEL_BROKER_HOST=0.0.0.0 `
    -e SENTINEL_BROKER_PORT=8200 `
    -e SENTINEL_AUDIT_LOG=/audit/audit.jsonl `
    -e ZTBROKER_POLICY_DIR=/app/policies `
    -v "${audit}:/audit" `
    ztbroker
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

try {
    $deadline = (Get-Date).AddSeconds(40)
    $log = ""
    do {
        Start-Sleep -Seconds 2
        $log = docker logs ztbroker-check 2>&1 | Out-String
        if ($log -match "8200/mcp") { break }
    } while ((Get-Date) -lt $deadline)
    $log | Set-Content -Encoding utf8 results\container-startup.txt
    Write-Host $log
    if ($log -notmatch "8200/mcp") {
        Write-Host "container did not print a listen line"
        exit 1
    }
    if ($log -match "(?i)(pip install|uv sync|downloading|ollama pull)") {
        Write-Host "startup log shows a runtime download"
        exit 1
    }
    Write-Host "CONTAINER: startup ok, no runtime download in the log"
}
finally {
    docker rm -f ztbroker-check | Out-Null
}
