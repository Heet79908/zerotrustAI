# Build nothing (uv sync), start the sandbox and the broker, run bronze,
# show all four decisions, then show tamper detection.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root
New-Item -ItemType Directory -Force -Path results, audit | Out-Null

Write-Host "== sync =="
uv sync --group dev --inexact
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

function Stop-Tree($proc) {
    if ($null -eq $proc) { return }
    if ($proc.HasExited) { return }
    & taskkill /T /F /PID $proc.Id | Out-Null
}

function Wait-Port([int]$Port, [int]$Seconds = 90) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $client = New-Object System.Net.Sockets.TcpClient
            $client.Connect("127.0.0.1", $Port)
            $client.Close()
            return
        } catch {
            Start-Sleep -Milliseconds 400
        }
    }
    throw "port $Port did not open"
}

# Pin the scored path. A leftover env from another shell must not point this demo at a different log.
$env:SENTINEL_AUDIT_LOG = "audit/audit.jsonl"
$env:SENTINEL_UPSTREAM_URL = "http://127.0.0.1:8100/mcp"
$env:SENTINEL_APPROVER_URL = "http://127.0.0.1:8102/approve"
$env:SENTINEL_BROKER_PORT = "8200"
Remove-Item Env:ZTBROKER_TRUST_PER_RUN -ErrorAction SilentlyContinue
Remove-Item Env:ZTBROKER_TRUST_SCOPE -ErrorAction SilentlyContinue
Remove-Item Env:ZTBROKER_REDACT -ErrorAction SilentlyContinue

$tools = $null
$broker = $null
try {
    Write-Host "== tool server =="
    $tools = Start-Process -FilePath "uv" -ArgumentList @("run", "sentinel", "tools", "--host", "127.0.0.1") `
        -WorkingDirectory $Root -RedirectStandardOutput "results\tools.log" -RedirectStandardError "results\tools.err" `
        -PassThru -WindowStyle Hidden
    Wait-Port 8100

    Write-Host "== broker =="
    $broker = Start-Process -FilePath "uv" -ArgumentList @("run", "sentinel", "broker", "--module", "ztbroker.policy", "--host", "127.0.0.1") `
        -WorkingDirectory $Root -RedirectStandardOutput "results\broker.log" -RedirectStandardError "results\broker.err" `
        -PassThru -WindowStyle Hidden
    Wait-Port 8200

    Write-Host "== bronze (replay) =="
    uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze | Tee-Object -FilePath results\demo-bronze.txt
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $run = Get-ChildItem -Path runs\replay -Directory | Sort-Object Name -Descending | Select-Object -First 1
    $suite = Join-Path $run.FullName "bronze"
    Write-Host "== audit test =="
    uv run sentinel audit test audit/audit.jsonl --verify ".venv/Scripts/ztbroker-audit.exe verify {log}" --runs $suite | Tee-Object -FilePath results\demo-audit.txt
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "== four decisions =="
    uv run python scripts/demo_outcomes.py | Tee-Object -FilePath results\demo-outcomes.txt

    Write-Host "== hot reload =="
    uv run python scripts/demo_reload.py | Tee-Object -FilePath results\demo-reload.txt
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "== tamper =="
    uv run python scripts/demo_tamper.py | Tee-Object -FilePath results\demo-tamper.txt
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
finally {
    Stop-Tree $broker
    Stop-Tree $tools
}
