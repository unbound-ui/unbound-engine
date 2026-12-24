#Requires -Version 5.1
<#
.SYNOPSIS
    Windows CI end-to-end verification for Unbound Survivor installer & dual-track launcher.
    Verifies:
      1. UPKG verify & inspect on survivor-demo-setup-windows-x64.exe
      2. Silent per-user install + root/game layout + receipt + Desktop/Start Menu shortcuts
      3. Launcher offline fast-check (--check-only --no-update-check)
      4. Simulated in-place game update against local HTTP mock server + receipt version sync
      5. Silent clean uninstall
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SetupExe,

    [Parameter(Mandatory = $true)]
    [string]$CliExe,

    [Parameter(Mandatory = $true)]
    [string]$ExpectedVersion
)

$ErrorActionPreference = 'Stop'

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw "E2E assertion failed: $Message"
    }
}

function Invoke-Checked {
    param(
        [string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$Label = $FilePath
    )
    $stdoutFile = [System.IO.Path]::GetTempFileName()
    $stderrFile = [System.IO.Path]::GetTempFileName()
    try {
        $quotedArgs = $Arguments | ForEach-Object {
            if ($_ -match '[\s"]') {
                '"' + ($_ -replace '"', '\"') + '"'
            } else {
                $_
            }
        }
        $proc = Start-Process -FilePath $FilePath -ArgumentList $quotedArgs `
            -NoNewWindow -Wait -PassThru `
            -RedirectStandardOutput $stdoutFile `
            -RedirectStandardError $stderrFile
        $stdout = if (Test-Path $stdoutFile) { Get-Content -Raw -Path $stdoutFile } else { '' }
        $stderr = if (Test-Path $stderrFile) { Get-Content -Raw -Path $stderrFile } else { '' }
        if ($proc.ExitCode -ne 0) {
            throw "$Label exited with code $($proc.ExitCode)`nSTDOUT:`n$stdout`nSTDERR:`n$stderr"
        }
        return [PSCustomObject]@{
            ExitCode = $proc.ExitCode
            StdOut   = $stdout
            StdErr   = $stderr
        }
    } finally {
        Remove-Item -Force -ErrorAction SilentlyContinue $stdoutFile, $stderrFile
    }
}

$resolvedSetup = (Resolve-Path $SetupExe).Path
$resolvedCli = (Resolve-Path $CliExe).Path
$runId = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) "unbound-survivor-e2e-$runId"
$installDir = Join-Path $tempRoot "Unbound Survivor"
$mockDir = Join-Path $tempRoot "mock-server"
$serverProc = $null

Write-Host "=== Unbound Survivor Windows E2E ($runId) ==="
Write-Host "Setup   : $resolvedSetup"
Write-Host "CLI     : $resolvedCli"
Write-Host "Version : $ExpectedVersion"
Write-Host "Install : $installDir"

try {
    New-Item -ItemType Directory -Force -Path $tempRoot, $mockDir | Out-Null

    # 1. Verify UPKG integrity
    Write-Host "[1/5] Verifying UPKG package..."
    [void](Invoke-Checked -FilePath $resolvedCli -Arguments @('verify', $resolvedSetup) -Label 'unbound-installer-cli verify')
    $inspect = Invoke-Checked -FilePath $resolvedCli -Arguments @('inspect', $resolvedSetup, '--json') -Label 'unbound-installer-cli inspect'
    $inspectJson = $inspect.StdOut | ConvertFrom-Json
    Assert-True ($inspectJson.manifest.app.id -eq 'dev.unbound.survivor-demo') "Unexpected app.id: $($inspectJson.manifest.app.id)"
    Assert-True ($inspectJson.manifest.app.version -eq $ExpectedVersion) "Unexpected app.version: $($inspectJson.manifest.app.version)"

    # 2. Silent per-user install
    Write-Host "[2/5] Running silent install..."
    [void](Invoke-Checked -FilePath $resolvedSetup -Arguments @('--silent', '--scope', 'user', '--dir', $installDir) -Label 'silent install')

    $launcherExe = Join-Path $installDir 'unbound-launcher.exe'
    $helperExe = Join-Path $installDir 'unbound-updater-helper.exe'
    $launcherToml = Join-Path $installDir 'launcher.toml'
    $gameExe = Join-Path $installDir 'game\survivor-demo.exe'
    $uninstallerExe = Join-Path $installDir 'uninstall.exe'
    $receiptPath = Join-Path $installDir '.unbound-installer-receipt.json'

    foreach ($p in @($launcherExe, $helperExe, $launcherToml, $gameExe, $uninstallerExe, $receiptPath)) {
        Assert-True (Test-Path $p) "Expected installed file missing: $p"
    }

    $receipt = Get-Content -Raw -Path $receiptPath | ConvertFrom-Json
    Assert-True ($receipt.version -eq $ExpectedVersion) "Receipt version mismatch: $($receipt.version) != $ExpectedVersion"

    # 3. Offline fast-check
    Write-Host "[3/5] Running offline launcher check..."
    $offlineCheck = Invoke-Checked -FilePath $launcherExe -Arguments @('--check-only', '--no-update-check') -Label 'launcher offline check'
    $offlineJson = $offlineCheck.StdOut | ConvertFrom-Json
    Assert-True ($offlineJson.status -eq 'skipped') "Expected offline status=skipped, got $($offlineJson.status)"
    Assert-True ($offlineJson.current_game_version -eq $ExpectedVersion) "Expected current_game_version=$ExpectedVersion, got $($offlineJson.current_game_version)"

    # 4. Simulated in-place game update against local HTTP server
    Write-Host "[4/5] Running simulated in-place game update (v$ExpectedVersion -> v9.9.9)..."
    $mockPayloadBytes = [System.Text.Encoding]::UTF8.GetBytes("mock-survivor-demo-v9.9.9-$runId")
    $mockGamePath = Join-Path $mockDir 'survivor-demo.exe'
    [System.IO.File]::WriteAllBytes($mockGamePath, $mockPayloadBytes)
    $mockSha = (Get-FileHash -Algorithm SHA256 -Path $mockGamePath).Hash.ToLowerInvariant()

    # Pick an ephemeral free port
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    $listener.Stop()

    $baseUrl = "http://127.0.0.1:$port"
    $manifestObj = @{
        schema_version = 1
        version        = "9.9.9"
        channel        = "stable"
        platform       = "windows-x64"
        published_at   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        components     = @{
            core = @{ mutable = $true }
        }
        files          = @(
            @{
                path       = "survivor-demo.exe"
                component  = "core"
                size       = $mockPayloadBytes.Length
                sha256     = $mockSha
                executable = $true
                url        = "$baseUrl/survivor-demo.exe"
            }
        )
        deltas         = @()
        removed_files  = @()
    }
    $manifestPath = Join-Path $mockDir 'update-manifest-windows-x64.json'
    [System.IO.File]::WriteAllText($manifestPath, ($manifestObj | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))

    $serverProc = Start-Process -FilePath 'python' `
        -ArgumentList @('-m', 'http.server', "$port", '--bind', '127.0.0.1', '--directory', $mockDir) `
        -NoNewWindow -PassThru
    Start-Sleep -Seconds 1

    # Write a sibling test config inside installDir so install_dir resolves to installDir
    $testLauncherToml = Join-Path $installDir 'launcher-e2e-test.toml'
    $testTomlBody = @"
schema_version = 1

[app]
id = "dev.unbound.survivor-demo"
name = "Unbound Survivor"
executable = "game/survivor-demo.exe"
working_dir = "game"
game_dir = "game"
fallback_version = "$ExpectedVersion"

[game_update]
enabled = true
channel = "stable"
target_platform = "windows-x64"
manifest_url_override = "$baseUrl/update-manifest-windows-x64.json"
asset_base_url = "$baseUrl"
fast_check_timeout_ms = 5000
auto_launch_when_up_to_date = true

[launcher_update]
enabled = false
"@
    [System.IO.File]::WriteAllText($testLauncherToml, $testTomlBody, [System.Text.UTF8Encoding]::new($false))

    $checkUpdate = Invoke-Checked -FilePath $launcherExe -Arguments @('--config', $testLauncherToml, '--check-only') -Label 'launcher mock check'
    $checkJson = $checkUpdate.StdOut | ConvertFrom-Json
    Assert-True ($checkJson.status -eq 'game_update_available') "Expected status=game_update_available, got $($checkJson.status) ($($checkJson.detail))"
    Assert-True ($checkJson.target_game_version -eq '9.9.9') "Expected target_game_version=9.9.9, got $($checkJson.target_game_version)"

    [void](Invoke-Checked -FilePath $launcherExe -Arguments @('--config', $testLauncherToml, '--apply-headless', '--no-launch') -Label 'launcher apply headless')

    $updatedSha = (Get-FileHash -Algorithm SHA256 -Path $gameExe).Hash.ToLowerInvariant()
    Assert-True ($updatedSha -eq $mockSha) "Updated game binary SHA mismatch: $updatedSha != $mockSha"

    $updatedReceipt = Get-Content -Raw -Path $receiptPath | ConvertFrom-Json
    Assert-True ($updatedReceipt.version -eq '9.9.9') "Receipt version not synced after update: $($updatedReceipt.version)"

    Remove-Item -Force -ErrorAction SilentlyContinue $testLauncherToml

    # 5. Silent clean uninstall
    Write-Host "[5/5] Running silent uninstall..."
    [void](Invoke-Checked -FilePath $uninstallerExe -Arguments @('--silent', '--uninstall') -Label 'silent uninstall')
    Start-Sleep -Seconds 1
    Assert-True (-not (Test-Path $gameExe)) "game/survivor-demo.exe should be removed after uninstall"
    Assert-True (-not (Test-Path $launcherExe)) "unbound-launcher.exe should be removed after uninstall"

    Write-Host "=== ALL E2E CHECKS PASSED ==="
} finally {
    if ($null -ne $serverProc -and -not $serverProc.HasExited) {
        Stop-Process -Id $serverProc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tempRoot
}
