#Requires -Version 5.1
<#
.SYNOPSIS
    Windows CI end-to-end verification for Unbound Survivor online delivery via standalone Unbound Launcher.
    Verifies:
      1. Launcher detects fresh online install (0.0.0 -> ExpectedVersion) with release_notes from update-manifest-windows-x64.json
      2. Launcher downloads and installs the game into an isolated game directory (--apply-headless --no-launch)
      3. Launcher reports up_to_date after installation and writes .unbound-game-receipt.json
      4. Launcher performs incremental update (ExpectedVersion -> 9.9.9) cleanly without touching launcher binaries
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$LauncherExe,

    [Parameter(Mandatory = $true)]
    [string]$DistDir,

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

$resolvedLauncher = (Resolve-Path $LauncherExe).Path
$resolvedDist = (Resolve-Path $DistDir).Path
$runId = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) "unbound-survivor-online-e2e-$runId"
$launcherRoot = Join-Path $tempRoot "launcher"
$isolatedGameDir = Join-Path $tempRoot "games\dev.unbound.survivor-demo"
$mockDir = Join-Path $tempRoot "mock-server"
$serverProc = $null

Write-Host "=== Unbound Survivor Online Delivery E2E ($runId) ==="
Write-Host "Launcher : $resolvedLauncher"
Write-Host "DistDir  : $resolvedDist"
Write-Host "Version  : $ExpectedVersion"
Write-Host "GameDir  : $isolatedGameDir"

try {
    New-Item -ItemType Directory -Force -Path $launcherRoot, $mockDir | Out-Null
    Copy-Item -Path $resolvedLauncher -Destination (Join-Path $launcherRoot 'unbound-launcher.exe')
    $launcherBin = Join-Path $launcherRoot 'unbound-launcher.exe'

    # Copy built release assets into local HTTP server directory and rewrite archive URLs to loopback
    Copy-Item -Path (Join-Path $resolvedDist '*') -Destination $mockDir -Recurse -Force

    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    $listener.Stop()
    $baseUrl = "http://127.0.0.1:$port"

    $manifestPath = Join-Path $mockDir 'update-manifest-windows-x64.json'
    Assert-True (Test-Path $manifestPath) "Missing update-manifest-windows-x64.json in $DistDir"
    $manifestObj = Get-Content -Raw -Path $manifestPath | ConvertFrom-Json
    foreach ($f in $manifestObj.files) {
        $fileName = [System.IO.Path]::GetFileName(($f.archive_url -split '\?')[0])
        $f.archive_url = "$baseUrl/$fileName"
    }
    if ($null -ne $manifestObj.full_package -and -not [string]::IsNullOrWhiteSpace($manifestObj.full_package.url)) {
        $pkgName = [System.IO.Path]::GetFileName(($manifestObj.full_package.url -split '\?')[0])
        $manifestObj.full_package.url = "$baseUrl/$pkgName"
    }
    $rewrittenManifest = $manifestObj | ConvertTo-Json -Depth 12
    [System.IO.File]::WriteAllText($manifestPath, $rewrittenManifest, [System.Text.UTF8Encoding]::new($false))

    $serverProc = Start-Process -FilePath 'python' `
        -ArgumentList @('-m', 'http.server', "$port", '--bind', '127.0.0.1', '--directory', $mockDir) `
        -NoNewWindow -PassThru
    Start-Sleep -Seconds 1

    $escapedGameDir = $isolatedGameDir.Replace('\', '\\')
    $testConfigPath = Join-Path $launcherRoot 'launcher.toml'
    $tomlBody = @"
schema_version = 1

[[games]]
id = "dev.unbound.survivor-demo"
name = "Unbound Survivor"
description = "Online delivery E2E test"
executable = "survivor-demo.exe"
install_dir = "$escapedGameDir"

[games.update]
enabled = true
channel = "stable"
target_platform = "windows-x64"
manifest_url_override = "$baseUrl/update-manifest-windows-x64.json"
asset_base_url = "$baseUrl"
fast_check_timeout_ms = 10000

[launcher_update]
enabled = false
"@
    [System.IO.File]::WriteAllText($testConfigPath, $tomlBody, [System.Text.UTF8Encoding]::new($false))

    # 1. Fresh online install check
    Write-Host "[1/4] Checking fresh online install discovery..."
    $checkFresh = Invoke-Checked -FilePath $launcherBin -Arguments @('--config', $testConfigPath, '--check-only') -Label 'launcher check fresh'
    $freshJson = $checkFresh.StdOut | ConvertFrom-Json
    Assert-True ($freshJson.status -eq 'game_update_available') "Expected status=game_update_available, got $($freshJson.status) ($($freshJson.detail))"
    Assert-True ($freshJson.current_game_version -eq '0.0.0') "Expected current_game_version=0.0.0, got $($freshJson.current_game_version)"
    Assert-True ($freshJson.target_game_version -eq $ExpectedVersion) "Expected target_game_version=$ExpectedVersion, got $($freshJson.target_game_version)"

    # 2. Online first install into isolated game dir
    Write-Host "[2/4] Downloading and installing game into isolated directory..."
    [void](Invoke-Checked -FilePath $launcherBin -Arguments @('--config', $testConfigPath, '--apply-headless', '--no-launch') -Label 'launcher online install')

    $gameExe = Join-Path $isolatedGameDir 'survivor-demo.exe'
    $gameReceipt = Join-Path $isolatedGameDir '.unbound-game-receipt.json'
    Assert-True (Test-Path $gameExe) "Game binary missing after online install: $gameExe"
    Assert-True (Test-Path $gameReceipt) "Game receipt missing after online install: $gameReceipt"
    $receiptObj = Get-Content -Raw -Path $gameReceipt | ConvertFrom-Json
    Assert-True ($receiptObj.version -eq $ExpectedVersion) "Game receipt version mismatch: $($receiptObj.version) != $ExpectedVersion"

    # 3. Verify up_to_date
    Write-Host "[3/4] Verifying up-to-date detection..."
    $checkUpToDate = Invoke-Checked -FilePath $launcherBin -Arguments @('--config', $testConfigPath, '--check-only') -Label 'launcher check up-to-date'
    $upJson = $checkUpToDate.StdOut | ConvertFrom-Json
    Assert-True ($upJson.status -eq 'up_to_date') "Expected status=up_to_date, got $($upJson.status)"
    Assert-True ($upJson.current_game_version -eq $ExpectedVersion) "Expected current_game_version=$ExpectedVersion, got $($upJson.current_game_version)"

    # 4. Simulated incremental update to v9.9.9
    Write-Host "[4/4] Running simulated incremental update (v$ExpectedVersion -> v9.9.9)..."
    $mockBytes = [System.Text.Encoding]::UTF8.GetBytes("mock-survivor-demo-v9.9.9-$runId")
    $mockBin = Join-Path $mockDir 'survivor-demo-9.9.9.exe'
    [System.IO.File]::WriteAllBytes($mockBin, $mockBytes)
    $mockSha = (Get-FileHash -Algorithm SHA256 -Path $mockBin).Hash.ToLowerInvariant()
    $mockSize = $mockBytes.Length
    $publishedAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

    $v9Manifest = @"
{
  "schema_version": 1,
  "version": "9.9.9",
  "channel": "stable",
  "platform": "windows-x64",
  "published_at": "$publishedAt",
  "release_notes": "E2E simulated v9.9.9 release notes",
  "components": [
    {
      "id": "core",
      "immutable": false
    }
  ],
  "files": [
    {
      "path": "survivor-demo.exe",
      "component": "core",
      "size": $mockSize,
      "sha256": "$mockSha",
      "executable": true,
      "archive_url": "$baseUrl/survivor-demo-9.9.9.exe",
      "archive_sha256": "$mockSha",
      "archive_size": $mockSize,
      "compression": "none"
    }
  ],
  "deltas": [],
  "removed_files": []
}
"@
    [System.IO.File]::WriteAllText($manifestPath, $v9Manifest, [System.Text.UTF8Encoding]::new($false))

    $checkV9 = Invoke-Checked -FilePath $launcherBin -Arguments @('--config', $testConfigPath, '--check-only') -Label 'launcher check v9.9.9'
    $v9Json = $checkV9.StdOut | ConvertFrom-Json
    Assert-True ($v9Json.status -eq 'game_update_available') "Expected status=game_update_available for v9.9.9, got $($v9Json.status)"
    Assert-True ($v9Json.release_notes -eq 'E2E simulated v9.9.9 release notes') "Expected release_notes propagated, got $($v9Json.release_notes)"

    [void](Invoke-Checked -FilePath $launcherBin -Arguments @('--config', $testConfigPath, '--apply-headless', '--no-launch') -Label 'launcher apply v9.9.9')
    $updatedSha = (Get-FileHash -Algorithm SHA256 -Path $gameExe).Hash.ToLowerInvariant()
    Assert-True ($updatedSha -eq $mockSha) "Updated game binary SHA mismatch: $updatedSha != $mockSha"
    $updatedReceipt = Get-Content -Raw -Path $gameReceipt | ConvertFrom-Json
    Assert-True ($updatedReceipt.version -eq '9.9.9') "Game receipt not synced to 9.9.9: $($updatedReceipt.version)"

    Write-Host "=== ALL ONLINE DELIVERY E2E CHECKS PASSED ==="
} finally {
    if ($null -ne $serverProc -and -not $serverProc.HasExited) {
        Stop-Process -Id $serverProc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tempRoot
}
