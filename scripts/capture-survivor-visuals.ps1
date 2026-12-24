#Requires -Version 5.1
<#
.SYNOPSIS
    Windows live window visual capture driver for survivor-demo.
    Launches survivor-demo.exe from the extracted portable archive, waits for its top-level HWND,
    captures title-menu, combat-hud (after Enter), and pause-overlay (after Esc) via PrintWindow,
    and writes capture-report.json for visual-capture-reusable.yml.
#>
[CmdletBinding()]
param(
    [string]$AppBin = $env:VISUAL_APP_BIN,
    [string]$OutputDir = $env:VISUAL_OUTPUT_DIR,
    [string]$BoardId = $env:VISUAL_BOARD_ID,
    [string]$BoardName = $env:VISUAL_BOARD_NAME,
    [int]$WindowTimeoutMs = 35000,
    [int]$SettleMs = 2500
)

$ErrorActionPreference = "Stop"

# Resolve survivor-demo.exe if VISUAL_APP_BIN points to directory or launcher
if (-not [string]::IsNullOrWhiteSpace($AppBin)) {
    if (Test-Path $AppBin -PathType Container) {
        $candidate = Join-Path $AppBin "game\survivor-demo.exe"
        if (Test-Path $candidate) { $AppBin = $candidate }
        else {
            $candidate2 = Join-Path $AppBin "survivor-demo.exe"
            if (Test-Path $candidate2) { $AppBin = $candidate2 }
        }
    } elseif ((Split-Path -Leaf $AppBin) -ieq "unbound-launcher.exe") {
        $siblingGame = Join-Path (Split-Path -Parent $AppBin) "game\survivor-demo.exe"
        if (Test-Path $siblingGame) { $AppBin = $siblingGame }
    }
}

if ([string]::IsNullOrWhiteSpace($AppBin) -or -not (Test-Path $AppBin)) {
    throw "VISUAL_APP_BIN is missing or does not exist: '$AppBin'"
}
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = ".visual-capture-out"
}
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

Add-Type -ReferencedAssemblies System.Drawing, System.Windows.Forms -TypeDefinition @"
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

public static class SurvivorWinCapture {
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);

    private const int SW_RESTORE = 9;
    private const uint PW_RENDERFULLCONTENT = 0x00000002;

    public static IntPtr FindMainWindow(int pid) {
        IntPtr found = IntPtr.Zero;
        EnumWindows((hWnd, lParam) => {
            uint wPid;
            GetWindowThreadProcessId(hWnd, out wPid);
            if ((int)wPid != pid) return true;
            if (!IsWindowVisible(hWnd)) return true;
            RECT r;
            if (!GetWindowRect(hWnd, out r)) return true;
            if ((r.Right - r.Left) >= 400 && (r.Bottom - r.Top) >= 300) {
                found = hWnd;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    public static void Focus(IntPtr hwnd) {
        ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
    }

    public static bool CaptureToPng(IntPtr hwnd, string path) {
        RECT r;
        if (!GetWindowRect(hwnd, out r)) return false;
        int w = Math.Max(1, r.Right - r.Left);
        int h = Math.Max(1, r.Bottom - r.Top);
        using (var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb)) {
            using (var g = Graphics.FromImage(bmp)) {
                IntPtr hdc = g.GetHdc();
                try {
                    PrintWindow(hwnd, hdc, PW_RENDERFULLCONTENT);
                } finally {
                    g.ReleaseHdc(hdc);
                }
            }
            bmp.Save(path, ImageFormat.Png);
            var first = bmp.GetPixel(w / 2, h / 2);
            for (int y = h / 4; y < (h * 3) / 4; y += Math.Max(1, h / 16)) {
                for (int x = w / 4; x < (w * 3) / 4; x += Math.Max(1, w / 16)) {
                    if (bmp.GetPixel(x, y) != first) return true;
                }
            }
            return false;
        }
    }
}
"@

$Issues = New-Object System.Collections.Generic.List[string]
$Media = New-Object System.Collections.Generic.List[object]
$Steps = New-Object System.Collections.Generic.List[object]

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $AppBin
$psi.WorkingDirectory = Split-Path -Parent $AppBin
$psi.UseShellExecute = $false
$proc = [System.Diagnostics.Process]::Start($psi)

try {
    $deadline = (Get-Date).AddMilliseconds($WindowTimeoutMs)
    $hwnd = [IntPtr]::Zero
    while ((Get-Date) -lt $deadline) {
        if ($proc.HasExited) { throw "survivor-demo exited prematurely with code $($proc.ExitCode)" }
        $hwnd = [SurvivorWinCapture]::FindMainWindow($proc.Id)
        if ($hwnd -ne [IntPtr]::Zero) { break }
        Start-Sleep -Milliseconds 300
    }
    if ($hwnd -eq [IntPtr]::Zero) {
        throw "Timed out waiting for survivor-demo main window."
    }

    [SurvivorWinCapture]::Focus($hwnd)
    Start-Sleep -Milliseconds $SettleMs

    $scenePlan = @(
        @{ name = "title-menu--default"; key = $null },
        @{ name = "combat-hud--default"; key = "{ENTER}" },
        @{ name = "pause-overlay--default"; key = "{ESC}" }
    )

    foreach ($scene in $scenePlan) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $stepName = $scene.name
        $outPath = Join-Path $OutputDir "$stepName.png"
        $status = "ok"
        $errMsg = $null
        try {
            if ($null -ne $scene.key) {
                [SurvivorWinCapture]::Focus($hwnd)
                Start-Sleep -Milliseconds 200
                [System.Windows.Forms.SendKeys]::SendWait($scene.key)
                Start-Sleep -Milliseconds $SettleMs
            }
            $rich = [SurvivorWinCapture]::CaptureToPng($hwnd, $outPath)
            if (-not $rich) {
                $Issues.Add("uniform-frame-warning:$stepName")
            }
            $fi = Get-Item $outPath
            $Media.Add([ordered]@{
                kind       = "image"
                name       = $stepName
                file       = $fi.Name
                size_bytes = [int64]$fi.Length
            })
        } catch {
            $status = "error"
            $errMsg = $_.Exception.Message
            $Issues.Add("step-failed:${stepName}:$errMsg")
        }
        $Steps.Add([ordered]@{
            kind        = "state"
            name        = $stepName
            status      = $status
            error       = $errMsg
            duration_ms = [int64]$sw.ElapsedMilliseconds
            actions     = @()
        })
    }
} finally {
    if ($null -ne $proc -and -not $proc.HasExited) {
        try { $proc.Kill(); $proc.WaitForExit(5000) | Out-Null } catch {}
    }
    if ($null -ne $proc) { $proc.Dispose() }
}

$Report = [ordered]@{
    schema_version  = 1
    platform        = "windows"
    board_id        = if ($BoardId) { $BoardId } else { "survivor-demo" }
    board_name      = if ($BoardName) { $BoardName } else { "Survivor Demo" }
    app_bin         = $AppBin
    control_backend = "win32-window-capture"
    dry_run         = $false
    status          = if ($Issues.Count -gt 0) { "warning" } else { "ok" }
    issues          = $Issues
    media           = $Media
    steps           = $Steps
    generated_at    = (Get-Date).ToUniversalTime().ToString("o")
}

$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllText((Join-Path $OutputDir "capture-report.json"), ($Report | ConvertTo-Json -Depth 6), $Utf8NoBom)

if ($Media.Count -eq 0) {
    throw "No screenshots were captured."
}
