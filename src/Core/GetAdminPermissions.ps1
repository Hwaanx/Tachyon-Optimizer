<#
.SYNOPSIS
    Tachyon Optimizer v3.1 - Administrator Elevation Helper
.DESCRIPTION
    Supports both local .ps1 file execution and remote `irm <url> | iex` launches.
#>

function Test-TachyonAdmin {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Set-TachyonConsoleVisible {
    param([bool]$Visible)
    try {
        if (-not ([System.Management.Automation.PSTypeName]'TachyonWin32Console').Type) {
            Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class TachyonWin32Console {
    [DllImport("kernel32.dll")]
    public static extern IntPtr GetConsoleWindow();
    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
}
"@ -ErrorAction SilentlyContinue | Out-Null
        }
        $hwnd = [TachyonWin32Console]::GetConsoleWindow()
        if ($hwnd -ne [IntPtr]::Zero) {
            $cmd = if ($Visible) { 5 } else { 0 } # SW_SHOW = 5, SW_HIDE = 0
            [void][TachyonWin32Console]::ShowWindow($hwnd, $cmd)
        }
    } catch {}
}

function Assert-TachyonAdmin {
    param(
        [string]$ScriptPath = $PSCommandPath,
        [string]$RemoteUrl = "https://raw.githubusercontent.com/Hwaanx/Tachyon-Optimizer/main/dist/TachyonOptimizer.ps1",
        [switch]$NoSplash
    )

    if (Test-TachyonAdmin) {
        return $true
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "powershell.exe"
    $psi.Verb = "RunAs"

    if (-not [string]::IsNullOrWhiteSpace($ScriptPath) -and (Test-Path -LiteralPath $ScriptPath) -and ($ScriptPath -notmatch '["\r\n]')) {
        $argsList = "-NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`""
        if ($NoSplash) {
            $argsList += " -NoSplash"
        }
        $psi.Arguments = $argsList
    } else {
        # Launched via `irm ... | iex` where $PSCommandPath is empty
        $escapedUrl = $RemoteUrl.Replace("'", "''")
        $bootstrapCmd = if ($NoSplash) {
            "`$env:TACHYON_NOSPLASH='1'; irm '$escapedUrl' | iex"
        } else {
            "irm '$escapedUrl' | iex"
        }
        $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -Command `"$bootstrapCmd`""
    }

    try {
        [System.Diagnostics.Process]::Start($psi) | Out-Null
    } catch {
        Write-Warning "Administrator privileges are required to run Tachyon Optimizer."
    }
    return $false
}
