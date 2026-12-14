<#
.SYNOPSIS
    ARGUS go-live step 1: prepare the lab host (self-elevating).
.DESCRIPTION
    Run this from a normal PowerShell. It re-launches itself with UAC, then:
      * enables WSL2 + VirtualMachinePlatform and installs Ubuntu
      * installs Docker Desktop (skip with -SkipDockerDesktop)
      * creates E:\ArgusLab and sets ARGUS_HOME
      * writes E:\ArgusLab\host-readiness.json and prints the next step
    Reboot after it finishes, then run .\Check-LabHost.ps1.
.NOTES
    Double-click alternative: right-click -> Run with PowerShell.
#>
[CmdletBinding()]
param(
    [string]$LabRoot = (Join-Path (Split-Path $PSScriptRoot -Parent) 'data'),
    [switch]$SkipDockerDesktop
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host "Requesting elevation (approve the UAC prompt)..." -ForegroundColor Yellow
    $args = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit',
        '-File', "`"$PSCommandPath`"",
        '-LabRoot', "`"$LabRoot`""
    )
    if ($SkipDockerDesktop) { $args += '-SkipDockerDesktop' }
    try {
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $args
        Write-Host "Elevated window launched. Complete it, then reboot." -ForegroundColor Green
    } catch {
        Write-Host "Elevation was declined or unavailable: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Run this from an Administrator PowerShell instead:" -ForegroundColor Yellow
        Write-Host "  .\Enable-LabHost.ps1 -LabRoot $LabRoot" -ForegroundColor Yellow
    }
    return
}

Write-Host "Elevated. Running Enable-LabHost.ps1..." -ForegroundColor Green
& (Join-Path $here 'Enable-LabHost.ps1') -LabRoot $LabRoot -SkipDockerDesktop:$SkipDockerDesktop

Write-Host ""
Write-Host "STEP 2 (after reboot):  .\Check-LabHost.ps1" -ForegroundColor Cyan
Write-Host "STEP 3: open a new DeepSeek Harness session on the ARGUS preset." -ForegroundColor Cyan
Write-Host "        The prompt and scoring commands are in docs\AGENT-RUN.md" -ForegroundColor Cyan
Write-Host ""
Read-Host "Press Enter to close this window"

