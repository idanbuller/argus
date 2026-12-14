<#
.SYNOPSIS
    ARGUS lab host preparation (T1) - run once, elevated.
.DESCRIPTION
    Enables WSL2 + the Virtual Machine Platform, installs Ubuntu and Docker Desktop,
    creates the E:\ArgusLab tree, and writes a readiness report. Idempotent.
.NOTES
    Requires: Windows 10 2004+ / Windows 11, local administrator, internet.
    Reboot is required after this script; then run Check-LabHost.ps1.
#>
[CmdletBinding()]
param(
    [string]$LabRoot = (Join-Path (Split-Path $PSScriptRoot -Parent) 'data'),
    [switch]$SkipDockerDesktop,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$log = Join-Path $env:TEMP "argus-hostprep-$(Get-Date -f yyyyMMdd-HHmmss).log"

function Say([string]$m) {
    $line = "[{0}] {1}" -f (Get-Date -f HH:mm:ss), $m
    Write-Host $line
    Add-Content -Path $log -Value $line
}
function Step([string]$m) { Say ""; Say "== $m" }

Step "Preflight"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Run this from an ELEVATED PowerShell (Run as Administrator)." }
Say "Administrator: yes"
Say "OS: $([Environment]::OSVersion.VersionString)"
Say "PS: $($PSVersionTable.PSVersion)"
Say "Free space on $((Split-Path $LabRoot -Qualifier)): $([math]::Round((Get-PSDrive (Split-Path $LabRoot -Qualifier).TrimEnd(':')).Free/1GB,1)) GB"

if ($DryRun) { Say "DRY RUN - no changes will be made."; return }

Step "Windows optional features (WSL2 backend)"
$features = @('Microsoft-Windows-Subsystem-Linux', 'VirtualMachinePlatform')
foreach ($f in $features) {
    $state = (Get-WindowsOptionalFeature -Online -FeatureName $f).State
    if ($state -eq 'Enabled') { Say "$f already enabled" }
    else {
        Say "Enabling $f ..."
        Enable-WindowsOptionalFeature -Online -FeatureName $f -All -NoRestart | Out-Null
        Say "$f enabled (reboot pending)"
    }
}

Step "WSL kernel + default version"
if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
    try { wsl.exe --update --web-download 2>&1 | Out-String | ForEach-Object { Say $_.Trim() } } catch { Say "wsl --update failed: $_" }
    try { wsl.exe --set-default-version 2 2>&1 | Out-String | ForEach-Object { Say $_.Trim() } } catch { Say "set-default-version failed: $_" }
} else { Say "wsl.exe missing - unexpected on this OS build" }

Step "Ubuntu distribution"
$distros = @()
try { $distros = (wsl.exe -l -q 2>$null) -split "`r?`n" | Where-Object { $_.Trim() } } catch {}
if ($distros -match 'Ubuntu') { Say "Ubuntu already installed: $($distros -join ', ')" }
else {
    Say "Installing Ubuntu (this may take several minutes) ..."
    try { wsl.exe --install -d Ubuntu --no-launch 2>&1 | Out-String | ForEach-Object { Say $_.Trim() } }
    catch { Say "Ubuntu install returned: $_ (often needs a reboot first; re-run this script afterwards)" }
}

Step "Docker Desktop"
if ($SkipDockerDesktop) { Say "skipped by flag" }
else {
    $dd = Get-Command docker -ErrorAction SilentlyContinue
    if ($dd) { Say "docker already present: $($dd.Source)" }
    elseif (Get-Command winget -ErrorAction SilentlyContinue) {
        Say "Installing Docker Desktop via winget ..."
        try {
            winget install --id Docker.DockerDesktop -e --accept-source-agreements --accept-package-agreements --silent 2>&1 |
                Out-String | ForEach-Object { Say $_.Trim() }
        } catch { Say "winget install failed: $_" }
    }
    else { Say "winget unavailable - install Docker Desktop manually from docker.com" }
}

Step "Lab directory tree"
$dirs = @(
    $LabRoot,
    "$LabRoot\cases",
    "$LabRoot\evidence",
    "$LabRoot\datasets",
    "$LabRoot\images",
    "$LabRoot\stacks",
    "$LabRoot\exports"
)
foreach ($d in $dirs) {
    if (Test-Path $d) { Say "exists: $d" } else { New-Item -ItemType Directory -Path $d -Force | Out-Null; Say "created: $d" }
}

Step "ARGUS_HOME user environment"
[Environment]::SetEnvironmentVariable('ARGUS_HOME', "$LabRoot\cases", 'User')
[Environment]::SetEnvironmentVariable('ARGUS_LAB_ROOT', $LabRoot, 'User')
Say "ARGUS_HOME=$LabRoot\cases (User scope; open a new shell to see it)"

Step "Readiness report"
# Windows PowerShell 5.1 cannot parse the PS7 null-conditional operator, so resolve first.
$dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
$dockerPath = $null
if ($dockerCmd) { $dockerPath = $dockerCmd.Source }
$report = [ordered]@{
    generatedAt   = (Get-Date).ToString('o')
    computer      = $env:COMPUTERNAME
    os            = [Environment]::OSVersion.VersionString
    psVersion     = $PSVersionTable.PSVersion.ToString()
    labRoot       = $LabRoot
    freeGB        = [math]::Round((Get-PSDrive (Split-Path $LabRoot -Qualifier).TrimEnd(':')).Free/1GB, 1)
    features      = @{}
    wslDistros    = $distros
    docker        = $dockerPath
    rebootPending = $false
}
foreach ($f in $features) { $report.features[$f] = (Get-WindowsOptionalFeature -Online -FeatureName $f).State }
$rebootKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
                'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$report.rebootPending = [bool]($rebootKeys | Where-Object { Test-Path $_ })
$reportPath = Join-Path $LabRoot 'host-readiness.json'
$report | ConvertTo-Json -Depth 5 | Set-Content -Path $reportPath -Encoding UTF8
Say "written: $reportPath"
Say "log: $log"

if ($report.rebootPending) {
    Write-Host ""
    Write-Host "REBOOT REQUIRED. After rebooting, run:" -ForegroundColor Yellow
    Write-Host "  .\lab\host-prep\Check-LabHost.ps1" -ForegroundColor Yellow
}

