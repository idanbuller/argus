<#
.SYNOPSIS
  Record the ground truth for the Crow-Eye first-seen experiment.

.DESCRIPTION
  Run this once with -Phase before, install a harmless application, then run it
  again with -Phase after (and the installer path, if you kept it). The file it
  writes gives you the install window to compare with Crow-Eye's "First seen"
  and "Origin" on the Signals row.

  Run it on the isolated test machine only. It records the time, host, OS build
  and optionally the installer's SHA-256; it changes nothing on the system.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\record-install.ps1 -Phase before -AppName "7-Zip 24.09"

  # install the harmless application now, at a time you can see on the clock

  powershell -ExecutionPolicy Bypass -File .\record-install.ps1 -Phase after -AppName "7-Zip 24.09" -InstallerPath "C:\Temp\7z2409-x64.exe"
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('before', 'after')]
    [string]$Phase,

    [Parameter(Mandatory = $true)]
    [string]$AppName,

    [string]$InstallerPath,

    [string]$OutFile = (Join-Path $PSScriptRoot 'install-truth.json')
)

$ErrorActionPreference = 'Stop'

$record = [ordered]@{
    app     = $AppName
    phase   = $Phase
    utc     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    host    = $env:COMPUTERNAME
    user    = "$env:USERDOMAIN\$env:USERNAME"
    os      = $null
    os_build = $null
}

try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $record.os = $os.Caption
    $record.os_build = "$($os.Version) build $($os.BuildNumber)"
} catch {
    $record.os = [System.Environment]::OSVersion.VersionString
}

if ($InstallerPath) {
    if (-not (Test-Path -LiteralPath $InstallerPath)) {
        throw "InstallerPath not found: $InstallerPath"
    }
    $record.installer_name = Split-Path -Leaf $InstallerPath
    $record.installer_sha256 = (Get-FileHash -LiteralPath $InstallerPath -Algorithm SHA256).Hash.ToLower()
}

$records = @()
if (Test-Path -LiteralPath $OutFile) {
    $raw = Get-Content -LiteralPath $OutFile -Raw
    if ($raw -and $raw.Trim()) {
        $records = @($raw | ConvertFrom-Json)
    }
}
$records += [pscustomobject]$record

ConvertTo-Json -InputObject @($records) -Depth 5 | Set-Content -LiteralPath $OutFile -Encoding UTF8
Write-Host "Recorded $Phase for '$AppName' at $($record.utc) -> $OutFile"
