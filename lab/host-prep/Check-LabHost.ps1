<#
.SYNOPSIS
    ARGUS go-live step 2: verify the lab host after the reboot.
.DESCRIPTION
    Read-only checks. Prints PASS/FAIL per item and exits non-zero if anything required is missing.
#>
[CmdletBinding()]
param([string]$LabRoot = (Join-Path (Split-Path $PSScriptRoot -Parent) 'data'))

$results = @()
function Check([string]$name, [scriptblock]$test, [string]$hint) {
    try {
        $ok = & $test
    } catch {
        $ok = $false
    }
    $results += [pscustomobject]@{ Check = $name; Ok = [bool]$ok; Hint = if ($ok) { '' } else { $hint } }
    $status = if ($ok) { 'PASS' } else { 'FAIL' }
    $colour = if ($ok) { 'Green' } else { 'Red' }
    Write-Host ("{0}  {1,-38} {2}" -f $status, $name, $(if ($ok) { '' } else { $hint })) -ForegroundColor $colour
}

Write-Host "ARGUS host readiness" -ForegroundColor Cyan
Write-Host ("-" * 78)

Check 'Lab root exists' { Test-Path $LabRoot } "run GO.ps1 (elevated) first"
Check 'WSL2 installed' {
    $out = (wsl.exe --status 2>&1 | Out-String)
    $out -notmatch 'not installed|not found|Access is denied'
} 'enable WSL2: .\GO.ps1'
Check 'Ubuntu distribution present' {
    $d = (wsl.exe -l -q 2>&1 | Out-String)
    $d -match 'Ubuntu'
} 'wsl --install -d Ubuntu (elevated)'
Check 'Docker present' { $null -ne (Get-Command docker -ErrorAction SilentlyContinue) } 'install Docker Desktop'
Check 'Docker daemon responding' {
    $v = docker version --format '{{.Server.Version}}' 2>&1
    $LASTEXITCODE -eq 0
} 'start Docker Desktop'
Check 'Docker compose v2' {
    docker compose version 2>&1 | Out-Null
    $LASTEXITCODE -eq 0
} 'Docker Desktop includes compose v2'
Check 'At least 150 GB free on E:' {
    (Get-PSDrive E).Free -gt 150GB
} 'lab volumes live under E:\ArgusLab'
Check 'ARGUS_HOME set' { [bool]$env:ARGUS_HOME } "set: [Environment]::SetEnvironmentVariable('ARGUS_HOME','$LabRoot\cases','User')"
Check 'Argus cases dir' { Test-Path (Join-Path $LabRoot 'cases') } 'created by GO.ps1'

Write-Host ("-" * 78)
$failed = ($results | Where-Object { -not $_.Ok }).Count
if ($failed -eq 0) {
    Write-Host "Host is ready for T1: run docker compose -f lab\t1\docker-compose.yml --profile analyst up -d" -ForegroundColor Green
} else {
    Write-Host "$failed check(s) failed. Fix the FAIL lines above, then run this again." -ForegroundColor Yellow
}
exit ([int]($failed -ne 0))

