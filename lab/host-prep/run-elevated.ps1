# Wrapper so the elevated run leaves an unambiguous log and exit code.
# Started with: powershell -Verb RunAs -File run-elevated.ps1
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $root 'elevated.log'
$done = Join-Path $root 'elevated.done'

"start $(Get-Date -Format o)" | Set-Content $log -Encoding UTF8
try {
    & (Join-Path $root 'Enable-LabHost.ps1') *>&1 | Tee-Object -FilePath $log -Append
    $code = $LASTEXITCODE
    "exitcode $code" | Add-Content $log
} catch {
    "ERROR: $($_ | Out-String)" | Add-Content $log
}
"finished $(Get-Date -Format o)" | Add-Content $log
Set-Content $done -Value (Get-Date -Format o) -Encoding UTF8
