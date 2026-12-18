param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Kernel,
    [Parameter(Mandatory)][string]$Node,
    [Parameter(Mandatory)][string]$OutputFile,
    [int]$AttachId = 0
)
$ErrorActionPreference = 'Stop'
if (!$AttachId -and (Get-Process ppp,openppp2-client-app,openppp2-native -ErrorAction SilentlyContinue)) { throw 'Active client' }
if (Test-Path $OutputFile) { throw 'Output already exists' }
$env:OPENPPP2_TEST_NODE = $Node
$env:OPENPPP2_TEST_KERNEL = (Resolve-Path $Kernel).Path
if ($AttachId) {
    $ui = Get-Process -Id $AttachId
    if ($ui.Path -ne $Executable) { throw 'Unexpected executable' }
} else {
    $ui = Start-Process -FilePath $Executable -ArgumentList '--live','--soak' -PassThru
}
$offset = ([DateTime]::Now - $ui.StartTime).TotalSeconds
$dir = Join-Path $env:TEMP "openppp2-live-$($ui.Id)"
$clock = [Diagnostics.Stopwatch]::StartNew()
"seconds,state,kernel,visible,links,uiBytes,kernelBytes,uiCpuTicks,kernelCpuTicks,cycle,restoreUs" | Set-Content -Encoding ascii $OutputFile
Write-Output "Tracking UI $($ui.Id)"
while (-not $ui.WaitForExit(5000)) {
    if ($clock.Elapsed.TotalSeconds -gt 7300) { throw 'Client did not exit within test window' }
    $ui.Refresh()
    $state = Get-Content "$dir/state.txt" -ErrorAction SilentlyContinue
    if (!$state -or $state -notmatch '^([a-z_]+) (\d+) (true|false) (\d+)$') { continue }
    $phase,$kernelId,$visible,$links = $Matches[1],$Matches[2],$Matches[3],$Matches[4]
    $core = if ([int]$kernelId -gt 0) { Get-Process -Id $kernelId -ErrorAction SilentlyContinue }
    $restore = Get-Content "$dir/restore.txt" -ErrorAction SilentlyContinue
    $cycle,$us = -1,0
    if ($restore -match '^(\d+) (\d+)$') { $cycle,$us = $Matches[1],$Matches[2] }
    $row = @([int]($clock.Elapsed.TotalSeconds+$offset),$phase,$kernelId,$visible,$links,$ui.PrivateMemorySize64,$core.PrivateMemorySize64,$ui.TotalProcessorTime.Ticks,$core.TotalProcessorTime.Ticks,$cycle,$us)
    $row -join ',' | Add-Content -Encoding ascii $OutputFile
}
if ((!$AttachId -and $ui.ExitCode -ne 0) -or ($clock.Elapsed.TotalSeconds+$offset) -lt 7200) { throw 'Incomplete run' }
Write-Output "Finished after $($clock.Elapsed.TotalSeconds) seconds"
