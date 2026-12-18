param(
    [Parameter(Mandatory=$true)][string]$Baseline,
    [Parameter(Mandatory=$true)][string]$Candidate,
    [int[]]$Seeds = @(103, 151, 211, 277, 353, 409),
    [ValidateSet('credit-limited','asymmetric','failover-outage','intent-mixed')]
    [string[]]$Profiles = @('credit-limited','asymmetric','failover-outage','intent-mixed')
)
$ErrorActionPreference = 'Stop'
$exe = @{
    baseline = (Resolve-Path -LiteralPath $Baseline).Path
    candidate = (Resolve-Path -LiteralPath $Candidate).Path
}
'version,profile,seed,replies,expected,p50_ms,p95_ms,p99_ms,max_response_gap_ms,bulk_mbps,tx_peak_bytes,reorder_peak_bytes,recovery_epochs,path0_bytes,path1_bytes,path2_bytes,tx_post_p95_ms,tx_post_p99_ms,rx_order_p99_ms,first_new_response_after_cut_ms'
for ($n = 0; $n -lt $Seeds.Count; ++$n) {
    foreach ($profile in $Profiles) {
        $order = if ($n % 2 -eq 0) { @('baseline','candidate') } else { @('candidate','baseline') }
        foreach ($tag in $order) {
            $lines = @(& $exe[$tag] $profile $Seeds[$n])
            if ($LASTEXITCODE -ne 0 -or $lines.Count -ne 1 -or
                !$lines[0].StartsWith("$profile,$($Seeds[$n]),")) {
                throw "Incomplete $tag, profile=$profile, seed=$($Seeds[$n])"
            }
            "$tag,$($lines[0])"
        }
    }
}
