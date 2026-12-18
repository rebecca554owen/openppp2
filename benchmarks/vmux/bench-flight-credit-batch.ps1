param(
    [string]$Before = 'HEAD',
    [string]$Worktree = (Get-Location).Path,
    [string]$CandidateFile = '',
    [string]$Scratch = ''
)
$ErrorActionPreference = 'Stop'
$rel = 'ppp/app/mux/vmux_net.cpp'
if ($Before.StartsWith('-')) { throw '-Before must be a Git revision, not a Git flag.' }
$baseline = @(& git -C $Worktree show ($Before + ':' + $rel)) -join [char]10
if ($LASTEXITCODE -ne 0) { throw "Cannot read $rel from $Before" }
if (!$CandidateFile) { $CandidateFile = Join-Path $Worktree $rel }
$current = [IO.File]::ReadAllText($CandidateFile)
function Get-CodeBlock([string]$source, [string]$start, [string]$end) {
    $a = $source.IndexOf($start, [StringComparison]::Ordinal)
    if ($a -lt 0) { throw "Missing source anchor: $start" }
    $b = $source.IndexOf($end, $a, [StringComparison]::Ordinal)
    if ($b -le $a) { throw "Missing end anchor: $end" }
    $source.Substring($a,$b-$a)
}
$start = '    uint64_t vmux_net::adaptive_send_credit('
$end = '    vmux_net::vmux_linklayer_ptr vmux_net::tx_link_pick('
$old = (Get-CodeBlock $baseline $start $end).Replace('vmux_net::adaptive_send_credit(', 'vmux_net::adaptive_send_credit_before(')
if ($old.Contains('AdaptiveCreditBatch&')) { throw '-Before must contain the unbatched VMUX method.' }
$new = Get-CodeBlock $current $start $end
# Only instrument the planner entry point; the two production methods and
# PathScheduler math otherwise run as-is against the same in-memory fixture.
$old = $old.Replace('Scheduler::BuildFlightCreditPlan(', 'CountFlightPlan(')
$new = $new.Replace('Scheduler::BuildFlightCreditPlan(', 'CountFlightPlan(')
$prefix = @'
#include <ppp/app/mux/MuxAdaptiveCreditBatch.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

using Scheduler = ppp::app::multipath::PathScheduler;
using Telemetry = ppp::app::multipath::PathTelemetry;
using std::uint64_t;
using std::size_t;
constexpr uint64_t PPP_MUX_LINK_BYTE_HIGH_WATER = 256u << 10;
constexpr uint64_t Now = 10000;
constexpr uint64_t FrameSize = 16384;

struct vmux_net final {
    const bool scheduler_experiments_on_ = true; // Compare the lab path, not release defaults.
    struct vmux_hdr { std::uint8_t bytes[9]; };
    static constexpr size_t max_buffers_size = UINT16_MAX - sizeof(vmux_hdr);
    using AdaptiveCreditBatch = ppp::app::mux::MuxAdaptiveCreditBatch;
    struct vmux_linklayer {
        std::uint16_t id_ = 0;
        uint64_t scheduler_probe_remaining_bytes_ = 0;
        uint64_t credit = 0;
        bool active = true;
        Telemetry snapshot;
    };
    using vmux_linklayer_ptr = std::shared_ptr<vmux_linklayer>;
    struct ProbeState {
        Scheduler::ProbeRuntime snapshot;
        Scheduler::ProbeRuntime GetProbeRuntime() const noexcept { return snapshot; }
        uint64_t ProbeBurstBytes() const noexcept { return 8u << 20; }
    } multipath_scheduler_;
    struct RtxState {
        uint64_t value = 0;
        uint64_t bytes() const noexcept { return value; }
    } rtx_;
    uint64_t rtx_cap_bytes_ = 64u << 20;
    std::vector<vmux_linklayer_ptr> rx_links_;
    static uint64_t now_tick() noexcept { return Now; }
    static bool is_linklayer_active(const vmux_linklayer_ptr& p) noexcept { return p && p->active; }
    static Telemetry get_link_telemetry(const vmux_linklayer& link, uint64_t) noexcept {
        return link.snapshot;
    }
    static uint64_t local_send_credit(const vmux_linklayer& link, uint64_t frame) noexcept {
        return frame <= link.credit ? link.credit : 0;
    }
    uint64_t adaptive_send_credit_before(vmux_linklayer&, const Telemetry&, size_t, uint64_t) noexcept;
    uint64_t adaptive_send_credit(vmux_linklayer&, const Telemetry&, AdaptiveCreditBatch&) noexcept;
};

struct Counts { unsigned plans = 0; };
Counts* recorded = nullptr;
template<class... Args> size_t CountFlightPlan(Args&&... args) {
    if (recorded) ++recorded->plans;
    return Scheduler::BuildFlightCreditPlan(std::forward<Args>(args)...);
}

'@
$suffix = @'

vmux_net Fixture(unsigned count, unsigned profile) {
    vmux_net f;
    for (unsigned i=0;i<count;++i) {
        auto link = std::make_shared<vmux_net::vmux_linklayer>();
        link->id_ = static_cast<std::uint16_t>(i+1);
        link->credit = 1024u*1024u + i*723u;
        link->active = profile != 4 || i%3!=0;
        auto& t = link->snapshot;
        t.capacity_updated_ms = profile==3 && i%3==0 ? Now-7000 : Now;
        t.updated_ms = Now;
        t.capacity_rate_bytes_per_second = (16u+5u*(i%4))*1024u*1024u;
        t.current_rate_bytes_per_second = (profile!=2 || i%2==0)
            ? t.capacity_rate_bytes_per_second : t.capacity_rate_bytes_per_second / 2;
        t.min_rtt_ms = 10u + 8u*(i%8);
        t.srtt_ms = t.min_rtt_ms + (i%3)*7u;
        t.bdp_bytes = t.capacity_rate_bytes_per_second*t.min_rtt_ms/1000u;
        t.at_capacity = (profile==1 || profile==2 || profile==3 || profile==4) &&
            Scheduler::CapacityIsFresh(t,Now) && (profile!=2 || i%3!=0);
        t.wire_inflight_bytes = t.at_capacity ? t.bdp_bytes + (i%5)*997u : t.bdp_bytes/2;
        if (profile==4 && i%4==0) link->credit = FrameSize/2;
        link->scheduler_probe_remaining_bytes_ = i==1 ? 220000 : 1500;
        if (i==1 && profile!=0) {
            f.multipath_scheduler_.snapshot.owner_active = true;
            f.multipath_scheduler_.snapshot.owner_id = link->id_;
        }
        f.rtx_.value += t.wire_inflight_bytes;
        f.rx_links_.push_back(std::move(link));
    }
    // An orphaned loss may occupy the session budget even if absent from the pool.
    f.rtx_.value += profile==4 ? (2u<<20) : 0;
    return f;
}

template<bool Batched, bool Audit=false>
uint64_t PickCredits(vmux_net& f, uint64_t frame, std::vector<uint64_t>* v=nullptr) {
    const size_t live=static_cast<size_t>(std::count_if(f.rx_links_.begin(), f.rx_links_.end(),
        [](const auto& p){return vmux_net::is_linklayer_active(p);}));
    vmux_net::AdaptiveCreditBatch batch{Now,live,frame};
    uint64_t digest = 0;
    for (const auto& p : f.rx_links_) {
        const auto credit = Batched ? f.adaptive_send_credit(*p,p->snapshot,batch)
            : f.adaptive_send_credit_before(*p,p->snapshot,live,frame);
        if constexpr(Audit) v->push_back(credit);
        digest = digest*31u + credit;
    }
    return digest;
}

template<bool Batched>
std::pair<double,uint64_t> Time(vmux_net& f, unsigned reps) {
    const auto outstanding=f.rtx_.value;
    uint64_t digest = 0;
    const auto a=std::chrono::steady_clock::now();
    for(unsigned i=0;i<reps;++i) {
        f.rtx_.value = outstanding + (i&31u);
        digest += PickCredits<Batched>(f,FrameSize+(i&255u));
    }
    const auto b=std::chrono::steady_clock::now();
    f.rtx_.value = outstanding;
    return {std::chrono::duration<double,std::nano>(b-a).count()/reps,digest};
}

int main() {
    unsigned checked=0;
    for(const unsigned count : {0,1,2,4,8,16,32,33}) {
        for(const unsigned profile : {0,1,2,3,4}) {
            for(const unsigned frame : {0,1,512,16384,65535}) {
                auto a=Fixture(count,profile);
                std::vector<uint64_t> old,newer;
                PickCredits<false,true>(a,frame,&old);
                PickCredits<true,true>(a,frame,&newer);
                if(old!=newer) {
                    std::cerr<<"credit mismatch count="<<count<<", profile="<<profile<<", frame="<<frame<<'\n';
                    return EXIT_FAILURE;
                }
                ++checked;
            }
        }
    }
    std::cout<<checked<<" identical per-carrier credit vectors, including stale/no credit/retired/probe-owner/overflow\n";
    std::cout<<"profiles: below BDP, mixed, at capacity; times are ns per complete candidate pass, median of 7 alternating runs\n";
    std::cout<<"profile,count,plans_old,plans_new,ns_old,ns_new,ratio\n";
    std::cout<<std::fixed<<std::setprecision(2);
    constexpr unsigned Repeat = 7;
    for(const auto profile : {0u,2u,1u}) {
        for(const auto count : {1u,2u,4u,8u,16u,32u}) {
            auto fixture=Fixture(count,profile);
            Counts old{},newer{};
            recorded=&old;
            PickCredits<false>(fixture,FrameSize);
            recorded=&newer;
            PickCredits<true>(fixture,FrameSize);
            recorded=nullptr;
            const auto reps=std::max(8000u,320000u/count);
            std::array<double,Repeat> times_old{},times_new{};
            (void)Time<false>(fixture,reps/8);
            (void)Time<true>(fixture,reps/8);
            for(unsigned i=0;i<Repeat;++i) {
                std::pair<double,uint64_t> o,n;
                if(i%2==0) {
                    o=Time<false>(fixture,reps); n=Time<true>(fixture,reps);
                } else {
                    n=Time<true>(fixture,reps); o=Time<false>(fixture,reps);
                }
                if(o.second!=n.second || (old.plans!=0 && newer.plans!=1) ||
                    (old.plans==0 && newer.plans!=0)) {
                    std::cerr<<"benchmark invariant failed\n";
                    return EXIT_FAILURE;
                }
                times_old[i]=o.first; times_new[i]=n.first;
            }
            std::sort(times_old.begin(),times_old.end());
            std::sort(times_new.begin(),times_new.end());
            const auto a=times_old[Repeat/2], b=times_new[Repeat/2];
            const auto label=profile==0?"below-bdp":profile==2?"mixed":"at-capacity";
            std::cout<<label<<','<<count<<','<<old.plans<<','<<newer.plans<<','
                <<a<<','<<b<<','<<a/b<<'\n';
        }
    }
}

'@
if (!$Scratch) { $Scratch = $env:TEMP }
$tmp = Join-Path $Scratch ("OpenPPP2-flight-credit-" + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($tmp)
$src = Join-Path $tmp 'flight-credit-benchmark.cpp'
$exe = Join-Path $tmp 'flight-credit-benchmark.exe'
[IO.File]::WriteAllText($src,(@($prefix,$old,$new,$suffix) -join [char]10))
& g++ -std=c++17 -O3 -DNDEBUG -Wall -Wextra -Werror "-I$Worktree" $src -o $exe
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $exe
exit $LASTEXITCODE
