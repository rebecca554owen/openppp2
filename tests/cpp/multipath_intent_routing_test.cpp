#include <ppp/app/mux/MuxIntentRouting.h>

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

using ppp::app::multipath::PathScheduler;
using ppp::app::mux::MuxBandwidthHold;
using ppp::app::mux::MuxIntentPathInput;
using ppp::app::mux::MuxIntentPathResult;
using ppp::app::mux::MuxIntentPathProbe;
using ppp::app::mux::SelectMuxIntentPath;
using ppp::app::mux::TcpIntent;
using Policy = PathScheduler::Policy;
using State = PathScheduler::CandidateState;
using Status = PathScheduler::Status;
using Candidate = PathScheduler::Candidate;
using Paths = std::vector<Candidate>;

constexpr std::uint64_t Credit = 1 << 20;
constexpr std::uint64_t TrialWindow = 256 << 10;
constexpr std::uint64_t InitialTime = 1000;
constexpr std::uint64_t TrialHold = 5000;
constexpr std::uint64_t Frame = 16384;

unsigned checks = 0;
void Require(bool pass, const char* message) {
    if (!pass) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
    ++checks;
}

Candidate Carrier(std::uint16_t id, const char* path, unsigned rtt_ms, std::uint64_t rate = Credit) {
    Candidate c;
    c.id = id;
    c.path_id = path;
    c.eligible = true;
    c.send_credit_bytes = Credit;
    c.rtt_ms = c.min_rtt_ms = c.intent_probe_rtt_ms = rtt_ms;
    c.throughput_bytes_per_second = rate;
    c.last_active_ms = c.metrics_updated_ms = InitialTime;
    c.preferred = id == 1;
    return c;
}

struct Fixture {
    PathScheduler scheduler;
    std::uint64_t next_trial = 0, pressure_since = 0;

    MuxIntentPathResult Pick(Paths paths, Policy policy,
        TcpIntent intent = TcpIntent::Bandwidth, bool enabled = true,
        std::uint64_t now = InitialTime, std::uint64_t bytes = Frame, bool new_payload = true) {
        return SelectMuxIntentPath(scheduler, policy, paths,
            MuxIntentPathInput{enabled, new_payload, intent, now, bytes, TrialHold, TrialWindow},
            next_trial, pressure_since);
    }
};

void CheckPick(const MuxIntentPathResult& r, std::uint16_t id, const char* note) {
    Require(r.selected.status == Status::Selected && r.selected.carrier_id == id, note);
}

void CustomPaths(Policy policy) {
    Fixture f;
    Paths paths{Carrier(1, "wanA", 10), Carrier(2, "wanA", 15), Carrier(3, "wanB", 20)};
    CheckPick(f.Pick(paths, policy), 1, "two custom routes over three carriers can serve bandwidth");
    paths[2].eligible = false;
    CheckPick(f.Pick(paths, policy), 1, "an ineligible third custom carrier does not strand the flow");
    paths.pop_back();
    CheckPick(f.Pick(paths, policy), 1, "removing that candidate preserves eligibility");
    auto standby = Carrier(3, "wanB", 20);
    paths.push_back(standby);
    paths[0].eligible = false;
    paths[1].eligible = false;
    CheckPick(f.Pick(paths, policy), 3, "custom route change with standby credit");
    paths[2].send_credit_bytes = Frame - 1;
    Require(f.Pick(paths, policy).selected.status == Status::Backpressure,
        "credit is still necessary on the last custom survivor");
    paths[2].send_credit_bytes = Frame;
    CheckPick(f.Pick(paths, policy), 3, "restoring survivor credit wakes the route");
    paths[0].eligible = paths[1].eligible = true;
    paths[0].send_credit_bytes = 0;
    paths[1].send_credit_bytes = 0;
    const auto result = f.Pick(paths, policy);
    Require(policy == Policy::Failover ? result.selected.status == Status::Backpressure :
        result.selected.status == Status::Selected && result.selected.carrier_id == 3,
        "custom adaptive may use an alternate; failover cannot bypass a live preferred carrier");
    paths[0].send_credit_bytes = paths[1].send_credit_bytes = 0;
    paths[2].send_credit_bytes = 0;
    Require(f.Pick(paths, policy).selected.status == Status::Backpressure,
        "all eligible custom carriers out of credit -> backpressure, not no-route");
}

void LegacyRoles(Policy policy) {
    Fixture f;
    Paths paths{Carrier(1, "path1", 10), Carrier(2, "path2", 30), Carrier(3, "path3", 60)};
    CheckPick(f.Pick(paths, policy), 3, "bandwidth prefers the named high-capacity route");
    auto fewer = paths;
    fewer.erase(fewer.begin() + 1);
    CheckPick(f.Pick(fewer, policy), 3, "path3 role is stable without a third socket");
    paths[2].send_credit_bytes = Frame - 1;
    auto result = f.Pick(paths, policy);
    Require(policy == Policy::Failover ? result.selected.status == Status::Backpressure :
        result.selected.status == Status::Selected && result.selected.carrier_id == 2 &&
            result.fallback && result.credit_fallback,
        "adaptive can use the bulk alternate; failover waits for its live role");
    paths[1].send_credit_bytes = 0;
    Require(f.Pick(paths, policy).selected.status == Status::Backpressure,
        "available bulk roles with inadequate credit do not spill into latency");
    paths[2].eligible = false;
    paths[1].send_credit_bytes = Credit;
    CheckPick(f.Pick(paths, policy), 2, "ineligible primary bulk group uses path2");
    paths[1].state = State::Draining;
    CheckPick(f.Pick(paths, policy), 1, "role paths kept in the inventory but unusable -> eligible path1");
    paths[1].state = State::Unavailable;
    CheckPick(f.Pick(paths, policy), 1, "Unavailable is not a live role either");
    paths[0].send_credit_bytes = 0;
    Require(f.Pick(paths, policy).selected.status == Status::Backpressure,
        "no credit on the final eligible carrier cannot be bypassed");
    paths[0].eligible = false;
    Require(f.Pick(paths, policy).selected.status == Status::NoEligible, "no eligible carrier stays no-route");
    paths[0].eligible = true;
    paths[2].eligible = true;
    paths[2].send_credit_bytes = Credit;
    CheckPick(f.Pick(paths, policy), 3, "healthy preferred group recovers");
    paths[2].state = State::Degraded;
    paths[0].send_credit_bytes = Credit;
    result = f.Pick(paths, policy);
    CheckPick(result, policy == Policy::Failover ? 1 : 3,
        "adaptive but not failover can use a degraded bulk route");
}

void ConfigAndRoutingState() {
    Fixture f;
    Paths paths{Carrier(1, "path1", 10), Carrier(2, "path2", 30), Carrier(3, "path3", 60)};
    Require(!ppp::app::mux::TcpIntentConfig{}.enabled, "intent stays off by default");
    CheckPick(f.Pick(paths, Policy::Adaptive, TcpIntent::Bandwidth, false), 1,
        "disabled intent does not apply path roles");
    CheckPick(f.Pick(paths, Policy::Failover, TcpIntent::Bandwidth, false), 1,
        "disabled intent leaves the existing failover preferred carrier");
    paths[1].preferred = true;
    paths[0].preferred = false;
    CheckPick(f.Pick(paths, Policy::Failover, TcpIntent::Unknown, true, InitialTime, 512, false), 2,
        "unknown control traffic does not use small-packet latency policy");
    CheckPick(f.Pick(paths, Policy::Failover, TcpIntent::Unknown, true, InitialTime, 512), 1,
        "small unknown data can use the lowest-RTT route");
    paths[1].intent_probe_timed_out = paths[2].intent_probe_timed_out = true;
    CheckPick(f.Pick(paths, Policy::Adaptive), 1, "healthy interactive route is not stranded by timed-out bulk groups");
    paths[0].intent_probe_timed_out = true;
    CheckPick(f.Pick(paths, Policy::Adaptive), 3, "all timed out does not remove every base route");
    paths[2].id = paths[1].id;
    Require(f.Pick(paths, Policy::Adaptive).selected.status == Status::InvalidInput,
        "invalid scheduler input must not be repaired by filtering");
}

void LegacyDemotionAndReserve() {
    Fixture f;
    Paths paths{Carrier(1, "path1", 10), Carrier(2, "path2", 30), Carrier(3, "path3", 60)};
    paths[2].unacked_bytes = Credit;
    paths[2].sent_payload_bytes = 5u << 20;
    paths[2].rtt_ms = 200;
    auto result = f.Pick(paths, Policy::Adaptive);
    CheckPick(result, 3, "single pressure sample does not demote immediately");
    Require(f.pressure_since == InitialTime && result.hold == MuxBandwidthHold::None, "begin sustained-pressure observation");
    const auto held = InitialTime + MuxIntentPathProbe::IntervalMs;
    result = f.Pick(paths, Policy::Adaptive, TcpIntent::Bandwidth, true, held);
    CheckPick(result, 2, "sustained pressure demotes to path2");
    Require(result.hold == MuxBandwidthHold::Queue && f.next_trial == held + TrialHold,
        "queue pressure records the hold timer");
    paths[2].rtt_ms = paths[2].min_rtt_ms;
    result = f.Pick(paths, Policy::Adaptive, TcpIntent::Bandwidth, true, f.next_trial);
    CheckPick(result, 2, "trial credit clamp on recovering path3 remains enforced");
    Require(result.credit_fallback, "adaptive bulk alternate served after the trial cap");
    paths[2].unacked_bytes = 0;
    CheckPick(f.Pick(paths, Policy::Adaptive, TcpIntent::Bandwidth, true,
        f.next_trial + MuxIntentPathProbe::IntervalMs), 3, "healthy path3 regains its role");
    paths.push_back(Carrier(4, "path2", 30));
    paths[2].state = State::Draining;
    paths[1].send_credit_bytes = 0;
    Require(f.Pick(paths, Policy::Adaptive).selected.status == Status::Backpressure,
        "protect the path2 latency reserve while another bulk carrier is eligible");
    paths[1].eligible = false;
    CheckPick(f.Pick(paths, Policy::Adaptive), 4, "one path2 survivor is never reserved");
    paths[1].eligible = true;
    paths[0].preferred = false;
    paths[3].preferred = true;
    CheckPick(f.Pick(paths, Policy::Failover), 4, "reservation cannot evict the role's sticky failover carrier");

    paths[2].state = State::Active;
    paths[2].throughput_bytes_per_second = 0;
    paths[2].send_credit_bytes = 0;
    f.next_trial = f.pressure_since = 0;
    paths[1].send_credit_bytes = Credit;
    Require(f.Pick(paths, Policy::Adaptive).selected.status == Status::Backpressure,
        "warming legacy primary receives its existing bulk allowance before spillover");
}

void LatencyPolicy() {
    Fixture f;
    Paths paths{Carrier(1, "wanA", 8), Carrier(2, "wanA", 12), Carrier(3, "wanB", 20)};
    paths[0].send_credit_bytes = 0;
    CheckPick(f.Pick(paths, Policy::Adaptive, TcpIntent::Latency), 2,
        "same RTT group can use a sibling with credit");
    paths[1].send_credit_bytes = 0;
    auto result = f.Pick(paths, Policy::Adaptive, TcpIntent::Latency);
    CheckPick(result, 3, "adaptive latency policy may try the next route group");
    Require(result.fallback && result.credit_fallback, "credit fallback reported when another group sends");
    Require(f.Pick(paths, Policy::Failover, TcpIntent::Latency).selected.status == Status::Backpressure,
        "failover latency group does not spill on credit exhaustion");
    paths[0].eligible = paths[1].eligible = false;
    CheckPick(f.Pick(paths, Policy::Failover, TcpIntent::Latency), 3,
        "failover latency policy uses alive route when the low-RTT group is absent");
}

} // namespace

int main() {
    CustomPaths(Policy::Adaptive);
    CustomPaths(Policy::Failover);
    LegacyRoles(Policy::Adaptive);
    LegacyRoles(Policy::Failover);
    ConfigAndRoutingState();
    LegacyDemotionAndReserve();
    LatencyPolicy();
    std::cout << "multipath_intent_routing_test: " << checks << " checks passed\n";
}
