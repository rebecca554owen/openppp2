#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

#include <ppp/app/multipath/Scheduler.h>
#include <ppp/app/mux/MuxIntentPathProbe.h>
#include <ppp/app/mux/TcpIntentClassifier.h>

namespace ppp::app::mux {

struct MuxIntentPathInput final {
    bool enabled = false; // An endpoint opted in and the session negotiated flow_v2.
    bool new_payload = false;
    TcpIntent intent = TcpIntent::Unknown;
    std::uint64_t now_ms = 0;
    std::uint64_t frame_bytes = 0;
    std::uint64_t hold_ms = 0;
    std::uint64_t trial_window_bytes = 0;
};

enum class MuxBandwidthHold : std::uint8_t { None, Queue, Rate };

struct MuxIntentPathResult final {
    multipath::PathScheduler::Selection selected;
    bool fallback = false;
    bool credit_fallback = false;
    MuxBandwidthHold hold = MuxBandwidthHold::None;
};

/**
 * Apply intent to the available routes, then let PathScheduler enforce the
 * transport policy and credit. Keep even excluded candidates in the vector
 * for its fairness, probe, and generation trackers and for VMUX diagnostics.
 */
inline MuxIntentPathResult SelectMuxIntentPath(
    multipath::PathScheduler& scheduler, multipath::PathScheduler::Policy policy,
    std::vector<multipath::PathScheduler::Candidate>& candidates, const MuxIntentPathInput& input,
    std::uint64_t& reprobe_after_ms, std::uint64_t& pressure_since_ms) noexcept {
    using Scheduler = multipath::PathScheduler;
    using Status = Scheduler::Status;
    MuxIntentPathResult result{};
    const auto select = [&]() {
        return scheduler.Select(policy, candidates, input.now_ms, input.frame_bytes);
    };
    if (!input.enabled || candidates.size() > Scheduler::MaxCandidates) {
        result.selected = select();
        return result;
    }

    // Do not let an outstanding intent probe exclude the only route that
    // might work. Use the actual scheduler's state gates (different for
    // adaptive and failover), not simply the number of attached sockets.
    if (std::any_of(candidates.begin(), candidates.end(), [&](const auto& candidate) {
            return Scheduler::IsCandidateEligible(policy, candidate) && !candidate.intent_probe_timed_out;
        })) {
        for (auto& candidate : candidates) {
            if (candidate.intent_probe_timed_out) candidate.eligible = false;
        }
    }

    const auto intent = input.intent == TcpIntent::Unknown && input.new_payload &&
        input.frame_bytes != 0 && input.frame_bytes <= 4096 ? TcpIntent::Latency : input.intent;
    if (intent == TcpIntent::Unknown) {
        result.selected = select();
        return result;
    }

    std::array<bool, Scheduler::MaxCandidates> eligible{};
    for (std::size_t i = 0; i < candidates.size(); ++i) {
        eligible[i] = Scheduler::IsCandidateEligible(policy, candidates[i]);
    }
    const auto restrict_to = [&](std::string_view route, std::uint16_t excluded = 0) {
        for (std::size_t i = 0; i < candidates.size(); ++i) {
            auto& c = candidates[i];
            c.eligible = eligible[i] && c.path_id == route && (excluded == 0 || c.id != excluded);
        }
    };
    const auto failover = policy == Scheduler::Policy::Failover;

    if (intent == TcpIntent::Latency) {
        struct Route {
            std::string_view id;
            std::uint64_t rtt_ms;
        };
        std::array<Route, Scheduler::MaxCandidates> routes{};
        std::size_t count = 0;
        for (std::size_t i = 0; i < candidates.size(); ++i) {
            if (!eligible[i]) continue;
            const auto& c = candidates[i];
            const auto rtt = c.intent_probe_rtt_ms ? c.intent_probe_rtt_ms :
                c.min_rtt_ms.value_or(c.rtt_ms.value_or(500));
            // An unnamed carrier gives no route identity. Group all unnamed
            // candidates together rather than inventing separate path roles.
            const auto end = routes.begin() + count;
            const auto it = std::find_if(routes.begin(), end, [&](const auto& route) {
                return route.id == c.path_id;
            });
            if (it == end) routes[count++] = {c.path_id, rtt};
            else it->rtt_ms = std::min(it->rtt_ms, rtt);
        }
        std::sort(routes.begin(), routes.begin() + count, [](const auto& a, const auto& b) {
            return a.rtt_ms != b.rtt_ms ? a.rtt_ms < b.rtt_ms : a.id < b.id;
        });
        if (count == 0) {
            result.selected = select();
            return result;
        }
        restrict_to(routes[0].id);
        result.selected = select();
        const bool out_of_credit = result.selected.status == Status::Backpressure;
        for (std::size_t i = 1; i < count; ++i) {
            // A failover pick that still has an eligible route waits for
            // credit. Only adaptive routing spills into another RTT group.
            if (result.selected.status == Status::Selected || result.selected.status == Status::InvalidInput ||
                (failover && result.selected.status == Status::Backpressure)) break;
            result.fallback = true;
            restrict_to(routes[i].id);
            result.selected = select();
        }
        result.credit_fallback = result.fallback && out_of_credit && result.selected.status == Status::Selected;
        return result;
    }

    // These explicit IDs provide the legacy bulk role and warm standby.
    // A count of sockets (including retiring sockets) is not a route
    // topology: e.g. two carriers labeled wanA and one wanB are two
    // ordinary routes and must not depend on the presence of path2/path3.
    constexpr std::string_view primary{"path3"}, alternate{"path2"};
    const auto measured_rate = [](const auto& c) {
        if (c.capacity_known && c.throughput_bytes_per_second) return *c.throughput_bytes_per_second;
        return c.delivery_rate_bytes_per_second.value_or(c.throughput_bytes_per_second.value_or(0));
    };
    std::size_t primary_count = 0, alternate_count = 0;
    std::uint16_t alternate_latency_reserve = 0;
    std::uint64_t primary_rate = 0, alternate_rate = 0, primary_sent_bytes = 0;
    bool saturated = true;
    for (std::size_t i = 0; i < candidates.size(); ++i) {
        if (!eligible[i]) continue; // credit is deliberately not an eligibility gate
        const auto& c = candidates[i];
        if (c.path_id == primary) {
            ++primary_count;
            primary_rate = std::max(primary_rate, measured_rate(c));
            primary_sent_bytes = std::max(primary_sent_bytes, c.sent_payload_bytes);
            saturated = saturated && c.unacked_bytes != 0 && c.min_rtt_ms && c.rtt_ms &&
                *c.rtt_ms / 3 >= *c.min_rtt_ms;
        } else if (c.path_id == alternate) {
            ++alternate_count;
            alternate_rate = std::max(alternate_rate, measured_rate(c));
            // Keep a carrier for interactive traffic without accidentally
            // reserving failover's current preferred carrier inside its role.
            if (!failover || !c.preferred) {
                alternate_latency_reserve = std::max(alternate_latency_reserve, c.id);
            }
        }
    }
    if (alternate_count < 2) alternate_latency_reserve = 0;
    if (primary_count == 0 || alternate_count == 0) pressure_since_ms = 0;

    // With neither bulk role eligible, respect the base state/credit policy.
    // This also handles custom names and the last eligible path1 carrier.
    // Never take this branch merely because a bulk carrier is out of credit.
    if (primary_count == 0 && alternate_count == 0) {
        result.selected = select();
        return result;
    }

    constexpr std::uint64_t min_mature_rate = 256 * 1024;
    constexpr auto probe_interval = MuxIntentPathProbe::IntervalMs;
    const auto now = input.now_ms;
    const bool first_demotion = reprobe_after_ms == 0;
    const bool probe_complete = first_demotion ||
        (now >= reprobe_after_ms && now - reprobe_after_ms >= probe_interval);
    const bool rate_collapsed = primary_rate >= min_mature_rate && alternate_rate / 2 > primary_rate;
    const bool pressured = primary_count != 0 && alternate_count != 0 &&
        primary_sent_bytes >= (4u << 20) && probe_complete &&
        (saturated || (first_demotion && rate_collapsed));
    if (!pressured) {
        pressure_since_ms = 0;
    } else if (!first_demotion || (pressure_since_ms != 0 && now - pressure_since_ms >= probe_interval)) {
        reprobe_after_ms = now + input.hold_ms;
        pressure_since_ms = 0;
        result.hold = saturated ? MuxBandwidthHold::Queue : MuxBandwidthHold::Rate;
    } else if (pressure_since_ms == 0) {
        pressure_since_ms = now;
    }

    if (primary_count == 0 || (alternate_count != 0 && now < reprobe_after_ms)) {
        restrict_to(alternate, alternate_latency_reserve);
        result.selected = select();
        return result;
    }

    if (alternate_count != 0 && !probe_complete) {
        for (std::size_t i = 0; i < candidates.size(); ++i) {
            auto& c = candidates[i];
            if (!eligible[i] || c.path_id != primary) continue;
            const auto room = input.trial_window_bytes - std::min(input.trial_window_bytes, c.unacked_bytes);
            c.send_credit_bytes = std::min(c.send_credit_bytes.value_or(0), room);
        }
    }
    restrict_to(primary);
    result.selected = select();
    const bool preferred_warming = primary_rate < min_mature_rate && probe_complete;
    if (!failover && !preferred_warming && alternate_count != 0 &&
        result.selected.status == Status::Backpressure) {
        result.fallback = true;
        restrict_to(alternate, alternate_latency_reserve);
        result.selected = select();
        result.credit_fallback = result.selected.status == Status::Selected;
    }
    return result;
}

} // namespace ppp::app::mux
