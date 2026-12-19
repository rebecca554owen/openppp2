#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

#include <ppp/app/multipath/Scheduler.h>

namespace ppp::app::mux {

// One coherent, lazily populated flight-credit view per synchronous
// candidate selection or stats snapshot. Never carry it over a frame,
// completion, eligibility change, or scheduler decision.
struct MuxAdaptiveCreditBatch final {
    const std::uint64_t now_ms;
    const std::size_t live_carriers;
    const std::uint64_t frame_bytes;

    MuxAdaptiveCreditBatch(std::uint64_t now, std::size_t live, std::uint64_t frame = 0) noexcept
        : now_ms(now), live_carriers(live), frame_bytes(frame) {}

    struct Plan final {
        struct Credit final {
            std::uint64_t credit_bytes;
            std::uint16_t id;
            bool eligible;
        };
        std::array<Credit, multipath::PathScheduler::MaxCandidates> allocations;
        std::size_t count;

        // Only populated entries are consumed. Default-initializing the
        // whole scratch array would penalize small plans.
        Plan() noexcept : count(0) {}
    };
    std::optional<Plan> plan;
};

} // namespace ppp::app::mux
