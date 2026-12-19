// Regression coverage for the session-wide mux stall caused by released ACK
// trackers filling the per-session sequence-space cap:
//   - retransmissions for a flow whose context is gone used to leak one
//     tracker each in the map, so after PPP_MUX_FLOW_MAX_CONTEXTS of them the
//     cap in note_ack_pending() refused every new flow's space and their
//     frames were never acknowledged (the peer burns its retransmit budget
//     and the transfer hangs);
//   - a flow released while its final ACK could not be queued (control queue
//     full) left a pending tracker that was never erased after the retry;
//   - reaching the cap must still admit a new space when a released tracker
//     can be reclaimed, while keeping the DoS bound when all trackers are live.

#include <ppp/stdafx.h>
#include <ppp/app/mux/vmux_net.h>
#include <ppp/app/mux/vmux_skt.h>
#include <ppp/app/mux/MuxAckTracker.h>
#include <ppp/configurations/AppConfiguration.h>

#include <cstring>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace vmux {

struct vmux_net_test_access {
    template <typename Handler>
    static auto RunOnStrand(vmux_net& mux, Handler&& handler) -> decltype(handler()) {
        using Result = decltype(handler());
        if (mux.is_strand_thread()) {
            return handler();
        }
        if (!mux.context_ || !mux.strand_) {
            throw std::runtime_error("mux executor unavailable");
        }

        std::optional<Result> result;
        std::exception_ptr error;
        boost::asio::post(*mux.strand_, [&]() {
            try {
                result.emplace(handler());
            }
            catch (...) {
                error = std::current_exception();
            }
        });
        mux.context_->restart();
        while (!result && !error) {
            if (mux.context_->run_one() == 0) {
                throw std::runtime_error("mux strand handler did not run");
            }
        }
        if (error) {
            std::rethrow_exception(error);
        }
        return std::move(*result);
    }

    template <typename Handler>
    static void RunOnStrandVoid(vmux_net& mux, Handler&& handler) {
        RunOnStrand(mux, [&]() {
            handler();
            return true;
        });
    }

    static void ConfigureFlowV2(vmux_net& mux) {
        RunOnStrandVoid(mux, [&]() {
            mux.ordering_mode_ = vmux_net::ordering_flow_v2;
            mux.reliability_on_ = true;
            mux.flow_reorder_cap_bytes_ = 64 * 1024;
            mux.flow_reorder_timeout_ = 1000;
            mux.session_reorder_cap_bytes_ = 0;
            mux.session_reorder_bytes_ = 0;
            mux.max_open_flows_ = 0;
            mux.tx_ctrl_budget_frames_ = 32;
            mux.base_.established_ = true;
            mux.base_.disposed_.store(false, std::memory_order_release);
        });
    }

    static std::shared_ptr<vmux_skt> InstallQueueOnlySkt(
        const std::shared_ptr<vmux_net>& mux,
        std::uint32_t connection_id) {
        return RunOnStrand(*mux, [&]() {
            auto skt = ppp::make_shared_object<vmux_skt>(mux, connection_id);
            if (!skt) {
                throw std::runtime_error("skt alloc failed");
            }
            skt->status_.connected_ = true;
            skt->status_.disposed_ = false;
            skt->status_.fin_ = false;
            skt->status_.sending_.store(1, std::memory_order_relaxed);
            mux->skts_[connection_id] = skt;
            return skt;
        });
    }

    // Mirrors the carrier forwarding loop: reliability accounting runs before
    // the flow-v2 input path and uses the same header bytes.
    static bool ReceiveFlowFrame(
        vmux_net& mux,
        std::uint32_t connection_id,
        std::uint32_t dsn,
        const void* payload,
        int payload_len,
        std::uint64_t now) {
        return RunOnStrand(mux, [&]() {
            const vmux_net::vmux_linklayer_ptr link{};
            const int frame_len = static_cast<int>(sizeof(vmux_net::vmux_hdr)) + payload_len;
            auto frame = mux.make_byte_array(frame_len);
            if (!frame) {
                throw std::runtime_error("frame alloc failed");
            }
            std::memset(frame.get(), 0, static_cast<std::size_t>(frame_len));
            auto* h = reinterpret_cast<vmux_net::vmux_hdr*>(frame.get());
            h->seq = htonl(dsn);
            h->cmd = static_cast<std::uint8_t>(vmux_net::cmd_push);
            h->connection_id = htonl(connection_id);
            if (payload_len > 0 && payload != nullptr) {
                std::memcpy(h + 1, payload, static_cast<std::size_t>(payload_len));
            }
            mux.note_inbound_reliability_frame(link, frame, h, frame_len, now);
            return mux.packet_input_flow(link, h, frame_len, now);
        });
    }

    static void ReackDelivered(vmux_net& mux, std::uint32_t cid, std::uint32_t seq, std::uint64_t now) {
        RunOnStrandVoid(mux, [&]() { mux.reack_delivered(cid, seq, now); });
    }

    static void NoteAckPending(vmux_net& mux, std::uint32_t cid, std::uint32_t seq, std::uint64_t now) {
        RunOnStrandVoid(mux, [&]() { mux.note_ack_pending(cid, seq, now); });
    }

    static void ReleaseFlow(vmux_net& mux, std::uint32_t cid, bool keep_frames) {
        RunOnStrandVoid(mux, [&]() { mux.release_flow_reliability_state(cid, keep_frames); });
    }

    static void ReleaseConnection(vmux_net& mux, std::uint32_t cid) {
        RunOnStrandVoid(mux, [&]() {
            auto it = mux.skts_.find(cid);
            if (it != mux.skts_.end() && it->second) {
                mux.release_connection(cid, it->second.get());
            }
        });
    }

    static void ForceAck(vmux_net& mux, std::uint64_t now) {
        RunOnStrandVoid(mux, [&]() { mux.maybe_send_ack(now, true); });
    }

    static std::size_t AckTrackerCount(vmux_net& mux) {
        return RunOnStrand(mux, [&]() { return mux.ack_trackers_.size(); });
    }

    static bool AckTrackerHas(vmux_net& mux, std::uint32_t cid) {
        return RunOnStrand(mux, [&]() {
            return mux.ack_trackers_.find(cid) != mux.ack_trackers_.end();
        });
    }

    static void SeedTracker(vmux_net& mux, std::uint32_t cid, bool released, bool pending) {
        RunOnStrandVoid(mux, [&]() {
            auto& tracker = mux.ack_trackers_[cid];
            tracker.Add(1, static_cast<std::size_t>(PPP_MUX_ACK_MAX_RANGES));
            tracker.MarkPending();
            if (!pending) {
                tracker.ClearPending();
            }
            if (released) {
                tracker.MarkReleased();
            }
        });
    }

    // Fill the high-priority control queue with frames the drop policy may
    // not evict, so post_internal() for the next ACK fails as it does when a
    // control backlog is saturated by critical frames.
    static void FillCtrlQueueWithCritical(vmux_net& mux) {
        RunOnStrandVoid(mux, [&]() {
            constexpr int frame_len = static_cast<int>(sizeof(vmux_net::vmux_hdr));
            for (int i = 0; i < PPP_MUX_TX_CTRL_MAX_FRAMES; ++i) {
                auto buf = mux.make_byte_array(frame_len);
                if (!buf) {
                    throw std::runtime_error("ctrl frame alloc failed");
                }
                std::memset(buf.get(), 0, static_cast<std::size_t>(frame_len));
                auto* h = reinterpret_cast<vmux_net::vmux_hdr*>(buf.get());
                h->cmd = static_cast<std::uint8_t>(vmux_net::cmd_fin);
                mux.tx_ctrl_queue_.emplace_back(vmux_net::tx_packet{ buf, frame_len, nullptr });
            }
        });
    }

    static void ClearCtrlQueue(vmux_net& mux) {
        RunOnStrandVoid(mux, [&]() { mux.tx_ctrl_queue_.clear(); });
    }

    static bool AckFrameContainsCid(vmux_net& mux, std::uint32_t cid) {
        return RunOnStrand(mux, [&]() {
            for (const auto& packet : mux.tx_ctrl_queue_) {
                if (!packet.buffer || packet.length < static_cast<int>(sizeof(vmux_net::vmux_hdr))) {
                    continue;
                }
                const auto* h = reinterpret_cast<const vmux_net::vmux_hdr*>(packet.buffer.get());
                if (h->cmd != vmux_net::cmd_ack) {
                    continue;
                }
                const std::uint8_t* payload =
                    reinterpret_cast<const std::uint8_t*>(packet.buffer.get()) + sizeof(vmux_net::vmux_hdr);
                const std::size_t payload_len =
                    static_cast<std::size_t>(packet.length - static_cast<int>(sizeof(vmux_net::vmux_hdr)));
                std::vector<ppp::app::mux::MuxAckBlock> blocks;
                if (!ppp::app::mux::DecodeMuxAckFrame(
                        payload, payload_len,
                        static_cast<std::size_t>(PPP_MUX_ACK_MAX_BLOCKS),
                        static_cast<std::size_t>(PPP_MUX_ACK_MAX_RANGES),
                        blocks)) {
                    continue;
                }
                for (const auto& block : blocks) {
                    if (block.connection_id == cid) {
                        return true;
                    }
                }
            }
            return false;
        });
    }

    static void CloseAndDrain(const std::shared_ptr<vmux_net>& mux) noexcept {
        if (!mux) {
            return;
        }
        const auto& context = mux->get_context();
        if (!context) {
            return;
        }
        context->restart();
        mux->close_exec();
        for (int i = 0; i < 64; ++i) {
            const std::size_t n = context->poll();
            context->restart();
            if (n == 0) {
                break;
            }
        }
    }
};

} // namespace vmux

namespace {

using vmux::vmux_net_test_access;

void Require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class ScopedMux {
public:
    ScopedMux() {
        auto context = std::make_shared<boost::asio::io_context>();
        auto strand = std::make_shared<ppp::threading::Executors::Strand>(context->get_executor());
        mux_ = ppp::make_shared_object<vmux::vmux_net>(
            context, strand, 1, true, false, vmux::vmux_net::mux_mode_balance);
        Require(static_cast<bool>(mux_), "vmux allocation failed");
        auto cfg = ppp::make_shared_object<ppp::configurations::AppConfiguration>();
        Require(static_cast<bool>(cfg), "cfg allocation failed");
        cfg->mux.congestions = 0;
        mux_->AppConfiguration = cfg;
    }

    ~ScopedMux() {
        vmux_net_test_access::CloseAndDrain(mux_);
    }

    vmux::vmux_net* operator->() const noexcept { return mux_.get(); }
    vmux::vmux_net& operator*() const noexcept { return *mux_; }
    operator const std::shared_ptr<vmux::vmux_net>&() const noexcept { return mux_; }

private:
    std::shared_ptr<vmux::vmux_net> mux_;
};

// Reproduces the field stall: more closed-flow retransmissions than the
// tracker cap used to leave the map permanently full, after which a brand new
// flow's frames were never acknowledged.
void TestClosedFlowReacksDoNotFillTheTrackerCap() {
    ScopedMux mux;
    vmux_net_test_access::ConfigureFlowV2(*mux);

    constexpr std::uint32_t closed_flows = static_cast<std::uint32_t>(PPP_MUX_FLOW_MAX_CONTEXTS);
    for (std::uint32_t cid = 1; cid <= closed_flows; ++cid) {
        vmux_net_test_access::ReackDelivered(*mux, cid, 1, 1000 + cid);
    }

    Require(vmux_net_test_access::AckTrackerCount(*mux) < 16,
            "released closed-flow trackers accumulated in the map");

    constexpr std::uint32_t new_cid = 5000;
    vmux_net_test_access::InstallQueueOnlySkt(mux, new_cid);
    const char payload[] = "x";
    Require(vmux_net_test_access::ReceiveFlowFrame(*mux, new_cid, 1, payload, 1, 9000),
            "new flow frame must be accepted");
    Require(vmux_net_test_access::AckTrackerHas(*mux, new_cid),
            "new flow space was refused by the tracker cap");

    vmux_net_test_access::ForceAck(*mux, 10000);
    Require(vmux_net_test_access::AckFrameContainsCid(*mux, new_cid),
            "new flow was not acknowledged");
}

// A release-time ACK that could not be queued must be retried and the tracker
// reclaimed once it finally goes out.
void TestReleaseAckRetryReclaimsTracker() {
    ScopedMux mux;
    vmux_net_test_access::ConfigureFlowV2(*mux);

    constexpr std::uint32_t cid = 7;
    vmux_net_test_access::NoteAckPending(*mux, cid, 1, 1000);
    Require(vmux_net_test_access::AckTrackerHas(*mux, cid), "tracker must exist");

    vmux_net_test_access::FillCtrlQueueWithCritical(*mux);
    vmux_net_test_access::ReleaseFlow(*mux, cid, true);
    vmux_net_test_access::ClearCtrlQueue(*mux);

    vmux_net_test_access::ForceAck(*mux, 2000);
    Require(vmux_net_test_access::AckFrameContainsCid(*mux, cid),
            "pending release ACK was not retried");
    Require(!vmux_net_test_access::AckTrackerHas(*mux, cid),
            "released tracker survived its final ACK");
}

// Reaching the cap must reclaim a released tracker instead of refusing the new
// space; with every tracker still live the DoS bound stays in force.
void TestCapReclaimOnlyEvictsReleasedTrackers() {
    ScopedMux mux;
    vmux_net_test_access::ConfigureFlowV2(*mux);

    const auto cap = static_cast<std::uint32_t>(PPP_MUX_FLOW_MAX_CONTEXTS);

    // All live: the new space must still be refused.
    for (std::uint32_t cid = 1; cid <= cap; ++cid) {
        vmux_net_test_access::SeedTracker(*mux, cid, /*released*/ false, /*pending*/ false);
    }
    vmux_net_test_access::NoteAckPending(*mux, cap + 1, 1, 1000);
    Require(!vmux_net_test_access::AckTrackerHas(*mux, cap + 1),
            "live trackers must not be evicted");
    Require(vmux_net_test_access::AckTrackerCount(*mux) == cap,
            "cap must stay enforced for live trackers");

    // Make one tracker released: a new space may reclaim it.
    vmux_net_test_access::SeedTracker(*mux, cap, /*released*/ true, /*pending*/ false);
    vmux_net_test_access::NoteAckPending(*mux, cap + 2, 1, 1001);
    Require(vmux_net_test_access::AckTrackerHas(*mux, cap + 2),
            "released tracker at the cap was not reclaimed");
    Require(!vmux_net_test_access::AckTrackerHas(*mux, cap),
            "the released tracker should have been reclaimed");
}

// Late frames of already-closed flows (FIN/retransmissions past the last
// delivered DSN) are dropped and refused without being acknowledged. They used
// to create an ACK tracker on arrival that was never marked released, filling
// the 4096 cap and stalling ACKs for every new flow. Dropped/refused frames
// must not consume tracker slots.
void TestDroppedClosedFlowFramesDoNotLeakTrackers() {
    ScopedMux mux;
    vmux_net_test_access::ConfigureFlowV2(*mux);
    const char payload[] = "x";
    constexpr std::uint32_t churn = static_cast<std::uint32_t>(PPP_MUX_FLOW_MAX_CONTEXTS) + 128;
    for (std::uint32_t cid = 1; cid <= churn; ++cid) {
        vmux_net_test_access::InstallQueueOnlySkt(mux, cid);
        const std::uint64_t now = 1000 + static_cast<std::uint64_t>(cid) * 4;
        Require(vmux_net_test_access::ReceiveFlowFrame(*mux, cid, 1, payload, 1, now),
                "in-order flow frame must be accepted");
        vmux_net_test_access::ReleaseConnection(*mux, cid);
        // seq 2 > last delivered DSN 1: closed-flow drop + refuse_flow path.
        Require(vmux_net_test_access::ReceiveFlowFrame(*mux, cid, 2, payload, 1, now + 2),
                "closed-flow late frame must be consumed (dropped/refused)");
        if ((cid & 63) == 0) {
            vmux_net_test_access::ClearCtrlQueue(*mux);
        }
    }
    vmux_net_test_access::ClearCtrlQueue(*mux);
    Require(vmux_net_test_access::AckTrackerCount(*mux) < 16,
            "dropped/refused frames leaked ACK trackers");

    constexpr std::uint32_t new_cid = 9001;
    vmux_net_test_access::InstallQueueOnlySkt(mux, new_cid);
    Require(vmux_net_test_access::ReceiveFlowFrame(*mux, new_cid, 1, payload, 1, 900000),
            "new flow frame must still be accepted after churn");
    Require(vmux_net_test_access::AckTrackerHas(*mux, new_cid),
            "new flow space was refused by the tracker cap after churn");
    vmux_net_test_access::ForceAck(*mux, 900100);
    Require(vmux_net_test_access::AckFrameContainsCid(*mux, new_cid),
            "new flow was not acknowledged after churn");
}

} // namespace

int main() {
    try {
        TestClosedFlowReacksDoNotFillTheTrackerCap();
        TestReleaseAckRetryReclaimsTracker();
        TestCapReclaimOnlyEvictsReleasedTrackers();
        TestDroppedClosedFlowFramesDoNotLeakTrackers();
        std::cout << "vmux_ack_tracker_cap_reclaim_test: ok" << std::endl;
        return 0;
    }
    catch (const std::exception& ex) {
        std::cerr << "vmux_ack_tracker_cap_reclaim_test failed: " << ex.what() << std::endl;
        return 1;
    }
}
