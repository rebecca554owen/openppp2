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
#include <ppp/app/mux/MuxFecCodec.h>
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
                // No terminal FIN is posted here, so nothing needs draining.
                mux.release_connection(cid, it->second.get(), false);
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

    static std::size_t AckReleaseWaitCount(vmux_net& mux) {
        return RunOnStrand(mux, [&]() { return mux.ack_retire_after_report_.size(); });
    }

    static void SetFlowContextCap(vmux_net& mux, std::size_t cap) {
        RunOnStrandVoid(mux, [&]() { mux.flow_context_cap_ = cap; });
    }

    static std::size_t FlowContextCount(vmux_net& mux) {
        return RunOnStrand(mux, [&]() { return mux.flows_.size(); });
    }

    static bool EnqueueTxPush(vmux_net& mux, std::uint32_t connection_id,
        std::uint32_t dsn, int payload_len) {
        return RunOnStrand(mux, [&]() {
            const int frame_len = static_cast<int>(sizeof(vmux_net::vmux_hdr)) + payload_len;
            auto buf = mux.make_byte_array(frame_len);
            if (!buf) {
                throw std::runtime_error("tx frame alloc failed");
            }
            std::memset(buf.get(), 't', static_cast<std::size_t>(frame_len));
            auto* h = reinterpret_cast<vmux_net::vmux_hdr*>(buf.get());
            h->cmd = static_cast<std::uint8_t>(vmux_net::cmd_push);
            h->connection_id = htonl(connection_id);
            h->seq = htonl(dsn);
            return mux.enqueue_flow_tx(connection_id, vmux_net::tx_packet{ buf, frame_len, nullptr });
        });
    }

    static std::size_t DrainTxFlows(vmux_net& mux, std::size_t max_pops = 100000) {
        return RunOnStrand(mux, [&]() {
            std::size_t popped = 0;
            for (std::size_t i = 0; i < max_pops; ++i) {
                vmux_net::tx_packet packet;
                if (!mux.drr_pop_next(packet)) {
                    break;
                }
                ++popped;
            }
            return popped;
        });
    }

    static std::size_t TxFlowContextCount(vmux_net& mux) {
        return RunOnStrand(mux, [&]() { return mux.tx_flows_.size(); });
    }

    static std::size_t TxDataFrameCount(vmux_net& mux) {
        return RunOnStrand(mux, [&]() { return mux.tx_data_frames_; });
    }

    static void EnableFec(vmux_net& mux) {
        RunOnStrandVoid(mux, [&]() { mux.fec_on_ = true; mux.reliability_on_ = true; });
    }

    static int PushFrameLength(int payload_len) {
        return static_cast<int>(sizeof(vmux_net::vmux_hdr)) + payload_len;
    }

    static std::shared_ptr<Byte> MakePushFrame(vmux_net& mux, std::uint32_t cid,
        std::uint32_t dsn, int payload_len) {
        return RunOnStrand(mux, [&]() {
            const int frame_len = static_cast<int>(sizeof(vmux_net::vmux_hdr)) + payload_len;
            auto frame = mux.make_byte_array(frame_len);
            if (!frame) {
                throw std::runtime_error("fec frame alloc failed");
            }
            std::memset(frame.get(), 0, static_cast<std::size_t>(frame_len));
            auto* h = reinterpret_cast<vmux_net::vmux_hdr*>(frame.get());
            h->cmd = static_cast<std::uint8_t>(vmux_net::cmd_push);
            h->connection_id = htonl(cid);
            h->seq = htonl(dsn);
            return frame;
        });
    }

    static void FecNoteFrame(vmux_net& mux, std::uint32_t cid, std::uint32_t dsn,
        const std::shared_ptr<Byte>& frame, int frame_len, std::uint64_t now) {
        RunOnStrandVoid(mux, [&]() {
            const vmux_net::vmux_linklayer_ptr link{};
            mux.fec_note_received(link, cid, dsn, frame, frame_len, now);
        });
    }

    static void FecInputPayload(vmux_net& mux, const std::vector<std::uint8_t>& payload,
        std::uint64_t now) {
        RunOnStrandVoid(mux, [&]() {
            const vmux_net::vmux_linklayer_ptr link{};
            auto buf = mux.make_byte_array(static_cast<int>(payload.size()));
            if (!buf) {
                throw std::runtime_error("fec payload alloc failed");
            }
            std::memcpy(buf.get(), payload.data(), payload.size());
            mux.packet_input_fec(link, buf.get(), static_cast<int>(payload.size()), now);
        });
    }

    // Seeds one live ACK space with a single already-reported DSN.
    //
    // Upstream MuxAckTracker (observation_ / reported_at_) has no per-tracker
    // pending or released flag: "pending" lives in ack_pending_cids_
    // (vmux_net.cpp note_ack_pending() emplaces the space on every accepted
    // frame, and maybe_send_ack() erases it once the ACK encodes it), and a
    // released flow's tracker is dropped at release time
    // (vmux_net.cpp release_flow_reliability_state(): flush the final ACK,
    // then ack_trackers_.erase(connection_id)).  Seeding the map directly
    // therefore means: one live space holding DSN 1, with MarkReported() so
    // the receipt is not pending.
    static void SeedLiveTracker(vmux_net& mux, std::uint32_t cid) {
        RunOnStrandVoid(mux, [&]() {
            auto& tracker = mux.ack_trackers_[cid];
            tracker.Add(1, static_cast<std::size_t>(PPP_MUX_ACK_MAX_RANGES));
            tracker.MarkReported();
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

// Reaching the cap must keep the DoS bound while the spaces are live, and a
// released flow must not keep holding a slot: upstream drops the tracker at
// release time (vmux_net.cpp release_flow_reliability_state(): flush the
// final ACK, then ack_trackers_.erase(connection_id)), so the slot it held is
// available to the next space.  The fork's released-flag + eviction on
// admission does not exist in the upstream observation_/reported_at_ model;
// the equivalent guarantee is "a released space is no longer in the map".
void TestCapBoundAndReleasedSpaceFreed() {
    ScopedMux mux;
    vmux_net_test_access::ConfigureFlowV2(*mux);

    const auto cap = static_cast<std::uint32_t>(PPP_MUX_FLOW_MAX_CONTEXTS);

    // All live: the new space must still be refused.
    for (std::uint32_t cid = 1; cid <= cap; ++cid) {
        vmux_net_test_access::SeedLiveTracker(*mux, cid);
    }
    vmux_net_test_access::NoteAckPending(*mux, cap + 1, 1, 1000);
    Require(!vmux_net_test_access::AckTrackerHas(*mux, cap + 1),
            "live trackers must not be evicted");
    Require(vmux_net_test_access::AckTrackerCount(*mux) == cap,
            "cap must stay enforced for live trackers");

    // Release one space: its tracker must be dropped, and the next space must
    // be admitted again without raising the cap.
    vmux_net_test_access::ReleaseFlow(*mux, cap, false);
    Require(!vmux_net_test_access::AckTrackerHas(*mux, cap),
            "released space must not keep its tracker");
    vmux_net_test_access::NoteAckPending(*mux, cap + 2, 1, 1001);
    Require(vmux_net_test_access::AckTrackerHas(*mux, cap + 2),
            "space was refused although a released slot was free");
    Require(vmux_net_test_access::AckTrackerCount(*mux) == cap,
            "released slot must be reused within the cap");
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

// Frames refused by flow admission (zero cid, unknown cid, flow context cap)
// must not create ACK trackers either. Before the fix note_ack_pending ran in
// note_inbound_reliability_frame before packet_input_flow validated the frame,
// so every rejected frame leaked one pending tracker.
void TestRejectedFlowFramesDoNotLeakTrackers() {
    {
        ScopedMux mux;
        vmux_net_test_access::ConfigureFlowV2(*mux);
        const char payload[] = "x";

        // cid 0 is always rejected by AdmitFlowContext (RejectZero).
        Require(vmux_net_test_access::ReceiveFlowFrame(*mux, 0, 1, payload, 1, 1000),
                "zero-cid flow frame must be consumed (rejected)");
        Require(vmux_net_test_access::AckTrackerCount(*mux) == 0,
                "zero-cid rejected frame leaked an ACK tracker");
    }
    {
        ScopedMux mux;
        vmux_net_test_access::ConfigureFlowV2(*mux);
        const char payload[] = "x";

        // Unknown cid: no socket, so admission rejects without a context.
        Require(vmux_net_test_access::ReceiveFlowFrame(*mux, 77, 1, payload, 1, 1000),
                "unknown-cid flow frame must be consumed (rejected)");
        Require(vmux_net_test_access::AckTrackerCount(*mux) == 0,
                "unknown-cid rejected frame leaked an ACK tracker");

        // A full flow-context cap rejects every further new cid.
        vmux_net_test_access::SetFlowContextCap(*mux, 1);
        vmux_net_test_access::InstallQueueOnlySkt(mux, 1);
        Require(vmux_net_test_access::ReceiveFlowFrame(*mux, 1, 1, payload, 1, 2000),
                "first flow must be accepted");
        Require(vmux_net_test_access::FlowContextCount(*mux) == 1,
                "flow context must be created for cid 1");

        const std::size_t before = vmux_net_test_access::AckTrackerCount(*mux);
        constexpr std::uint32_t churn = 512;
        for (std::uint32_t cid = 2; cid < 2 + churn; ++cid) {
            vmux_net_test_access::InstallQueueOnlySkt(mux, cid);
            Require(vmux_net_test_access::ReceiveFlowFrame(*mux, cid, 1, payload, 1, 3000 + cid),
                    "capped flow frame must be consumed (rejected)");
        }
        Require(vmux_net_test_access::FlowContextCount(*mux) == 1,
                "flow context cap must remain enforced");
        Require(vmux_net_test_access::AckTrackerCount(*mux) == before,
                "flow-cap rejected frames leaked ACK trackers");
    }
}

// reack_delivered() indexes ack_trackers_ directly. It used to bypass the
// 4096-space admission bound: with every tracker live, a closed-flow
// retransmission still grew the map past the cap. It must go through the same
// admission/reclaim path as note_ack_pending().
void TestReackDeliveredRespectsTrackerCap() {
    ScopedMux mux;
    vmux_net_test_access::ConfigureFlowV2(*mux);

    const auto cap = static_cast<std::uint32_t>(PPP_MUX_FLOW_MAX_CONTEXTS);
    for (std::uint32_t cid = 1; cid <= cap; ++cid) {
        vmux_net_test_access::SeedLiveTracker(*mux, cid);
    }
    Require(vmux_net_test_access::AckTrackerCount(*mux) == cap, "seed must fill the cap");

    // Block the control queue so a forced re-ack cannot be flushed and its
    // tracker stays in the map; this is the state in which the old direct
    // operator[] grew the cap past 4096.
    vmux_net_test_access::FillCtrlQueueWithCritical(*mux);
    vmux_net_test_access::ReackDelivered(*mux, cap + 1, 1, 1000);
    Require(vmux_net_test_access::AckTrackerCount(*mux) == cap,
            "reack_delivered bypassed the tracker cap");
    Require(!vmux_net_test_access::AckTrackerHas(*mux, cap + 1),
            "reack_delivered created a tracker beyond the cap");
    vmux_net_test_access::ClearCtrlQueue(*mux);

    // A released space frees its slot for the same re-ack path: upstream
    // drops the tracker at release time, so the re-ack is admitted again
    // without the map growing past the cap.
    vmux_net_test_access::ReleaseFlow(*mux, cap, false);
    vmux_net_test_access::ReackDelivered(*mux, cap + 2, 1, 2000);
    Require(!vmux_net_test_access::AckTrackerHas(*mux, cap),
            "released space must not keep its tracker");
    Require(vmux_net_test_access::AckTrackerCount(*mux) <= cap,
            "reack_delivered grew the tracker map past the cap");
}

// Completed TX flows used to keep an empty flow_tx_context in tx_flows_ for
// the whole session (thousands after churn). The context must disappear after
// the last queued frame is popped.
void TestEmptyTxFlowContextsAreErased() {
    ScopedMux mux;
    vmux_net_test_access::ConfigureFlowV2(*mux);

    constexpr std::uint32_t flows = 8;
    for (std::uint32_t cid = 1; cid <= flows; ++cid) {
        Require(vmux_net_test_access::EnqueueTxPush(*mux, cid, 1, 16),
                "tx push enqueue failed");
    }
    Require(vmux_net_test_access::TxFlowContextCount(*mux) == flows,
            "expected one TX context per flow");

    Require(vmux_net_test_access::DrainTxFlows(*mux) == flows,
            "drain did not pop one frame per flow");
    Require(vmux_net_test_access::TxDataFrameCount(*mux) == 0,
            "TX data frame count did not return to zero");
    Require(vmux_net_test_access::TxFlowContextCount(*mux) == 0,
            "empty TX flow contexts leaked after draining");
}

// A frame recovered from FEC parity for a flow that is gone (or unknown) is
// stale and dropped by deliver_recovered_frames(). It must not create an ACK
// tracker either: before the fix fec_try_recover_groups() called
// note_ack_pending() before the stale check, so every parity that recovered a
// frame of a finished flow leaked a pending tracker.
void TestRecoveredFrameForGoneFlowDoesNotLeakTracker() {
    ScopedMux mux;
    vmux_net_test_access::ConfigureFlowV2(*mux);
    vmux_net_test_access::EnableFec(*mux);

    constexpr std::uint32_t present_cid = 42;
    constexpr std::uint32_t gone_cid = 43;
    constexpr int payload_len = 8;
    const int frame_len = vmux_net_test_access::PushFrameLength(payload_len);
    auto present = vmux_net_test_access::MakePushFrame(*mux, present_cid, 1, payload_len);
    auto gone = vmux_net_test_access::MakePushFrame(*mux, gone_cid, 1, payload_len);

    ppp::app::mux::MuxFecEncoder encoder;
    encoder.Reset(0);
    encoder.Add(present_cid, 1, present.get(), frame_len);
    encoder.Add(gone_cid, 1, gone.get(), frame_len);
    std::vector<std::uint8_t> parity(encoder.MaxPayloadSize());
    const int parity_len = encoder.Build(parity.data(), static_cast<int>(parity.size()));
    Require(parity_len > 0, "FEC encoder failed to build a 2-entry group");
    parity.resize(static_cast<std::size_t>(parity_len));

    // Only the present flow frame was cached; the parity carries the missing
    // frame of gone_cid, so recovery produces it and then rejects it as stale.
    vmux_net_test_access::FecNoteFrame(*mux, present_cid, 1, present, frame_len, 1000);
    vmux_net_test_access::FecInputPayload(*mux, parity, 1000);

    Require(!vmux_net_test_access::AckTrackerHas(*mux, gone_cid),
            "recovered frame for a gone flow leaked an ACK tracker");
    Require(vmux_net_test_access::AckTrackerCount(*mux) == 0,
            "stale FEC recovery must not create any ACK tracker");
}

// The wait list for released flow spaces whose final ACK could not be queued
// is bounded by PPP_MUX_ACK_RELEASE_WAIT_MAX: a flow whose final ACK keeps
// missing a saturated control queue must not grow ack_retire_after_report_ (or
// the trackers held for it) without bound.  Overflow evicts an older wait
// entry and drops its tracker; once the queue drains the remaining wait
// entries get their final ACK and their trackers are reclaimed.
void TestReleaseAckWaitListIsBounded() {
    ScopedMux mux;
    vmux_net_test_access::ConfigureFlowV2(*mux);

    const auto limit = static_cast<std::uint32_t>(PPP_MUX_ACK_RELEASE_WAIT_MAX);
    constexpr std::uint32_t extra = 4;

    vmux_net_test_access::FillCtrlQueueWithCritical(*mux);
    for (std::uint32_t cid = 1; cid <= limit + extra; ++cid) {
        vmux_net_test_access::NoteAckPending(*mux, cid, 1, 1000 + cid);
        vmux_net_test_access::ReleaseFlow(*mux, cid, true);
    }

    Require(vmux_net_test_access::AckReleaseWaitCount(*mux) <= limit,
            "released-space wait list grew past PPP_MUX_ACK_RELEASE_WAIT_MAX");
    Require(vmux_net_test_access::AckTrackerCount(*mux) <= limit,
            "evicted wait entries kept their ACK trackers");
    const auto wait = vmux_net_test_access::AckReleaseWaitCount(*mux);
    const auto trackers = vmux_net_test_access::AckTrackerCount(*mux);
    Require(wait == trackers,
            "every surviving wait entry must still own its tracker");

    // The overflowed entries are dropped from both the wait list and the map,
    // so the total addmitted releases cannot exceed the bound.
    Require(limit + extra - trackers == extra,
            "overflow releases must be evicted, not kept in the tracker map");
    std::size_t survivors = 0;
    for (std::uint32_t cid = 1; cid <= limit + extra; ++cid) {
        if (vmux_net_test_access::AckTrackerHas(*mux, cid)) {
            ++survivors;
        }
    }
    Require(survivors == trackers,
            "a tracker exists for a flow that is not in the wait list");

    // Drain the control queue: the retried final ACKs go out and reclaim the
    // trackers they were kept for.
    vmux_net_test_access::ClearCtrlQueue(*mux);
    std::uint64_t now = 5000;
    for (int i = 0; i < 16 && vmux_net_test_access::AckReleaseWaitCount(*mux) != 0; ++i) {
        vmux_net_test_access::ForceAck(*mux, now);
        now += 10;
    }
    Require(vmux_net_test_access::AckReleaseWaitCount(*mux) == 0,
            "wait list did not empty after the final ACKs were sent");
    Require(vmux_net_test_access::AckTrackerCount(*mux) == 0,
            "released trackers survived their final ACK");
}

} // namespace

int main() {
    try {
        TestClosedFlowReacksDoNotFillTheTrackerCap();
        TestReleaseAckRetryReclaimsTracker();
        TestCapBoundAndReleasedSpaceFreed();
        TestDroppedClosedFlowFramesDoNotLeakTrackers();
        TestRejectedFlowFramesDoNotLeakTrackers();
        TestReackDeliveredRespectsTrackerCap();
        TestEmptyTxFlowContextsAreErased();
        TestRecoveredFrameForGoneFlowDoesNotLeakTracker();
        TestReleaseAckWaitListIsBounded();
        std::cout << "vmux_ack_tracker_cap_reclaim_test: ok" << std::endl;
        return 0;
    }
    catch (const std::exception& ex) {
        std::cerr << "vmux_ack_tracker_cap_reclaim_test failed: " << ex.what() << std::endl;
        return 1;
    }
}
