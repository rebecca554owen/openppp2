#pragma once

/**
 * @file MuxRetransmitBuffer.h
 * @brief Sender-side retransmission buffer for the vmux reliability
 *        sub-protocol (QUIC-style ACK + fast retransmit + PTO).
 * @license GPL-3.0
 *
 * Retains a shared_ptr copy of every reliably-sent frame until the peer's ACK
 * covers it, so a lost frame can be re-sent on another live carrier link with
 * its ORIGINAL sequence number (the receiver deduplicates). Keyed by
 * (connection_id, sequence); under ordering_compat the caller uses
 * connection_id 0 because the sequence space is already session-global.
 *
 * Bounded: a session-wide byte cap (Track fails when exceeded; the caller
 * degrades to fail_flow / session rebuild) and per-frame attempt accounting
 * (the caller tears down when attempts are exhausted). The caller also uses
 * bytes() / CidBytes() as a send window before frames go out (see
 * MuxTxBackpressure.h), so the Track cap is only a hard bound.
 *
 * Internally synchronized: every method takes an internal lock, so calls are
 * safe from any thread (the retransmit state is touched by the maintenance
 * strand, the ACK receive path and the TX send path). Callers must not hold
 * raw pointers across calls: use Snapshot() -- it copies the entry and
 * retains the frame bytes via shared_ptr -- instead of Find(), whose pointer
 * is invalidated by the next call on ANY thread and exists solely for
 * single-threaded tests.
 */

#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

#include <ppp/app/mux/MuxAckTracker.h>

namespace ppp::app::mux {

/** One retained outbound frame awaiting peer acknowledgment. */
struct MuxRtxEntry final {
    std::shared_ptr<std::uint8_t> buffer;         ///< Full vmux frame (header + payload).
    int                           length = 0;     ///< Frame length in bytes.
    std::uint64_t                 first_sent_tick = 0; ///< Tick of the first transmission.
    std::uint64_t                 last_sent_tick = 0;  ///< Tick of the most recent (re)transmission.
    std::uint32_t                 attempts = 0;   ///< Retransmissions already performed.
    std::uint32_t                 fast_rtx_mark = 0;   ///< largest-acked value at the last fast retransmit (dedup).
    std::uint16_t                 orig_link_id = 0;  ///< Carrier link the frame was FIRST sent on (for per-link RTT attribution).
    std::uint16_t                 last_link_id = 0;  ///< Carrier link the frame was most recently (re)sent on (for per-link PTO).
    std::list<std::uint64_t>::iterator order;     ///< Position in the insertion-ordered list (stable iterator).
};

/**
 * Point-in-time copy of one entry, safe to use after the call that produced it
 * returns: the frame bytes are retained via shared_ptr, so a concurrent
 * Ack/Erase/EraseCid on another thread cannot invalidate the data a caller is
 * still reading (the production fail_exhausted_frames crash was exactly such
 * a use-after-free of a raw Find() pointer).
 */
struct MuxRtxSnapshot final {
    std::uint32_t attempts = 0;                   ///< Retransmissions already performed.
    std::uint64_t first_sent_tick = 0;            ///< Tick of the first transmission.
    std::uint64_t last_sent_tick = 0;             ///< Tick of the most recent (re)transmission.
    std::uint16_t orig_link_id = 0;               ///< Carrier link the frame was FIRST sent on.
    std::uint16_t last_link_id = 0;               ///< Carrier link the frame was most recently (re)sent on.
    int length = 0;                               ///< Frame length in bytes.
    std::shared_ptr<std::uint8_t> buffer;         ///< Full vmux frame (header + payload).
};

class MuxRetransmitBuffer final {
public:
    /** Pack (connection_id, sequence) into one ordering key. */
    static constexpr std::uint64_t Key(std::uint32_t connection_id, std::uint32_t sequence) noexcept {
        return (static_cast<std::uint64_t>(connection_id) << 32) | sequence;
    }

    static constexpr std::uint32_t KeyCid(std::uint64_t key) noexcept {
        return static_cast<std::uint32_t>(key >> 32);
    }

    /**
     * Retain one freshly-sent frame.
     * @return false when the byte cap would be exceeded (caller degrades).
     */
    bool Track(
        std::uint32_t connection_id,
        std::uint32_t sequence,
        const std::shared_ptr<std::uint8_t>& buffer,
        int length,
        std::uint64_t now,
        std::size_t byte_cap,
        std::uint16_t link_id = 0) {
        std::lock_guard<std::mutex> scope(lock_);
        const std::uint64_t key = Key(connection_id, sequence);
        if (entries_.find(key) != entries_.end()) {
            return true; // Already tracked (defensive; sends are unique per key).
        }
        if (byte_cap > 0 && bytes_ + static_cast<std::size_t>(length) > byte_cap) {
            return false;
        }

        order_.emplace_back(key);
        MuxRtxEntry entry;
        entry.buffer = buffer;
        entry.length = length;
        entry.first_sent_tick = now;
        entry.last_sent_tick = now;
        entry.orig_link_id = link_id;
        entry.last_link_id = link_id;
        entry.order = (--order_.end());
        entries_.emplace(key, std::move(entry));
        bytes_ += static_cast<std::size_t>(length);
        cid_bytes_[connection_id] += static_cast<std::size_t>(length);
        return true;
    }

    /**
     * Release every entry of @p connection_id covered by the ACK ranges and
     * collect fast-retransmit candidates: entries whose sequence sits at least
     * @p fast_threshold below @p largest (approximating "N later frames were
     * acked above the hole", the QUIC dup-ACK rule) AND whose first_sent_tick
     * is at least @p fast_time_threshold ago (QUIC time threshold ≈ SRTT/4).
     * A candidate is reported at most once per advancing @p largest.
     * @return RTT sample in ms from the first newly-acked entry that was never
     *         retransmitted (Karn's rule); 0 when no usable sample exists.
     */
    std::uint64_t Ack(
        std::uint32_t connection_id,
        std::uint32_t largest,
        const std::vector<MuxAckRange>& ranges,
        std::uint64_t now,
        std::uint32_t fast_threshold,
        std::uint64_t fast_time_threshold,
        std::vector<std::uint64_t>& fast_candidates,
        std::uint16_t* out_link_id = nullptr) {
        std::lock_guard<std::mutex> scope(lock_);
        std::uint64_t rtt_sample = 0;
        if (nullptr != out_link_id) {
            *out_link_id = 0;
        }

        // Collect keys first: erasing while iterating the map is fine, but the
        // candidate scan below walks the whole map anyway, so do one pass.
        std::vector<std::uint64_t> acked;
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (KeyCid(it->first) != connection_id) {
                continue;
            }
            const std::uint32_t seq = static_cast<std::uint32_t>(it->first & 0xFFFFFFFFu);
            for (const MuxAckRange& range : ranges) {
                if (seq >= range.start && seq <= range.end) {
                    acked.push_back(it->first);
                    break;
                }
            }
        }

        for (std::uint64_t key : acked) {
            auto it = entries_.find(key);
            if (it == entries_.end()) {
                continue;
            }
            if (rtt_sample == 0 && it->second.attempts == 0 && now >= it->second.first_sent_tick) {
                rtt_sample = now - it->second.first_sent_tick;
                if (nullptr != out_link_id) {
                    *out_link_id = it->second.orig_link_id;
                }
            }
            bytes_ -= static_cast<std::size_t>(it->second.length);
            ReleaseCidBytes(connection_id, static_cast<std::size_t>(it->second.length));
            order_.erase(it->second.order);
            entries_.erase(it);
        }

        // Fast-retransmit candidates: unacked entries of this space with at
        // least fast_threshold acked sequences above them.
        for (auto& kv : entries_) {
            if (KeyCid(kv.first) != connection_id) {
                continue;
            }
            const std::uint32_t seq = static_cast<std::uint32_t>(kv.first & 0xFFFFFFFFu);
            if (!(largest > seq)) {
                continue;
            }
            if (static_cast<std::uint32_t>(largest - seq) < fast_threshold) {
                continue;
            }
            MuxRtxEntry& entry = kv.second;
            if (entry.fast_rtx_mark == largest) {
                continue; // Already fast-retransmitted for this largest.
            }
            // Time threshold (QUIC ≈ SRTT/4): skip entries that were sent
            // too recently — the gap might just be normal reordering on a
            // heterogeneous multi-path link. 0 disables the time gate.
            if (fast_time_threshold > 0 && now >= entry.first_sent_tick &&
                (now - entry.first_sent_tick) < fast_time_threshold) {
                continue;
            }
            entry.fast_rtx_mark = largest;
            fast_candidates.push_back(kv.first);
        }

        return rtt_sample;
    }

    /**
     * The backoff window of one attempt: the probe timeout doubled per
     * attempt, then clamped to @p pto_max.
     */
    static constexpr std::uint64_t BackoffWindow(std::uint64_t pto,
        std::uint32_t attempts, std::uint64_t pto_max) noexcept {
        // Saturating shift-left: pto << shift, clamped to UINT64_MAX.
        const std::uint32_t shift = attempts > 5 ? 5 : attempts;
        std::uint64_t window = pto;
        for (std::uint32_t s = 0; s < shift; ++s) {
            if (window > (UINT64_MAX >> 1)) {
                window = UINT64_MAX;
                break;
            }
            window <<= 1;
        }
        return window > pto_max ? pto_max : window;
    }

    /**
     * Total time a sender needs to exhaust its budget: the sum of the backoff
     * windows of all @p max_attempts attempts.
     *
     * A receiver must not declare a hole permanent before this window has
     * passed: the sender keeps retrying with an exponential backoff, so a
     * receiver that gives up earlier tears the direction down while the
     * sender is still legitimately trying, which nullifies the reliability
     * layer and turns a recoverable loss into a dead session.
     */
    static constexpr std::uint64_t TotalBackoffWindow(std::uint64_t pto,
        std::uint32_t max_attempts, std::uint64_t pto_max) noexcept {
        std::uint64_t total = 0;
        for (std::uint32_t i = 0; i < max_attempts; ++i) {
            total += BackoffWindow(pto, i, pto_max);
        }
        return total;
    }

    /**
     * Collect keys whose last (re)transmission is older than the per-entry
     * exponential-backoff PTO, oldest first, bounded by @p max_count.
     *
     * Each entry's timeout is  base_pto << min(attempts, 5)  using saturating
     * shift-left (so it never overflows to zero), then clamped to @p pto_max.
     * This prevents the 8 retransmissions from firing in a flat 8*PTO burst
     * and instead follows the QUIC/RFC 6298 exponential backoff principle.
     *
     * A frame that already spent its attempt budget is not dead yet: it is
     * kept alive until the fail deadline, but it is re-sent on a relaxed
     * cadence so the peer keeps seeing the hole (and the carrier keeps getting
     * a chance to drain) without the retransmissions themselves crowding out
     * the bulk traffic.
     *
     * @param exhausted_after     Attempt budget a frame must have spent to get
     *                            the relaxed cadence; 0 disables it.
     * @param exhausted_backoff_ms Re-send spacing for such a frame.
     */
    void CollectExpired(std::uint64_t now, std::uint64_t base_pto,
        std::uint64_t pto_max, std::size_t max_count,
        std::vector<std::uint64_t>& expired,
        std::uint32_t exhausted_after = 0,
        std::uint64_t exhausted_backoff_ms = 0) const {
        std::lock_guard<std::mutex> scope(lock_);
        for (const auto& kv : entries_) {
            if (expired.size() >= max_count) {
                break;
            }
            const MuxRtxEntry& entry = kv.second;
            if (now < entry.last_sent_tick) {
                continue;
            }
            std::uint64_t effective = BackoffWindow(base_pto, entry.attempts, pto_max);
            if (exhausted_after > 0 && entry.attempts >= exhausted_after &&
                exhausted_backoff_ms > effective) {
                effective = exhausted_backoff_ms;
            }
            if ((now - entry.last_sent_tick) >= effective) {
                expired.push_back(kv.first);
            }
        }
    }

    /**
     * Collect keys whose retransmit attempt budget is spent AND that have
     * been unacknowledged for at least @p min_age_ms.
     *
     * The age floor is what keeps a congested-but-alive carrier from being
     * declared dead: the attempt budget is derived from the probe timeout,
     * which on a fast path is a few hundred milliseconds, while the transport
     * underneath may need tens of seconds of RTO backoff to deliver the
     * frame. Failing the flow on the attempt count alone kills connections
     * that the carrier was about to deliver.
     */
    void CollectExhausted(std::uint64_t now, std::uint32_t max_attempts,
        std::uint64_t min_age_ms, std::vector<std::uint64_t>& exhausted) const {
        std::lock_guard<std::mutex> scope(lock_);
        if (max_attempts == 0) {
            return;
        }
        for (const std::uint64_t key : order_) {
            const auto it = entries_.find(key);
            if (it == entries_.end()) {
                continue;
            }
            const MuxRtxEntry& entry = it->second;
            if (entry.attempts < max_attempts) {
                continue;
            }
            if (now < entry.first_sent_tick) {
                continue;
            }
            if ((now - entry.first_sent_tick) < min_age_ms) {
                continue;
            }
            exhausted.push_back(key);
        }
    }

    /**
     * Raw lookup. The returned pointer is invalidated by the next call on ANY
     * thread (another caller's Ack/Erase/EraseCid/Track frees or moves the
     * entry) -- production code MUST use Snapshot() and work on the copy.
     * Kept public because the single-threaded tests exercise it directly.
     */
    MuxRtxEntry* Find(std::uint64_t key) noexcept {
        std::lock_guard<std::mutex> scope(lock_);
        auto it = entries_.find(key);
        return it == entries_.end() ? nullptr : &it->second;
    }

    /**
     * Thread-safe entry read: copies the fields a retransmit decision needs
     * (including a shared_ptr that retains the frame bytes) under the lock.
     * @return false when the entry is gone (ACKed/released since scheduling).
     */
    bool Snapshot(std::uint64_t key, MuxRtxSnapshot& out) const {
        std::lock_guard<std::mutex> scope(lock_);
        auto it = entries_.find(key);
        if (it == entries_.end()) {
            return false;
        }
        const MuxRtxEntry& entry = it->second;
        out.attempts = entry.attempts;
        out.first_sent_tick = entry.first_sent_tick;
        out.last_sent_tick = entry.last_sent_tick;
        out.orig_link_id = entry.orig_link_id;
        out.last_link_id = entry.last_link_id;
        out.length = entry.length;
        out.buffer = entry.buffer;
        return true;
    }

    /** Thread-safe existence check (retransmission vs first-send accounting). */
    bool Contains(std::uint64_t key) const noexcept {
        std::lock_guard<std::mutex> scope(lock_);
        return entries_.find(key) != entries_.end();
    }

    /** Account one retransmission of @p key on @p link_id. */
    void MarkRetransmitted(std::uint64_t key, std::uint64_t now,
        std::uint16_t link_id = 0) noexcept {
        std::lock_guard<std::mutex> scope(lock_);
        auto it = entries_.find(key);
        if (it != entries_.end()) {
            it->second.attempts++;
            it->second.last_sent_tick = now;
            it->second.last_link_id = link_id;
        }
    }

    /**
     * Carrier exit: collect, oldest first, every unacked entry whose most recent
     * (re)transmission went out on @p link_id, and orphan it (last_link_id = 0,
     * last_sent_tick = 0) so it is re-sent on a live carrier exactly once and a
     * later carrier reusing the same id cannot claim it. link_id 0 is "unknown"
     * and never matches.
     */
    void TakeLinkInflight(std::uint16_t link_id, std::vector<std::uint64_t>& out) {
        if (link_id == 0) {
            return;
        }
        std::lock_guard<std::mutex> scope(lock_);
        for (std::uint64_t key : order_) {
            auto it = entries_.find(key);
            if (it == entries_.end() || it->second.last_link_id != link_id) {
                continue;
            }
            it->second.last_link_id = 0;
            it->second.last_sent_tick = 0;
            out.push_back(key);
        }
    }

    /** Drop every entry of one connection space (flow reset / flow release). */
    void EraseCid(std::uint32_t connection_id) {
        std::lock_guard<std::mutex> scope(lock_);
        cid_bytes_.erase(connection_id);
        for (auto it = entries_.begin(); it != entries_.end();) {
            if (KeyCid(it->first) == connection_id) {
                bytes_ -= static_cast<std::size_t>(it->second.length);
                order_.erase(it->second.order);
                it = entries_.erase(it);
            }
            else {
                ++it;
            }
        }
    }

    /**
     * Drop one entry: the frame can never be acknowledged, and keeping it
     * would hold the session's send budget hostage.
     *
     * @return true when an entry was removed.
     */
    bool Erase(std::uint64_t key) noexcept {
        std::lock_guard<std::mutex> scope(lock_);
        auto it = entries_.find(key);
        if (it == entries_.end()) {
            return false;
        }
        bytes_ -= static_cast<std::size_t>(it->second.length);
        ReleaseCidBytes(KeyCid(key), static_cast<std::size_t>(it->second.length));
        order_.erase(it->second.order);
        entries_.erase(it);
        return true;
    }

    void Clear() noexcept {
        std::lock_guard<std::mutex> scope(lock_);
        entries_.clear();
        order_.clear();
        cid_bytes_.clear();
        bytes_ = 0;
    }

    std::size_t size() const noexcept {
        std::lock_guard<std::mutex> scope(lock_);
        return entries_.size();
    }
    std::size_t bytes() const noexcept {
        std::lock_guard<std::mutex> scope(lock_);
        return bytes_;
    }

    /** Unacked bytes retained for one connection space (released by Ack / EraseCid). */
    std::size_t CidBytes(std::uint32_t connection_id) const noexcept {
        std::lock_guard<std::mutex> scope(lock_);
        auto it = cid_bytes_.find(connection_id);
        return it == cid_bytes_.end() ? 0 : it->second;
    }

private:
    /** Caller must hold lock_ (Ack / Erase / EraseCid call it under the lock). */
    void ReleaseCidBytes(std::uint32_t connection_id, std::size_t length) noexcept {
        auto it = cid_bytes_.find(connection_id);
        if (it == cid_bytes_.end()) {
            return;
        }
        if (it->second <= length) {
            cid_bytes_.erase(it);
        }
        else {
            it->second -= length;
        }
    }

    // std::list iterators are stable across insert/erase, so each entry can
    // store its position for O(1) removal from the insertion-ordered list.
    std::list<std::uint64_t>                                       order_;
    std::unordered_map<std::uint64_t, MuxRtxEntry>                 entries_;
    std::unordered_map<std::uint32_t, std::size_t>                 cid_bytes_;
    std::size_t                                                    bytes_ = 0;
    // Guards every member above. The retransmit state is touched by the
    // maintenance strand (reliability_tick), the ACK receive path
    // (packet_input_ack) and the TX send path (track_sent_frame), and those
    // contexts run on different threads -- the unguarded interleaving was the
    // production SIGSEGV in fail_exhausted_frames (freed entry read).
    mutable std::mutex                                             lock_;
};

} // namespace ppp::app::mux
