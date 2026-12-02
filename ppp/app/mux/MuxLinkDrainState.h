#pragma once

#include <atomic>
#include <cstddef>
#include <memory>
#include <mutex>

namespace ppp::app::mux {

/** Thread-safe write accounting shared by VMUX completion fallback and retirement. */
class MuxLinkDrainState final {
public:
    class WriteTicket final {
    public:
        WriteTicket() noexcept = default;
        explicit operator bool() const noexcept { return consumed_ != nullptr; }

    private:
        friend class MuxLinkDrainState;
        WriteTicket(const MuxLinkDrainState* owner, std::shared_ptr<std::atomic<bool>> consumed) noexcept
            : owner_(owner), consumed_(std::move(consumed)) {}

        const MuxLinkDrainState* owner_ = nullptr;
        std::shared_ptr<std::atomic<bool>> consumed_;
    };

    WriteTicket BeginWrite() noexcept {
        std::lock_guard<std::mutex> scope(mutex_);
        if (retiring_) {
            return {};
        }
        try {
            auto consumed = std::make_shared<std::atomic<bool>>(false);
            ++inflight_;
            return WriteTicket(this, std::move(consumed));
        }
        catch (...) {
            return {};
        }
    }

    bool CompleteWrite(const WriteTicket& ticket) noexcept {
        return Consume(ticket);
    }

    bool AbortWrite(const WriteTicket& ticket) noexcept {
        return Consume(ticket);
    }

    void BeginRetire() noexcept {
        std::lock_guard<std::mutex> scope(mutex_);
        retiring_.store(true, std::memory_order_release);
    }

    bool accepting_writes() const noexcept { return !retiring(); }
    bool retiring() const noexcept {
        // Lock-free on purpose: this predicate sits on the carrier-selection hot
        // path (tx_link_pick), and a mutex there means the scheduler can block
        // on a link whose drain state is held by another thread. The retirement
        // flag is a single monotonic bit, so an atomic is enough.
        return retiring_.load(std::memory_order_acquire);
    }
    bool reapable() const noexcept {
        std::lock_guard<std::mutex> scope(mutex_);
        return retiring_.load(std::memory_order_relaxed) && inflight_ == 0;
    }
    std::size_t inflight() const noexcept {
        std::lock_guard<std::mutex> scope(mutex_);
        return inflight_;
    }

private:
    bool Consume(const WriteTicket& ticket) noexcept {
        if (ticket.owner_ != this || ticket.consumed_ == nullptr) {
            return false;
        }
        bool expected = false;
        if (!ticket.consumed_->compare_exchange_strong(
                expected, true, std::memory_order_acq_rel, std::memory_order_acquire)) {
            return false;
        }
        std::lock_guard<std::mutex> scope(mutex_);
        if (inflight_ == 0) {
            return false;
        }
        --inflight_;
        return true;
    }

    mutable std::mutex mutex_;
    std::size_t inflight_ = 0;
    std::atomic<bool> retiring_{false}; ///< Monotonic retirement bit; read lock-free by retiring().
};

} // namespace ppp::app::mux
