// Offline profile. No service, interface or actual network is used.
#include <ppp/stdafx.h>
#include <ppp/app/mux/vmux_net.h>
#include <ppp/app/mux/vmux_skt.h>
#include <ppp/configurations/AppConfiguration.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstdint>
#include <deque>
#include <cstring>
#include <functional>
#include <iomanip>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace vmux {
struct vmux_net_test_access {
    using Net = vmux_net;
    using Link = vmux_net::vmux_linklayer_ptr;

    static void Setup(Net& mux, bool failover, bool intent) {
        mux.ordering_mode_ = Net::ordering_flow_v2;
        mux.flow_reorder_cap_bytes_ = 4u << 20;
        mux.session_reorder_cap_bytes_ = 8u << 20;
        mux.flow_reorder_timeout_ = 1000;
        mux.max_open_flows_ = 8;
        mux.tx_ctrl_budget_frames_ = 32;
        mux.base_.established_ = true;
        mux.set_multipath_scheduler_policy(true, failover);
        ppp::app::mux::TcpIntentConfig input;
        input.enabled = intent;
        mux.set_intent_config(input);
        mux.latch_reliability(true, false);
    }

    static void Stream(const std::shared_ptr<Net>& mux, std::uint32_t cid,
        ppp::app::mux::TcpIntent intent) {
        auto skt = ppp::make_shared_object<vmux_skt>(mux, cid);
        if (!skt) throw std::runtime_error("logical stream setup");
        skt->status_.connected_ = true;
        skt->status_.fin_ = false;
        skt->status_.sending_.store(1, std::memory_order_relaxed);
        mux->skts_[cid] = std::move(skt);
        if (mux->intent_routing_enabled()) mux->flow_intents_[cid] = intent;
    }

    static Link Attach(Net& mux, const Net::IMuxTransportPtr& transport,
        std::uint16_t id, unsigned rtt_ms) {
        SynchronizationObjectScope scope(mux.syncobj_);
        Link link;
        if (!mux.attach_linklayer_locked(transport, link)) throw std::runtime_error("carrier setup");
        link->id_ = id;
        link->handshake_complete_ = true;
        mux.note_link_rtt(*link, rtt_ms, mux.now_tick());
        return link;
    }

    static bool Post(Net& mux, std::uint32_t cid, const char* data, int len) {
        return mux.post_internal(Net::cmd_push, data, len, cid, false, {});
    }

    static bool InteractiveFrame(const void* data, int len, std::uint32_t& id) {
        if (len < static_cast<int>(sizeof(Net::vmux_hdr) + sizeof(id))) return false;
        Net::vmux_hdr h;
        std::memcpy(&h, data, sizeof(h));
        if (h.cmd != Net::cmd_push || ntohl(h.connection_id) != 1) return false;
        std::memcpy(&id, reinterpret_cast<const char*>(data) + sizeof(h), sizeof(id));
        return true;
    }

    static bool Receive(Net& mux, const Link& link,
        const std::shared_ptr<ppp::Byte>& frame, int len) {
        const auto h = reinterpret_cast<Net::vmux_hdr*>(frame.get());
        return mux.packet_input_flow(link, h, len, mux.now_tick(), frame);
    }

    template <class Fn> static void Drain(Net& mux, std::uint32_t cid, Fn&& fn) {
        const auto skt = mux.get_connection(cid);
        if (!skt) throw std::runtime_error("lost logical stream");
        while (!skt->rx_queue_.empty()) {
            auto p = std::move(skt->rx_queue_.front());
            skt->rx_queue_.pop_front();
            skt->rx_queue_bytes_ -= p.buffer_size;
            skt->rx_congestions_ = std::max<int64_t>(0, skt->rx_congestions_ - p.buffer_size);
            fn(reinterpret_cast<const char*>(p.buffer.get()), p.buffer_size);
        }
    }

    static std::size_t Queued(const Net& mux, std::uint32_t cid) {
        const auto it = mux.tx_flows_.find(cid);
        return it == mux.tx_flows_.end() ? 0 : it->second.queue.size();
    }

    static std::size_t TxBytes(const Net& mux) { return mux.tx_data_bytes_total_; }
    static std::size_t ReorderBytes(const Net& mux) { return mux.session_reorder_bytes_; }
    static void Leave(Net& mux, const Link& link) { mux.on_link_exit(link, "offline profile outage"); }
    static void Close(Net& mux) { mux.finalize(); }
};
}

namespace {
using Net = vmux::vmux_net;
using Access = vmux::vmux_net_test_access;
using Link = Access::Link;
using ppp::app::mux::TcpIntent;
using ppp::Byte;
using Clock = std::chrono::steady_clock;
using ms = std::chrono::milliseconds;
using us = std::chrono::microseconds;
using Context = std::shared_ptr<boost::asio::io_context>;
using Strand = std::shared_ptr<ppp::threading::Executors::Strand>;
using Config = std::shared_ptr<ppp::configurations::AppConfiguration>;
using Timer = boost::asio::steady_timer;

struct Line {
    const char* name;
    unsigned rtt_ms, rate_mbps, jitter_ms, recovery_period_ms, recovery_ms, queue_bytes;
};
struct Profile {
    const char* name;
    std::vector<Line> lines;
    bool failover, intent;
    int outage_start_ms = 0, outage_ms = 0;
};
const std::array<Profile, 4> Profiles{{
    {"credit-limited", {{"wan-a", 32, 10, 2, 860, 45, 49152}},
        false, false},
    {"asymmetric", {{"wan-a", 30, 9, 3, 1050, 55, 49152},
                    {"wan-b", 110, 40, 7, 1330, 135, 98304}},
        false, false},
    {"failover-outage", {{"wan-a", 40, 12, 3, 940, 50, 49152},
                        {"wan-b", 96, 28, 8, 1230, 120, 65536}},
        true, false, 1420, 620},
    {"intent-mixed", {{"path1", 24, 10, 2, 1010, 40, 49152},
                      {"path2", 56, 20, 4, 1130, 75, 65536},
                      {"path3", 130, 45, 9, 1370, 140, 98304}},
        false, true}
}};
constexpr int BulkChunk = 32768, InteractiveBytes = 384;
constexpr std::uint32_t InteractiveCid = 1, FirstBulk = 2, LastBulk = 3;
constexpr auto MeasureStart = ms(450), MeasureEnd = ms(3250), MaxRun = ms(8500);
constexpr auto RequestSpacing = ms(43), FeedSpacing = ms(3);
constexpr auto Requests = (MeasureEnd - MeasureStart).count() / RequestSpacing.count();

template <class Fn> void At(const Strand& strand, Clock::time_point when, Fn&& fn) {
    auto timer = std::make_shared<Timer>(*strand, when);
    timer->async_wait([timer, fn = std::forward<Fn>(fn)](const boost::system::error_code& error) {
        if (!error) fn();
    });
}

class Wire final : public ppp::transmissions::ITransmission {
public:
    using Arrive = std::function<void(std::shared_ptr<Byte>, int)>;
    Wire(const Context& context, const Strand& strand, const Config& cfg, Line line,
        unsigned seed, Clock::time_point epoch)
        : ITransmission(context, strand, cfg), strand_(strand), line_(line), seed_(seed), epoch_(epoch) {
        SetMaxPendingItems(128);
        SetMaxPendingBytes(line.queue_bytes);
    }

    bool ShiftToScheduler() noexcept override { return false; }
    boost::asio::ip::tcp::endpoint GetRemoteEndPoint() noexcept override { return {}; }
    std::uint64_t GetInitialCarrierRttMs() const noexcept override { return line_.rtt_ms; }
    std::shared_ptr<Byte> DoReadBytes(YieldContext&, int) noexcept override { return {}; }
    bool DoWriteBytes(std::shared_ptr<Byte>, int, int, const AsynchronousWriteBytesCallback&) noexcept override {
        return false;
    }

    bool Write(const void* data, int size, const AsynchronousWriteCallback& cb) noexcept override {
        if (!up_ || size <= 0) return false;
        try {
            if (observe_) observe_(data, size);
            auto frame = ppp::make_shared_alloc<Byte>(size);
            if (!frame) return false;
            std::memcpy(frame.get(), data, size);
            bytes_ += static_cast<unsigned>(size);
            peak_in_flight_ = std::max(peak_in_flight_, bytes_ - completed_bytes_);
            const auto now = Clock::now();
            const auto serialization = us((static_cast<unsigned>(size + 3) * 8u + line_.rate_mbps - 1u) /
                line_.rate_mbps);
            tx_done_ = std::max(now, tx_done_) + serialization;
            // Impairments are tied to scenario time and the trial seed,
            // not to the Nth frame, so changing the scheduler does not move
            // the simulated outage/jitter/recovery events themselves.
            const auto elapsed = std::chrono::duration_cast<ms>(tx_done_ - epoch_).count();
            auto state = seed_ ^ static_cast<unsigned>(elapsed / 13);
            state ^= state << 13; state ^= state >> 17; state ^= state << 5;
            const int jitter = static_cast<int>(state % (2 * line_.jitter_ms + 1)) -
                static_cast<int>(line_.jitter_ms);
            const int propagation = static_cast<int>(line_.rtt_ms) / 2 + jitter;
            auto recovered_send = tx_done_;
            const auto phase = 700 + (seed_ % 170u);
            if (line_.recovery_period_ms && elapsed >= phase) {
                const auto cycle = (elapsed - phase) / line_.recovery_period_ms;
                const auto age_ms = (elapsed - phase) % line_.recovery_period_ms;
                if (age_ms < line_.recovery_ms) {
                    recovered_send = std::max(recovered_send, epoch_ + ms(
                        phase + cycle * line_.recovery_period_ms + line_.recovery_ms));
                    if (last_recovery_cycle_ != cycle) ++recoveries_;
                    last_recovery_cycle_ = cycle;
                }
            }
            // Reliable carriers preserve FIFO through a recovery pause.
            rx_due_ = std::max(recovered_send + ms(propagation), rx_due_ + us(1));
            auto self = std::static_pointer_cast<Wire>(shared_from_this());
            At(strand_, tx_done_, [self, cb, size] {
                self->completed_bytes_ += static_cast<unsigned>(size);
                cb(self->up_);
            });
            queued_.push_back({rx_due_, std::move(frame), size});
            if (queued_.size() == 1) ArmDelivery();
            return true;
        } catch (...) {
            return false;
        }
    }

    void Close() { up_ = false; queued_.clear(); }
    Arrive arrive_;
    std::function<void(const void*, int)> observe_;
    std::uint64_t bytes_ = 0, recoveries_ = 0, peak_in_flight_ = 0;
private:
    void ArmDelivery() {
        auto self = std::static_pointer_cast<Wire>(shared_from_this());
        At(strand_, queued_.front().when, [self] {
            auto& q = self->queued_;
            while (self->up_ && !q.empty() && q.front().when <= Clock::now()) {
                auto f = std::move(q.front()); q.pop_front();
                self->arrive_(std::move(f.data), f.size);
            }
            if (self->up_ && !q.empty()) self->ArmDelivery();
        });
    }
    struct Event { Clock::time_point when; std::shared_ptr<Byte> data; int size; };
    Strand strand_;
    Line line_;
    unsigned seed_;
    Clock::time_point epoch_;
    std::int64_t last_recovery_cycle_ = -1;
    std::deque<Event> queued_;
    Clock::time_point tx_done_{}, rx_due_{};
    std::uint64_t completed_bytes_ = 0;
    bool up_ = true;
};

class Channel final : public ppp::app::mux::IMuxTransport {
public:
    Channel(std::string id, const std::shared_ptr<Wire>& wire) : id_(std::move(id)), wire_(wire) {}
    bool IsLinked() noexcept override { return linked_; }
    ContextPtr GetContext() noexcept override { return wire_->GetContext(); }
    StrandPtr GetStrand() noexcept override { return wire_->GetStrand(); }
    ITransmissionPtr GetTransmission() noexcept override { return wire_; }
    const std::string& GetPathId() noexcept override { return id_; }
    ppp::Int128 GetId() noexcept override { return 0; }
    void Update() noexcept override {}
    void Dispose() noexcept override { linked_ = false; wire_->Close(); }
private:
    std::string id_;
    std::shared_ptr<Wire> wire_;
    bool linked_ = true;
};

void Need(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

struct Result {
    std::vector<double> latency_ms;
    std::vector<double> capture_gaps_ms;
    std::vector<double> tx_wait_ms, rx_order_wait_ms;
    double first_echo_after_outage_ms = -1;
    std::size_t tx_peak = 0, reorder_peak = 0;
    std::uint64_t measured_bulk = 0, model_recoveries = 0;
    std::array<std::uint64_t, 3> path_bytes{};
    unsigned expected_requests = 0;
};

class Trial final {
public:
    Trial(const Profile& profile, unsigned seed)
        : profile_(profile), seed_(seed), ctx_(std::make_shared<boost::asio::io_context>()),
          strand_(std::make_shared<ppp::threading::Executors::Strand>(ctx_->get_executor())) {}

    Result Run() {
        boost::asio::post(*strand_, [this] { Start(); });
        ctx_->run();
        // Drop retained refs while on the owning executor. No future callbacks
        // run once the scenario stops; timer/endpoint lifetimes are per trial.
        ctx_->restart();
        boost::asio::post(*strand_, [this] { for (auto& mux : peers_) Access::Close(*mux); });
        ctx_->run();
        Need(!timed_out_, "profile did not drain/deliver all posted data");
        for (const auto& item : wires_) {
            result_.model_recoveries += item.first->recoveries_;
            result_.path_bytes[item.second] += item.first->bytes_;
        }
        result_.expected_requests = static_cast<unsigned>(Requests);
        return std::move(result_);
    }

private:
    void Start() {
        for (auto& mux : peers_) {
            mux = ppp::make_shared_object<Net>(ctx_, strand_,
                static_cast<std::uint16_t>(profile_.lines.size()), true, true, Net::mux_mode_balance);
            Need(!!mux, "mux allocation");
            mux->AppConfiguration = ppp::make_shared_object<ppp::configurations::AppConfiguration>();
            Need(!!mux->AppConfiguration, "configuration allocation");
            mux->AppConfiguration->mux.congestions = 0;
            Access::Setup(*mux, profile_.failover, profile_.intent);
            Access::Stream(mux, InteractiveCid, TcpIntent::Latency);
            for (auto cid = FirstBulk; cid <= LastBulk; ++cid) Access::Stream(mux, cid, TcpIntent::Bandwidth);
        }
        start_ = Clock::now();
        for (unsigned i = 0; i < profile_.lines.size(); ++i) Attach(i, i + 1);
        last_echo_ = start_;
        if (profile_.outage_ms != 0) {
            At(strand_, start_ + ms(profile_.outage_start_ms), [this] {
                for (unsigned end = 0; end < 2; ++end) {
                    Access::Leave(*peers_[end], links_[0][end]);
                }
            });
            At(strand_, start_ + ms(profile_.outage_start_ms + profile_.outage_ms), [this] {
                Attach(0, 11);
            });
        }
        Feed();
        for (unsigned i = 0; i < static_cast<unsigned>(Requests); ++i) {
            At(strand_, start_ + MeasureStart + i * RequestSpacing, [this, i] { Ping(i); });
        }
    }

    void Attach(unsigned path, std::uint16_t id) {
        const auto line = profile_.lines[path];
        std::array<std::shared_ptr<Wire>, 2> wire;
        for (unsigned i = 0; i < 2; ++i) {
            wire[i] = std::make_shared<Wire>(ctx_, strand_, peers_[i]->AppConfiguration,
                line, seed_ * 15617u + 1939u * path + 997u * i, start_);
            links_[path][i] = Access::Attach(*peers_[i], std::make_shared<Channel>(line.name, wire[i]), id, line.rtt_ms);
            wires_.push_back({wire[i], path});
            if (i == 0) wire[i]->observe_ = [this](const void* data, int len) {
                std::uint32_t id = 0;
                if (Access::InteractiveFrame(data, len, id) && id < sent_.size() && first_tx_[id] == Clock::time_point{}) {
                    first_tx_[id] = Clock::now();
                    result_.tx_wait_ms.push_back(std::chrono::duration<double,std::milli>(first_tx_[id] - sent_[id]).count());
                }
            };
        }
        for (unsigned i = 0; i < 2; ++i) {
            const unsigned to = 1u - i;
            std::weak_ptr<Net::vmux_linklayer> inbound = links_[path][to];
            wire[i]->arrive_ = [this, to, inbound](auto frame, int len) {
                const auto link = inbound.lock();
                if (link && link->connection->IsLinked()) Recv(to, link, frame, len);
            };
        }
    }

    void Recv(unsigned to, const Link& link, const std::shared_ptr<Byte>& frame, int len) {
        auto& mux = *peers_[to];
        std::uint32_t id = 0;
        if (to == 1 && Access::InteractiveFrame(frame.get(), len, id) && id < sent_.size() &&
            first_rx_[id] == Clock::time_point{}) {
            first_rx_[id] = Clock::now();
        }
        Need(Access::Receive(mux, link, frame, len), "VMUX rejected profile frame");
        result_.reorder_peak = std::max(result_.reorder_peak, Access::ReorderBytes(mux));
        Access::Drain(mux, InteractiveCid, [this, to, &mux](const char* data, int n) {
            Need(n == InteractiveBytes, "interactive payload length");
            std::uint32_t id = 0; std::memcpy(&id, data, sizeof(id));
            if (to == 1) {
                Need(id < sent_.size() && first_rx_[id] != Clock::time_point{}, "missing arrival timestamp");
                result_.rx_order_wait_ms.push_back(std::chrono::duration<double,std::milli>(Clock::now() - first_rx_[id]).count());
                Need(Access::Post(mux, InteractiveCid, data, n), "interactive echo post");
            } else {
                Need(id == result_.latency_ms.size() && id < sent_.size(), "interactive stream reordered");
                const auto now = Clock::now();
                result_.latency_ms.push_back(std::chrono::duration<double,std::milli>(now - sent_[id]).count());
                if (id != 0)
                    result_.capture_gaps_ms.push_back(std::chrono::duration<double,std::milli>(now - last_echo_).count());
                last_echo_ = now;
                if (profile_.outage_ms != 0 && result_.first_echo_after_outage_ms < 0 &&
                    sent_[id] >= start_ + ms(profile_.outage_start_ms)) {
                    result_.first_echo_after_outage_ms = std::chrono::duration<double,std::milli>(
                        now - (start_ + ms(profile_.outage_start_ms))).count();
                }
            }
        });
        if (to != 1) return;
        for (auto cid = FirstBulk; cid <= LastBulk; ++cid) {
            Access::Drain(mux, cid, [this, cid](const char* data,int n) {
                Need(n == BulkChunk, "bulk payload length");
                std::uint32_t id = 0; std::memcpy(&id, data, sizeof(id));
                Need(id == delivered_[cid]++, "bulk application sequence lost, duplicated or reordered");
                const auto elapsed = Clock::now() - start_;
                if (elapsed >= MeasureStart && elapsed < MeasureEnd) result_.measured_bulk += n;
            });
        }
    }

    void Feed() {
        const auto elapsed = Clock::now() - start_;
        if (elapsed >= MaxRun) {
            timed_out_ = true;
            std::cerr << "profile timeout: echoes=" << result_.latency_ms.size()
                << ", bulk " << posted_[FirstBulk] << "/" << delivered_[FirstBulk]
                << "," << posted_[LastBulk] << "/" << delivered_[LastBulk]
                << ", reorder_peak=" << result_.reorder_peak << "\n";
            ctx_->stop(); return;
        }
        if (elapsed < MeasureEnd) {
            for (auto cid = FirstBulk; cid <= LastBulk; ++cid) {
                for (unsigned k = 0; k < 4 && Access::Queued(*peers_[0], cid) < 8; ++k) {
                    const auto id = posted_[cid]++;
                    std::memcpy(bulk_.data(), &id, sizeof(id));
                    Need(Access::Post(*peers_[0], cid, bulk_.data(), BulkChunk), "bulk post");
                }
            }
        } else if (result_.latency_ms.size() == static_cast<std::size_t>(Requests) && delivered_ == posted_) {
            ctx_->stop(); return;
        }
        result_.tx_peak = std::max(result_.tx_peak, Access::TxBytes(*peers_[0]));
        At(strand_, Clock::now() + FeedSpacing, [this] { Feed(); });
    }

    void Ping(unsigned i) {
        std::array<char, InteractiveBytes> data{};
        std::memcpy(data.data(), &i, sizeof(i));
        sent_.push_back(Clock::now());
        Need(Access::Post(*peers_[0], InteractiveCid, data.data(), InteractiveBytes), "interactive post");
    }

    const Profile& profile_;
    unsigned seed_;
    Context ctx_;
    Strand strand_;
    std::array<std::shared_ptr<Net>, 2> peers_;
    std::array<std::array<Link,2>, 3> links_{};
    std::vector<std::pair<std::shared_ptr<Wire>, unsigned>> wires_;
    std::array<std::uint32_t, LastBulk + 1> posted_{}, delivered_{};
    std::array<char, BulkChunk> bulk_{};
    std::vector<Clock::time_point> sent_;
    std::array<Clock::time_point, Requests> first_tx_{}, first_rx_{};
    Clock::time_point start_{}, last_echo_{};
    Result result_;
    bool timed_out_ = false;
};

double Quantile(std::vector<double> values, double pct) {
    if (values.empty()) return 0;
    std::sort(values.begin(), values.end());
    const auto index = static_cast<std::size_t>(std::ceil(values.size() * pct)) - 1;
    return values[index];
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 3) throw std::runtime_error("usage: vmux_profile_benchmark PROFILE SEED");
        const std::string name = argv[1];
        const auto pos = std::find_if(Profiles.begin(), Profiles.end(), [&](const auto& profile) {
            return name == profile.name;
        });
        if (pos == Profiles.end()) throw std::runtime_error("unknown built-in profile");
        const auto seed = static_cast<unsigned>(std::stoul(argv[2]));
        const auto r = Trial(*pos, seed).Run();
        const double seconds = (MeasureEnd - MeasureStart).count() / 1000.0;
        std::cout << std::fixed << std::setprecision(3) << name << ',' << seed << ','
            << r.latency_ms.size() << ',' << r.expected_requests << ','
            << Quantile(r.latency_ms, .50) << ',' << Quantile(r.latency_ms, .95) << ','
            << Quantile(r.latency_ms, .99) << ',' << Quantile(r.capture_gaps_ms, 1.0) << ','
            << (8.0 * r.measured_bulk / 1000000.0 / seconds) << ','
            << r.tx_peak << ',' << r.reorder_peak << ',' << r.model_recoveries;
        for (auto b : r.path_bytes) std::cout << ',' << b;
        std::cout << ',' << Quantile(r.tx_wait_ms,.95) << ',' << Quantile(r.tx_wait_ms,.99)
            << ',' << Quantile(r.rx_order_wait_ms,.99) << ',' << r.first_echo_after_outage_ms;
        std::cout << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "vmux profile failed: " << error.what() << '\n';
        return 1;
    }
}
