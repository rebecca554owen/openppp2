// vmux_carrier_liveness_test.cpp -- a carrier whose transport died must stop
// being reported as active, and must stop keeping the session alive.
//
// Field evidence (v2.2.3, production, 2026-12-02):
//   * The client kept publishing "mux_active_links=12, last_error=0" while
//     the data path was dead: the proxy answered nothing, yet the runtime
//     said the session was healthy.
//   * The server stopped accepting new connections: its main strand blocked
//     inside tx_link_pick() -> link->drain_.retiring(), i.e. the carrier
//     scheduler waited on the drain mutex while accepting a connection.
//
// The linklayer bookkeeping (handshake_complete_, drain state) says nothing
// about whether the carrier socket is alive, so:
//   * usable() consults the transport in addition to the bookkeeping;
//   * refresh_runtime_active_links() and count_live_carriers() use usable();
//   * MuxLinkDrainState::retiring() is a lock-free atomic read.

#include <ppp/stdafx.h>
#include <ppp/app/mux/vmux_net.h>
#include <ppp/configurations/AppConfiguration.h>

#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

namespace vmux {

struct vmux_net_test_access {
    static void AttachEstablished(
        vmux_net& mux,
        const std::shared_ptr<ppp::app::mux::IMuxTransport>& transport,
        vmux_net::vmux_linklayer_ptr& link) {
        SynchronizationObjectScope scope(mux.syncobj_);
        if (!mux.attach_linklayer_locked(transport, link)) {
            throw std::runtime_error("carrier attach failed");
        }
        link->handshake_complete_ = true;
        mux.refresh_runtime_active_links();
    }

    static void MarkEstablished(vmux_net& mux) noexcept {
        mux.base_.established_ = true;
    }

    static void RefreshActiveLinks(vmux_net& mux) noexcept {
        mux.refresh_runtime_active_links();
    }

    static size_t LiveCarriers(const vmux_net& mux) noexcept {
        return mux.count_live_carriers(vmux_net::vmux_linklayer_ptr());
    }

    static void Finalize(vmux_net& mux) noexcept {
        mux.finalize();
    }
};

} // namespace vmux

namespace {

using ppp::app::mux::IMuxTransport;

void Require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

// With acceleration enabled, attach_linklayer_locked() requires a transmission
// on the carrier (it fails with SessionTransportMissing otherwise), so the
// fake carrier holds a minimal one.
class FakeMuxTransmission final : public ppp::transmissions::ITransmission {
public:
    using Byte = ppp::Byte;
    using ITransmission::ITransmission;

    bool ShiftToScheduler() noexcept override { return false; }
    boost::asio::ip::tcp::endpoint GetRemoteEndPoint() noexcept override { return {}; }
    std::shared_ptr<Byte> DoReadBytes(YieldContext&, int) noexcept override { return {}; }
    bool DoWriteBytes(std::shared_ptr<Byte>, int, int, const AsynchronousWriteBytesCallback& cb) noexcept override {
        cb(true);
        return true;
    }
};

class FakeMuxTransport final : public IMuxTransport {
public:
    FakeMuxTransport(
        const ContextPtr& context,
        const StrandPtr& strand,
        const ppp::Int128& id)
        : context_(context), strand_(strand), id_(id) {}

    void SetTransmission(const ITransmissionPtr& transmission) noexcept { transmission_ = transmission; }

    bool IsLinked() noexcept override { return linked_; }
    ContextPtr GetContext() noexcept override { return context_; }
    StrandPtr GetStrand() noexcept override { return strand_; }
    ITransmissionPtr GetTransmission() noexcept override { return transmission_; }
    ppp::Int128 GetId() noexcept override { return id_; }
    void Update() noexcept override {}

    void Dispose() noexcept override {
        if (linked_) {
            linked_ = false;
            ++disposals_;
        }
    }

    int disposals() const noexcept { return disposals_; }

private:
    ContextPtr context_;
    StrandPtr strand_;
    ITransmissionPtr transmission_;
    ppp::Int128 id_;
    bool linked_ = true;
    int disposals_ = 0;
};

std::string ReadSource(const std::string& relative_path) {
    const std::string path = std::string(OPENPPP2_SOURCE_ROOT) + "/" + relative_path;
    std::ifstream file(path);
    if (!file.good()) {
        throw std::runtime_error("cannot open source file for contract check");
    }
    std::ostringstream buffer;
    buffer << file.rdbuf();
    return buffer.str();
}

bool Contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

// The drain state is header-only: check the retirement flag really is read
// without the mutex, because that mutex is the one the carrier scheduler
// blocked on in the field.
void CheckDrainStateIsLockFree() {
    const std::string source = ReadSource("ppp/app/mux/MuxLinkDrainState.h");

    const std::size_t retiring = source.find("bool retiring() const noexcept");
    Require(retiring != std::string::npos, "MuxLinkDrainState::retiring() is missing");
    const std::size_t end = source.find("}", retiring);
    Require(end != std::string::npos, "MuxLinkDrainState::retiring() body is malformed");
    const std::string body = source.substr(retiring, end - retiring);
    Require(!Contains(body, "lock_guard"), "MuxLinkDrainState::retiring() still locks a mutex");
    Require(Contains(body, "retiring_.load"), "MuxLinkDrainState::retiring() does not read the atomic flag");
    Require(Contains(source, "std::atomic<bool> retiring_"),
            "MuxLinkDrainState::retiring_ is not atomic");
}

// A carrier exit that is posted to a stopped executor must be visible.
void CheckCarrierExitIsNeverSwallowed() {
    const std::string source = ReadSource("ppp/app/mux/vmux_net.cpp");

    Require(Contains(source, "mux.link.exit.post_failed"),
            "the carrier exit post result is not checked");
    Require(Contains(source, "mux.link.exit.session_disposed"),
            "on_link_exit does not report the disposed-session early return");
    Require(Contains(source, "mux.link.exit.duplicate"),
            "on_link_exit does not report the duplicate-exit early return");

    // Every carrier-exit post must be guarded by its return value.
    const std::size_t first = source.find("vmux_post_exec(context_, strand_,");
    Require(first != std::string::npos, "no carrier exit post found");
    const std::size_t guarded = source.find("if (!vmux_post_exec(context_, strand_,", first);
    Require(guarded != std::string::npos,
            "the carrier exit post is not guarded by its return value");
}

// The runtime snapshot must not count a carrier whose socket died.
void CheckLivenessPredicateIsUsed() {
    const std::string header = ReadSource("ppp/app/mux/vmux_net.h");
    const std::string source = ReadSource("ppp/app/mux/vmux_net.cpp");

    Require(Contains(header, "bool transport_alive() const noexcept"),
            "vmux_linklayer::transport_alive() is missing");
    Require(Contains(header, "connection->IsLinked()"),
            "vmux_linklayer::transport_alive() does not consult the transport");

    const std::size_t refresh = source.find("void vmux_net::refresh_runtime_active_links()");
    Require(refresh != std::string::npos, "refresh_runtime_active_links() is missing");
    const std::size_t refresh_end = source.find("void vmux_net::set_pool_hard_max", refresh);
    Require(refresh_end != std::string::npos, "refresh_runtime_active_links() body is malformed");
    Require(Contains(source.substr(refresh, refresh_end - refresh), "usable()"),
            "refresh_runtime_active_links() does not use the liveness predicate");

    const std::size_t count = source.find("size_t vmux_net::count_live_carriers");
    Require(count != std::string::npos, "count_live_carriers() is missing");
    const std::size_t count_end = source.find("\n    }", count);
    Require(count_end != std::string::npos, "count_live_carriers() body is malformed");
    Require(Contains(source.substr(count, count_end - count), "usable()"),
            "count_live_carriers() does not use the liveness predicate");
}

void CheckCarrierLiveness() {
    auto context = std::make_shared<boost::asio::io_context>();
    auto strand = std::make_shared<boost::asio::strand<boost::asio::io_context::executor_type>>(
        context->get_executor());

    auto mux = std::make_shared<vmux::vmux_net>(
        context, strand, 4, false, true, vmux::vmux_net::mux_mode_flow);
    mux->AppConfiguration = ppp::make_shared_object<ppp::configurations::AppConfiguration>();
    Require(static_cast<bool>(mux->AppConfiguration), "app configuration allocation failed");

    auto transport = std::make_shared<FakeMuxTransport>(context, strand, ppp::Int128(7));
    transport->SetTransmission(
        std::make_shared<FakeMuxTransmission>(context, strand, mux->AppConfiguration));
    vmux::vmux_net::vmux_linklayer_ptr link;
    vmux::vmux_net_test_access::AttachEstablished(*mux, transport, link);
    vmux::vmux_net_test_access::MarkEstablished(*mux);

    Require(mux->get_runtime_state().active_links == 1,
            "the established carrier was not published");
    Require(vmux::vmux_net_test_access::LiveCarriers(*mux) == 1,
            "the established carrier was not counted as live");

    // The carrier socket dies, but its exit is never delivered (the failure
    // the field evidence captured).
    transport->Dispose();
    vmux::vmux_net_test_access::RefreshActiveLinks(*mux);

    Require(mux->get_runtime_state().active_links == 0,
            "a carrier with a dead transport is still reported as active");
    Require(vmux::vmux_net_test_access::LiveCarriers(*mux) == 0,
            "a carrier with a dead transport still keeps the session alive");

    vmux::vmux_net_test_access::Finalize(*mux);
    Require(transport->disposals() == 1,
            "the carrier transport was not disposed exactly once");
}

} // namespace

int main() {
    try {
        CheckDrainStateIsLockFree();
        CheckCarrierExitIsNeverSwallowed();
        CheckLivenessPredicateIsUsed();
        CheckCarrierLiveness();
        std::cout << "vmux carrier liveness checks passed" << std::endl;
        return 0;
    }
    catch (const std::exception& error) {
        std::cerr << "vmux_carrier_liveness_test failed: " << error.what() << std::endl;
        return 1;
    }
}
