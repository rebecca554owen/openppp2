#include <ppp/tap/TapStub.h>
#include <ppp/net/IPEndPoint.h>
#include <ppp/diagnostics/Error.h>
#include <ppp/diagnostics/TelemetryFwd.h>

namespace ppp {
    namespace tap {
        static constexpr const char* kTapStubDeviceId = "proxy-stub";

        TapStub::TapStub(const std::shared_ptr<boost::asio::io_context>& context,
            const ppp::string& id,
            uint32_t ip,
            uint32_t gw,
            uint32_t mask) noexcept
            : ITap(context, id, INVALID_HANDLE_VALUE, ip, gw, mask, false) {
        }

        std::shared_ptr<TapStub> TapStub::Create(
            const std::shared_ptr<boost::asio::io_context>& context) noexcept {
            if (NULLPTR == context) {
                return NULLPTR;
            }

            uint32_t ip = ::inet_addr("10.255.255.1");
            uint32_t gw = ::inet_addr("10.255.255.2");
            uint32_t mask = ::inet_addr("255.255.255.252");

            return ppp::make_shared_object<TapStub>(context, kTapStubDeviceId, ip, gw, mask);
        }

        bool TapStub::IsReady() noexcept {
            return state_.load(std::memory_order_acquire) != State::Closed && NULLPTR != GetContext();
        }

        bool TapStub::IsOpen() noexcept {
            return state_.load(std::memory_order_acquire) == State::Open && NULLPTR != GetContext();
        }

        bool TapStub::SetInterfaceMtu(int /*mtu*/) noexcept {
            return true;
        }

        bool TapStub::Open() noexcept {
            if (NULLPTR == GetContext()) {
                return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::TunnelOpenFailed);
            }

            State expected = State::Initial;
            if (!state_.compare_exchange_strong(expected, State::Open, std::memory_order_acq_rel)) {
                return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::RuntimeStateTransitionInvalid);
            }

            ppp::telemetry::Log(ppp::telemetry::Level::kInfo, "tap", "TapStub opened (proxy-only mode)");
            ppp::telemetry::Count("tap.stub.open", 1);
            return true;
        }

        void TapStub::Dispose() noexcept {
            if (state_.exchange(State::Closed, std::memory_order_acq_rel) == State::Closed) return;
            ITap::Dispose();
        }

        bool TapStub::Output(const std::shared_ptr<Byte>& /*packet*/, int /*packet_size*/) noexcept {
            return true;
        }

        bool TapStub::Output(const void* /*packet*/, int /*packet_size*/) noexcept {
            return true;
        }
    }
}
