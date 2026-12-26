#include <ppp/configurations/AppConfiguration.h>
#include <optional>
#include <ppp/transmissions/proxys/IForwarding.h>
#include <ppp/app/client/VEthernetNetworkSwitcher.h>
#include <ppp/app/client/VEthernetExchanger.h>
#include <ppp/app/client/TransportAuthCompletion.h>
#include <ppp/app/client/PolicyTunnelDnsStream.h>
#include <ppp/app/client/VEthernetDatagramPort.h>
#include <ppp/app/client/udp/ClientDatagramPortManager.h>
#include <ppp/app/client/ClientFrpRegistry.h>
#include <ppp/app/client/ClientUnderlyingSocketProtector.h>
#include <ppp/app/multipath/PathDialer.h>
#include <ppp/app/multipath/WireProtocol.h>
#include <ppp/transmissions/MultipathTransmission.h>
#include <ppp/app/client/ClientSessionResumeHandshakePolicy.h>
#include <ppp/app/protocol/VirtualEthernetPacket.h>
#include <ppp/app/protocol/VirtualEthernetPathMtu.h>
#include <ppp/app/protocol/VirtualEthernetTcpipConnection.h>
#include <ppp/app/protocol/TransportAuthNegotiation.h>
#include <ppp/app/mux/MuxTransportAdapter.h>
#include <ppp/app/mux/MuxCoordinator.h>
#include <ppp/app/mux/TcpIntentClassifier.h>
#include <ppp/app/P2PCandidateAdapter.h>
#include <ppp/diagnostics/LinkTelemetry.h>
#include <ppp/coroutines/asio/asio.h>
#include <ppp/collections/Dictionary.h>
#include <ppp/auxiliary/UriAuxiliary.h>
#include <ppp/auxiliary/StringAuxiliary.h>
#include <ppp/IDisposable.h>
#include <ppp/net/Ipep.h>
#include <ppp/net/Socket.h>
#include <ppp/net/IPEndPoint.h>
#include <ppp/net/asio/asio.h>
#include <ppp/net/packet/IPFrame.h>
#include <ppp/threading/Timer.h>
#include <ppp/threading/Executors.h>
#include <ppp/coroutines/asio/asio.h>
#include <ppp/coroutines/YieldContext.h>
#include <ppp/transmissions/ITransmission.h>
#include <ppp/diagnostics/Error.h>
#include <ppp/diagnostics/Telemetry.h>
#include <ppp/diagnostics/DatapathPerfJson.h>
#include <ppp/p2p/P2PCapabilityGate.h>
#include <ppp/p2p/P2PControlDatagram.h>
#include <ppp/p2p/P2PRelayOfferCoordinator.h>
#include <ppp/p2p/P2PSocketProtector.h>
#include <ppp/p2p/P2PStunClient.h>
#include <ppp/p2p/P2PZeroRTTCache.h>

#if defined(_IPHONE)
#include <ios/ppp/tap/TapIos.h>
#endif

#include <algorithm>
#include <chrono>
#include <limits>
#include <cctype>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <ppp/transmissions/ITcpipTransmission.h>
#include <ppp/transmissions/IWebsocketTransmission.h>

/**
 * @file VEthernetExchanger.cpp
 * @brief Client-side virtual Ethernet exchanger implementation.
 * @details Licensed under GPL-3.0.
 */

typedef ppp::app::protocol::VirtualEthernetInformation              VirtualEthernetInformation;
typedef ppp::app::protocol::VirtualEthernetPacket                   VirtualEthernetPacket;
typedef ppp::collections::Dictionary                                Dictionary;
typedef ppp::auxiliary::StringAuxiliary                             StringAuxiliary;
typedef ppp::net::AddressFamily                                     AddressFamily;
typedef ppp::net::Socket                                            Socket;
typedef ppp::net::IPEndPoint                                        IPEndPoint;
typedef ppp::net::Ipep                                              Ipep;
typedef ppp::threading::Timer                                       Timer;
typedef ppp::threading::Executors                                   Executors;
typedef ppp::transmissions::ITransmission                           ITransmission;
typedef ppp::transmissions::ITcpipTransmission                      ITcpipTransmission;
typedef ppp::transmissions::IWebsocketTransmission                  IWebsocketTransmission;
typedef ppp::transmissions::ISslWebsocketTransmission               ISslWebsocketTransmission;

namespace ppp {
    namespace app {
        namespace client {

        bool IsLoopbackServerDestination(
            const std::shared_ptr<ppp::configurations::AppConfiguration>& configuration) noexcept {
            if (!configuration || configuration->client.server.empty()) {
                return false;
            }
            const ppp::string& url = configuration->client.server;
            static constexpr const char* loopback_markers[] = {
                "://127.", "://localhost", "://[::1]", "://[0:0:0:0:0:0:0:1]",
            };
            for (const char* marker : loopback_markers) {
                if (url.find(marker) != ppp::string::npos) {
                    return true;
                }
            }
            return false;
        }
            using ppp::telemetry::Level;
            using ppp::app::protocol::SessionResumeAction;
            using ppp::app::protocol::SessionResumeCandidateBinding;
            using ppp::app::protocol::SessionResumeControl;
            using ppp::app::protocol::SessionResumeExporter;
            using ppp::app::protocol::SessionResumeId;
            using ppp::app::protocol::SessionResumeNonce;
            using ppp::app::protocol::SessionResumePendingAttempt;
            using ppp::app::protocol::SessionResumeProof;
            using ppp::app::protocol::SessionResumeSecret;
            using ppp::app::protocol::SessionResumeTranscriptFields;

            static std::string RuntimeEndpointText(
                const boost::asio::ip::udp::endpoint& endpoint) {
                if (endpoint.address().is_unspecified() || !endpoint.port()) return {};
                const auto address = endpoint.address().to_string();
                return address + ":" + std::to_string(endpoint.port());
            }

            static bool ParsePeerUuid(const ppp::string& text,
                ppp::p2p::P2PId& output) noexcept {
                if (text.size() != output.size() * 2u) return false;
                ppp::p2p::P2PId parsed{};
                for (std::size_t i = 0; i < parsed.size(); ++i) {
                    const auto hex = [](char c) noexcept -> int {
                        if (c >= '0' && c <= '9') return c - '0';
                        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                        return -1;
                    };
                    const int hi = hex(text[i * 2u]);
                    const int lo = hex(text[i * 2u + 1u]);
                    if (hi < 0 || lo < 0) return false;
                    parsed[i] = static_cast<std::uint8_t>((hi << 4) | lo);
                }
                if (parsed == ppp::p2p::P2PId{}) return false;
                output = parsed;
                return true;
            }

            static std::string PeerUuidText(const ppp::p2p::P2PId& id) {
                static constexpr char Hex[] = "0123456789abcdef";
                std::string output;
                output.reserve(id.size() * 2u);
                for (const auto byte : id) {
                    output.push_back(Hex[byte >> 4]);
                    output.push_back(Hex[byte & 0x0f]);
                }
                return output;
            }

            template <std::size_t N>
            class SessionResumeArrayCleanser final {
            public:
                explicit SessionResumeArrayCleanser(
                    std::array<std::uint8_t, N>& value) noexcept
                    : value_(value) {
                }

                ~SessionResumeArrayCleanser() noexcept {
                    OPENSSL_cleanse(value_.data(), value_.size());
                }

            private:
                std::array<std::uint8_t, N>& value_;
            };

            template <std::size_t N>
            static bool DecodeSessionResumeHex(
                const ppp::string& text,
                std::array<std::uint8_t, N>& output) noexcept {
                if (text.size() != N * 2) {
                    output.fill(0);
                    return false;
                }

                std::array<std::uint8_t, N> decoded{};
                SessionResumeArrayCleanser decoded_cleanser(decoded);
                for (std::size_t i = 0; i < N; ++i) {
                    const auto nibble = [](char c, std::uint8_t& value) noexcept -> bool {
                        if (c >= '0' && c <= '9') {
                            value = static_cast<std::uint8_t>(c - '0');
                            return true;
                        }
                        if (c >= 'a' && c <= 'f') {
                            value = static_cast<std::uint8_t>(c - 'a' + 10);
                            return true;
                        }
                        return false;
                    };
                    std::uint8_t high = 0;
                    std::uint8_t low = 0;
                    if (!nibble(text[i * 2], high) || !nibble(text[i * 2 + 1], low)) {
                        output.fill(0);
                        return false;
                    }
                    decoded[i] = static_cast<std::uint8_t>((high << 4) | low);
                }
                output = decoded;
                return true;
            }

            template <std::size_t N>
            static ppp::string EncodeSessionResumeHex(
                const std::array<std::uint8_t, N>& value) {
                static constexpr char LowerHex[] = "0123456789abcdef";
                ppp::string encoded;
                encoded.resize(N * 2);
                for (std::size_t i = 0; i < N; ++i) {
                    encoded[i * 2] = LowerHex[value[i] >> 4];
                    encoded[i * 2 + 1] = LowerHex[value[i] & 0x0f];
                }
                return encoded;
            }

            static bool DecodeAuthenticatedSessionResumeControl(
                const SessionResumeControl& control,
                SessionResumePendingAttempt& output) noexcept {
                output.Clear();
                SessionResumeTranscriptFields& fields = output.fields;
                SessionResumeProof& proof = output.proof;
                fields.action = control.action;
                fields.capabilities = control.capabilities;
                fields.generation = control.generation;
                if (control.version != SessionResumeControl::ProtocolVersion ||
                    control.capabilities != SessionResumeControl::CapabilityV1 ||
                    !DecodeSessionResumeHex(control.session_id, fields.session_id) ||
                    !DecodeSessionResumeHex(control.client_nonce, fields.client_nonce) ||
                    (!control.server_nonce.empty() &&
                        !DecodeSessionResumeHex(control.server_nonce, fields.server_nonce)) ||
                    !DecodeSessionResumeHex(control.candidate_binding, fields.candidate_binding) ||
                    !DecodeSessionResumeHex(control.proof, proof)) {
                    output.Clear();
                    return false;
                }
                output.active = true;
                return true;
            }

            static bool DecodeFreshSessionResumeOffer(
                const SessionResumeControl& control,
                SessionResumeId& session_id,
                SessionResumeNonce& server_nonce) noexcept {
                session_id.fill(0);
                server_nonce.fill(0);
                return control.version == SessionResumeControl::ProtocolVersion &&
                    control.action == SessionResumeAction::Offer &&
                    control.capabilities == SessionResumeControl::CapabilityV1 &&
                    control.generation == 0 && control.client_nonce.empty() &&
                    control.candidate_binding.empty() && control.proof.empty() &&
                    control.reason.empty() &&
                    DecodeSessionResumeHex(control.session_id, session_id) &&
                    DecodeSessionResumeHex(control.server_nonce, server_nonce);
            }

            static bool IsBareSessionResumeReject(
                const SessionResumeControl& control) noexcept {
                return control.version == SessionResumeControl::ProtocolVersion &&
                    control.action == SessionResumeAction::Reject &&
                    control.capabilities == 0 && control.session_id.empty() &&
                    control.generation == 0 && control.client_nonce.empty() &&
                    control.server_nonce.empty() && control.candidate_binding.empty() &&
                    control.proof.empty() && !control.reason.empty();
            }

            static bool IsTerminalSessionResumeError(
                ppp::diagnostics::ErrorCode error) noexcept {
                return error == ppp::diagnostics::ErrorCode::ProtocolFrameInvalid ||
                    error == ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid ||
                    error == ppp::diagnostics::ErrorCode::ProtocolDecodeFailed ||
                    error == ppp::diagnostics::ErrorCode::SessionAuthFailed;
            }

            static bool P2PControlCandidateFromEndpoint(
                const boost::asio::ip::udp::endpoint& endpoint,
                ppp::p2p::P2PCandidateEndpoint& output) noexcept {
                ppp::p2p::P2PCandidateV1 candidate;
                if (!ppp::app::P2PCandidateFromEndpoint(endpoint, candidate)) {
                    return false;
                }
                output.address_family = candidate.address_family;
                output.address = candidate.address;
                output.port = candidate.port;
                return true;
            }
            /** @brief Minimum keepalive echo interval in milliseconds. */
            static constexpr int SEND_ECHO_KEEP_ALIVE_PACKET_MIN_TIMEOUT = 1000;
            /** @brief Maximum keepalive echo interval in milliseconds. */
            static constexpr int SEND_ECHO_KEEP_ALIVE_PACKET_MAX_TIMEOUT = 5000;
            /** @brief Hard timeout threshold before keepalive is considered stale. */
#if defined(_IPHONE) || defined(_ANDROID)
            // Mobile OS may freeze the VPN process in background; use a longer
            // stale threshold so a Doze wake does not immediately dispose the
            // main transmission (iOS Packet Tunnel already relied on 120s).
            static constexpr int SEND_ECHO_KEEP_ALIVE_PACKET_MMX_TIMEOUT = 120000;
#else
            static constexpr int SEND_ECHO_KEEP_ALIVE_PACKET_MMX_TIMEOUT = SEND_ECHO_KEEP_ALIVE_PACKET_MAX_TIMEOUT << 2;
#endif
#if defined(_IPHONE)
            // Under ctcp load the io_context may not service the main transmission read
            // loop for tens of seconds while hundreds of per-flow handshakes run.
            // mux=0 opens one server TCP+handshake per TUN flow; cap to stay inside NE memory.
            static constexpr int IOS_CHILD_TRANSMISSION_LIMIT = 96;
            // Soft mark for telemetry only; uploads can legitimately queue above this.
            static constexpr int IOS_CHILD_CONNECT_WAITER_SOFT_LIMIT = 96;
            // Absolute emergency cap for callers that bypass BeginAcceptClient() backpressure.
            static constexpr int IOS_CHILD_CONNECT_WAITER_BURST_LIMIT = 192;
            static constexpr int IOS_CHILD_SLOT_WAIT_INTERVAL_MS = 25;
            static constexpr int IOS_CHILD_SLOT_WAIT_MAX_MS = 15000;
#endif
            const char* TransmissionRoleName(ppp::transmissions::TcpTransmissionRole role) noexcept {
                switch (role) {
                case ppp::transmissions::TcpTransmissionRole::Main:
                    return "main";
                case ppp::transmissions::TcpTransmissionRole::Server:
                    return "server";
                case ppp::transmissions::TcpTransmissionRole::Child:
                default:
                    return "child";
                }
            }

            /** @brief Reserved ACK identifier used for static-echo keepalive signaling. */
            static constexpr int STATIC_ECHO_KEEP_ALIVED_ID              = IPEndPoint::NoneAddress - 1;

            static ppp::p2p::P2PState ConfiguredP2PState(
                const std::shared_ptr<ppp::configurations::AppConfiguration>& configuration) noexcept {
                if (!configuration) {
                    return ppp::p2p::P2PState::Unavailable;
                }
                return ppp::p2p::P2PCapabilityGate::Evaluate(
                    configuration->p2p.enabled,
                    configuration->p2p.mode.c_str(),
                    false,
                    false,
                    ppp::p2p::ProductionAuthenticatedControlV1Ready).state;
            }

            /** @brief Constructs exchanger and initializes optional static-echo ciphers. */
            VEthernetExchanger::VEthernetExchanger(
                const VEthernetNetworkSwitcherPtr&      switcher,
                const AppConfigurationPtr&              configuration,
                const ContextPtr&                       context,
                const Int128&                           id) noexcept
                : VirtualEthernetLinklayer(configuration, context, id)
                , disposed_(false)
                , switcher_(switcher)
                , network_state_(NetworkState_Connecting)
                , configured_p2p_state_(ConfiguredP2PState(configuration))
                , p2p_state_(ConfiguredP2PState(configuration)) {

                buffer_                   = Executors::GetCachedBuffer(context);
                mux_coordinator_          = std::make_unique<ppp::app::mux::MuxCoordinator>();
                server_url_.port          = 0;
                server_url_.protocol_type = ProtocolType::ProtocolType_PPP;
                static_echo_.Bind(this);
                static_echo_.InitializeCiphers(configuration);
                datagram_manager_ = std::make_unique<udp::ClientDatagramPortManager>(BuildUdpRelayHostPorts());
                frp_registry_ = std::make_unique<ClientFrpRegistry>();
            }

            udp::UdpRelayHostPorts VEthernetExchanger::BuildUdpRelayHostPorts() noexcept {
                // The manager is a member owned by this exchanger, so its callbacks may capture the
                // raw exchanger pointer: they never outlive the exchanger, and this is invoked from the
                // constructor where shared_from_this() is not yet available.
                VEthernetExchanger* self = this;

                udp::UdpRelayHostPorts host;
                host.get_context = [self]() noexcept { return self->GetContext(); };
                host.resolve_policy_destination = [self](const std::string& domain,
                    const std::shared_ptr<const policy::PolicySnapshot>& snapshot, YieldContext& y, boost::asio::ip::address& address) noexcept {
                    return self->switcher_->ResolvePolicyDestination(domain, snapshot, y, address);
                };
                host.get_owner = [self]() noexcept { return std::static_pointer_cast<void>(self->shared_from_this()); };
                host.get_direct_protector = [self]() noexcept {
                    auto switcher = self->switcher_;
                    if (!switcher) return ClientUnderlyingSocketProtector();
#if defined(_IPHONE)
                    return ClientUnderlyingSocketProtector();
#elif defined(_ANDROID)
                    return BuildClientUnderlyingSocketProtector(true, nullptr, switcher->GetProtectorNetwork());
#else
                    if (switcher->ProxyOnly(nullptr)) {
                        return ClientUnderlyingSocketProtector([](ClientUnderlyingSocketHandle handle, YieldContext&) noexcept {
                            return IsClientUnderlyingSocketHandleValid(handle);
                        });
                    }
                    return BuildClientUnderlyingSocketProtector(true, switcher->GetUnderlyingNetworkInterface(), nullptr);
#endif
                };
#if defined(_IPHONE)
                host.create_direct_transport = [self]() noexcept -> std::shared_ptr<ppp::p2p::IP2PDatagramTransport> {
                    auto tap = std::dynamic_pointer_cast<ppp::tap::TapIos>(self->switcher_->GetTap());
                    auto factory = tap ? tap->GetP2PDatagramTransportFactory() : nullptr;
                    auto context = self->GetContext();
                    return factory && context ? factory->Create(*context) : nullptr;
                };
#endif
                host.datagram_output =
                    [self](const boost::asio::ip::udp::endpoint& source, const boost::asio::ip::udp::endpoint& destination,
                           const std::shared_ptr<Byte>& owner, void* packet, int packet_size, bool caching) noexcept {
                        return self->switcher_->DatagramOutput(source, destination, owner, packet, packet_size, caching);
                    };
                host.get_transmission = [self]() noexcept { return self->transmission_; };
                host.create_port =
                    [self](const udp::ITransmissionPtr& transmission, const boost::asio::ip::udp::endpoint& source) noexcept {
                        return self->NewDatagramPort(transmission, source);
                    };
                host.is_disposed = [self]() noexcept { return self->disposed_.load(std::memory_order_acquire); };
                host.get_tap = [self]() noexcept { return self->switcher_->GetTap(); };
                host.get_configuration = [self]() noexcept { return self->switcher_->GetConfiguration(); };
                host.rewrite_fakeip =
                    [self](const boost::asio::ip::address& address) noexcept { return self->switcher_->RewriteFakeIpAddress(address); };
                // do_send_to mirrors the link-layer SENDTO; the port supplies its own transmission and
                // coroutine yield context. release_port lets a port deregister itself on finalize (P2-d).
                host.do_send_to =
                    [self](const udp::ITransmissionPtr& transmission, const boost::asio::ip::udp::endpoint& source,
                           const boost::asio::ip::udp::endpoint& destination, ppp::Byte* packet, int packet_length,
                           ppp::coroutines::YieldContext& y) noexcept {
                        return self->DoSendTo(transmission, source, destination, packet, packet_length, y);
                    };
                host.release_port =
                    [self](const boost::asio::ip::udp::endpoint& source,
                           const VEthernetDatagramPort* expected) noexcept {
                        self->ReleaseDatagramPortIf(source, expected);
                    };
                host.emplace_timeout = [](int64_t, ppp::function<void()>) noexcept {};
#if defined(_ANDROID)
                host.is_bypass_ip =
                    [self](const boost::asio::ip::address& address) noexcept { return self->switcher_->IsBypassIpAddress(address); };
                host.get_protector_network =
                    [self]() noexcept { return self->switcher_->GetProtectorNetwork(); };
#endif
                return host;
            }

            /** @brief Finalizes exchanger on destruction. */
            VEthernetExchanger::~VEthernetExchanger() noexcept {
                Finalize();
            }

            /** @brief Sends requested IPv6/IPv4 information extensions to the remote endpoint. */
            bool VEthernetExchanger::SendRequestedIPv6Configuration(const ITransmissionPtr& transmission, YieldContext& y, bool p2p_only) noexcept {
#if defined(OPENPPP2_P2P_RECOVERY_TESTING)
                if (p2p_only && recovery_test_hooks_.register_candidates)
                    return recovery_test_hooks_.register_candidates(transmission, y);
#endif
                AppConfigurationPtr configuration = GetConfiguration();
                if (NULLPTR == transmission || NULLPTR == configuration) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionTransportMissing);
                }

                VirtualEthernetInformationExtensions request;
                std::shared_ptr<VEthernetNetworkSwitcher> switcher = switcher_;
                boost::system::error_code ec;
                if (!p2p_only && switcher && !switcher->RequestedIPv6().empty()) {
                    boost::asio::ip::address address = StringToAddress(switcher->RequestedIPv6(), ec);
                    if (!ec && address.is_v6()) {
                        request.RequestedIPv6Address = address;
                    }
                }

                // Hint fallback: if no explicit RequestedIPv6() preference was configured,
                // but a previous session successfully applied an IPv6 address, re-request that
                // same address so the server can honour address continuity on reconnect.
                if (!p2p_only && !request.HasAny() && switcher) {
                    boost::asio::ip::address hint = switcher->LastAssignedIPv6();
                    if (hint.is_v6()) {
                        request.RequestedIPv6Address = hint;
                    }
                }

                // Only send the newer INFO extension request when the local profile explicitly
                // opts into server-side IPv4 allocation. Older servers treat any client-originated
                // extended INFO packet as invalid, so the default mobile/static-TUN path stays
                // on the legacy handshake.
                if (!p2p_only && configuration->server.ipv4_pool.configured) {
                    ppp::app::protocol::ClientIPv4Request ipv4_req;
                    ipv4_req.enabled = true;

                    if (switcher && switcher->ManualIPv4()) {
                        std::shared_ptr<ppp::tap::ITap> tap = switcher->GetTap();
                        if (NULLPTR != tap && tap->IPAddress != IPEndPoint::AnyAddress && tap->IPAddress != IPEndPoint::NoneAddress) {
                            ipv4_req.mode = "manual";
                            ipv4_req.address = Ipep::ToAddress(tap->IPAddress).to_string();
                            ipv4_req.gateway = Ipep::ToAddress(tap->GatewayServer).to_string();
                            ipv4_req.mask = Ipep::ToAddress(tap->SubmaskAddress).to_string();
                        }
                        else {
                            ipv4_req.mode = "auto";
                        }
                    }
                    else {
                        ipv4_req.mode = "auto";
                    }

                    request.ClientIPv4Req = ipv4_req;
                }

                int p2p_interface_index = -1;
                std::string p2p_interface_name;
#if defined(_WIN32) || (defined(_MACOS) && !defined(_IPHONE) && !defined(IPHONE))
                if (switcher) {
                    const auto underlying = switcher->GetUnderlyingNetworkInterface();
                    if (underlying) {
                        p2p_interface_index = underlying->Index;
                        p2p_interface_name = underlying->Name;
                    }
                }
#elif defined(_LINUX) && !defined(_ANDROID)
                if (switcher) {
                    const auto underlying = switcher->GetUnderlyingNetworkInterface();
                    if (underlying) {
                        p2p_interface_name = underlying->Name;
                    }
                }
#endif
                const auto protector = ppp::p2p::CreateSocketProtector(
                    p2p_interface_index, p2p_interface_name);
                const auto p2p_capability = ppp::p2p::P2PCapabilityGate::Evaluate(
                    configuration->p2p.enabled,
                    configuration->p2p.mode.c_str(),
                    transmission->HasAuthenticatedSessionExporter(),
                    protector && protector->IsReady(),
                    ppp::p2p::ProductionAuthenticatedControlV1Ready);
                p2p_gate_reason_.store(p2p_capability.reason, std::memory_order_relaxed);
                {
                    std::lock_guard<std::mutex> scope(runtime_state_mutex_);
                    if (!disposed_.load(std::memory_order_acquire)) {
                        p2p_state_.store(p2p_capability.state, std::memory_order_relaxed);
                    }
                }
                if (p2p_capability.allowed) {
                    const uint64_t candidate_generation =
                        p2p_offer_generation_.load(std::memory_order_acquire);
                    auto context = transmission->GetContext();
#if defined(_IPHONE)
                    auto ios_tap = std::dynamic_pointer_cast<ppp::tap::TapIos>(
                        switcher ? switcher->GetTap() : nullptr);
                    auto candidate_factory = ios_tap
                        ? ios_tap->GetP2PDatagramTransportFactory()
                        : nullptr;
#else
                    auto candidate_factory =
                        ppp::p2p::CreateNativeSocketP2PDatagramTransportFactory(protector);
#endif
                    auto candidate_transport = context && candidate_factory
                        ? candidate_factory->Create(*context)
                        : nullptr;
                    std::weak_ptr<ppp::app::protocol::VirtualEthernetLinklayer> weak_self =
                        shared_from_this();
                    std::weak_ptr<ppp::transmissions::ITransmission> weak_transmission =
                        transmission;
                    const uint64_t transport_registration =
                        ++p2p_transport_registration_sequence_;
                    const bool started = candidate_transport &&
                        candidate_transport->Start(
                            [weak_self, weak_transmission, candidate_generation,
                             transport_registration](
                                ppp::p2p::P2PDatagramReceiveStatus status,
                                const boost::asio::ip::udp::endpoint& sender,
                                const std::uint8_t* packet, int packet_size) noexcept {
                                auto base = weak_self.lock();
                                auto self = std::dynamic_pointer_cast<VEthernetExchanger>(base);
                                auto transmission = weak_transmission.lock();
                                if (self && transmission) {
                                    self->HandleP2PDatagram(
                                        transmission, candidate_generation,
                                        transport_registration,
                                        status, sender, packet, packet_size);
                                }
                            });
                    const auto bound = started
                        ? candidate_transport->LocalEndpoint()
                        : boost::asio::ip::udp::endpoint();
                    boost::asio::ip::address candidate_address;
                    std::shared_ptr<ClientNetworkInterface> underlying;
#if defined(_IPHONE)
                    candidate_address = bound.address();
#elif defined(_ANDROID)
                    const auto remote_endpoint = transmission->GetRemoteEndPoint();
                    if (started && context) {
                        candidate_address = ppp::p2p::GetProtectedP2PRouteAddress(
                            *context, protector, boost::asio::ip::udp::endpoint(
                                remote_endpoint.address(), remote_endpoint.port()));
                    }
#else
                    underlying = switcher
                        ? switcher->GetUnderlyingNetworkInterface()
                        : nullptr;
                    if (underlying) {
                        candidate_address = underlying->IPAddress;
                    }
#endif
                    const boost::asio::ip::udp::endpoint host_candidate(
                        candidate_address, bound.port());
                    uint32_t local_virtual_ip = 0;
                    if (switcher) {
                        std::shared_ptr<ppp::tap::ITap> tap = switcher->GetTap();
                        if (NULLPTR != tap) {
                            local_virtual_ip = tap->IPAddress;
                        }
                    }
                    ppp::app::protocol::P2PEndpointCandidate candidate;
                    const std::string candidate_endpoint =
                        ppp::app::P2PEndpointToString(host_candidate);
                    candidate.endpoint.assign(
                        candidate_endpoint.data(), candidate_endpoint.size());
                    candidate.source = "host";

                    // Host-only first; STUN is async so register never blocks.
                    ppp::vector<ppp::app::protocol::P2PEndpointCandidate> gathered;
                    if (!candidate.endpoint.empty()) {
                        gathered.emplace_back(candidate);
                    }
                    // Add verified global IPv6 addresses from the physical
                    // interface. They share the protected transport port and
                    // are advertised alongside the legacy IPv4 host candidate.
                    if (underlying && bound.port() != 0) {
                        for (const auto& address : underlying->IPv6Addresses) {
                            if (!address.is_v6() || address.is_unspecified() ||
                                address.is_loopback() || address.is_multicast() ||
                                (address.is_v6() && address.to_v6().is_link_local())) continue;
                            const auto value = ppp::app::P2PEndpointToString(
                                boost::asio::ip::udp::endpoint(address, bound.port()));
                            if (value.empty()) continue;
                            ppp::app::protocol::P2PEndpointCandidate v6_candidate;
                            v6_candidate.endpoint.assign(value.data(), value.size());
                            v6_candidate.source = "host-v6";
                            if (std::find_if(gathered.begin(), gathered.end(),
                                [&v6_candidate](const auto& item) {
                                    return item.endpoint == v6_candidate.endpoint;
                                }) == gathered.end()) gathered.emplace_back(std::move(v6_candidate));
                            if (gathered.size() >= 2) break;
                        }
                    }

                    std::shared_ptr<ppp::p2p::IP2PDatagramTransport> previous_transport;
                    bool registered = false;
                    if (!gathered.empty() && local_virtual_ip != 0) {
                        request.P2P.enabled = true;
                        request.P2P.mode = configuration->p2p.mode;
                        request.P2P.action = "register";
                        request.P2P.supported_versions = {1, 2};
                        request.P2P.virtual_ip = local_virtual_ip;
                        request.P2P.candidates = gathered;
                        {
                            std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                            if (!disposed_.load(std::memory_order_acquire) &&
                                candidate_generation ==
                                    p2p_offer_generation_.load(std::memory_order_acquire) && p2p_candidate_revision_ != UINT64_MAX) {
                                previous_transport = std::move(p2p_candidate_transport_);
                                request.P2P.candidate_revision = ++p2p_candidate_revision_;
                                p2p_candidate_history_.clear();
                                p2p_candidate_history_[p2p_candidate_revision_] = request.P2P.candidates;
                                if (!p2p_only) p2p_v2_selected_ = false;
                                ResetP2PV2Peers(candidate_generation, !p2p_only);
                                p2p_next_stun_refresh_ms_ = 0;
                                p2p_registered_candidates_ = request.P2P.candidates;
                                p2p_registered_transmission_ = transmission;
                                p2p_candidate_transport_ = candidate_transport;
                                p2p_local_candidate_ = host_candidate;
                                p2p_peer_candidate_ = {};
                                if (!p2p_only) p2p_peer_virtual_ip_ = 0;
                                p2p_last_heartbeat_tx_ms_ = 0;
                                p2p_heartbeat_misses_ = 0;
                                p2p_suspect_since_ms_ = 0;
                                p2p_migrate_started_ms_ = 0;
                                p2p_direct_data_path_.Reset(candidate_generation);
                                p2p_transport_registration_id_ = transport_registration;
                                p2p_registered_virtual_ip_ = request.P2P.virtual_ip;
                                const auto cached = p2p_zero_rtt_cache_.Lookup(local_virtual_ip);
                                if (cached.valid && !cached.peer_endpoint.address().is_unspecified()) {
                                    p2p_peer_candidate_ = cached.peer_endpoint;
                                    ppp::telemetry::Count("p2p.zero_rtt.hit", 1);
                                }
                                registered = true;
                            }
                        }
                    }
                    if (previous_transport) {
                        previous_transport->Close();
                    }
                    if (!registered) {
                        request.P2P.Clear();
                        if (candidate_transport) {
                            candidate_transport->Close();
                        }
                        std::lock_guard<std::mutex> scope(runtime_state_mutex_);
                        if (!disposed_.load(std::memory_order_acquire) &&
                            candidate_generation ==
                                p2p_offer_generation_.load(std::memory_order_acquire)) {
                            p2p_state_.store(ppp::p2p::P2PState::Unavailable, std::memory_order_relaxed);
                        }
                        ppp::telemetry::Count("p2p.candidate_gather.fail", 1);
                    }
                    else if (!configuration->p2p.stun_servers.empty() && bound.port() != 0) {
                        StartP2PStunGatherAsync(
                            transmission, candidate_generation, transport_registration,
                            local_virtual_ip, configuration->p2p.stun_servers);
                    }
                }
                else if (configuration->p2p.enabled) {
                    ppp::telemetry::Log(Level::kInfo, "p2p", "direct registration suppressed reason=%s", p2p_capability.reason);
                }

                if (!p2p_only && !configuration->client.peer_route_announce.empty()) {
                    request.PeerRouteAnnounce.enabled = true;
                    request.PeerRouteAnnounce.action = "register";
                    for (const auto& item : configuration->client.peer_route_announce) {
                        ppp::app::protocol::PeerPrefixRouteEntry entry;
                        entry.network = item.network;
                        entry.prefix = item.prefix;
                        request.PeerRouteAnnounce.prefixes.emplace_back(std::move(entry));
                    }
                }

                if (!request.HasAny()) {
                    return true;
                }

                InformationEnvelope envelope;
                envelope.Base.Clear();
                envelope.Extensions = request;
                envelope.ExtendedJson = request.ToJson();
                return DoInformation(transmission, envelope, y);
            }

            bool VEthernetExchanger::AuthenticatePlainTransport(
                const ITransmissionPtr& transmission,
                YieldContext& y) noexcept {
                using ppp::app::protocol::TransportAuthCarrier;
                using ppp::app::protocol::TransportAuthControl;
                using ppp::app::protocol::TransportAuthInitiator;
                using ppp::app::protocol::TransportAuthNegotiationContext;

                const auto fail = [&transmission](
                    ppp::diagnostics::ErrorCode error) noexcept -> bool {
                    ppp::diagnostics::SetLastErrorCode(error);
                    ppp::telemetry::Log(Level::kInfo, "transport_auth",
                        "client authentication failed stage=protocol error=%d transmission=%u",
                        static_cast<int>(error), transmission ? 1u : 0u);
                    if (transmission) {
                        transmission->Dispose();
                    }
                    return false;
                };
                if (!transmission) {
                    return fail(ppp::diagnostics::ErrorCode::SessionAuthFailed);
                }

                TransportAuthNegotiationContext context;
                const auto kind = transmission->GetTransportCarrierKind();
                if (kind == ppp::transmissions::AuthenticatedCarrierKind::Tcp) {
                    context.carrier = TransportAuthCarrier::Tcp;
                }
                elif(kind == ppp::transmissions::AuthenticatedCarrierKind::WebSocket) {
                    context.carrier = TransportAuthCarrier::WebSocket;
                }
                else {
                    return fail(ppp::diagnostics::ErrorCode::SessionAuthFailed);
                }
                ppp::p2p::Int128ToBytes(GetId(), context.session_id.data());

                std::array<std::uint8_t, 16> random_token{};
                SessionResumeArrayCleanser random_token_cleanser(random_token);
                if (RAND_bytes(random_token.data(), static_cast<int>(random_token.size())) != 1) {
                    return fail(ppp::diagnostics::ErrorCode::SessionAuthFailed);
                }
                const ppp::string encoded_token = EncodeSessionResumeHex(random_token);
                context.token.assign(encoded_token.data(), encoded_token.size());

                AppConfigurationPtr configuration = GetConfiguration();
                TransportAuthInitiator initiator(
                    configuration ? configuration->transport_auth_keyring : nullptr,
                    context);
                const auto send_control = [this, &transmission, &y](
                    const TransportAuthControl& control) noexcept -> bool {
                    InformationEnvelope envelope;
                    envelope.Base.Clear();
                    envelope.Extensions.TransportAuth = control;
                    envelope.ExtendedJson = envelope.Extensions.ToJson();
                    return DoInformation(transmission, envelope, y);
                };
                const auto read_control = [&transmission, &y](
                    TransportAuthControl& control) noexcept -> bool {
                    InformationEnvelope envelope;
                    if (!ReadInformation(transmission, envelope, y)) {
                        return false;
                    }
                    control = envelope.Extensions.TransportAuth;
                    envelope.Extensions.TransportAuth.Clear();
                    if (!control.HasAny() || envelope.Extensions.HasAny()) {
                        ppp::diagnostics::SetLastErrorCode(
                            ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid);
                        return false;
                    }
                    return true;
                };

                TransportAuthControl advertisement;
                if (!initiator.CreateAdvertisement(advertisement) ||
                    !send_control(advertisement)) {
                    return fail(ppp::diagnostics::ErrorCode::SessionAuthFailed);
                }

                TransportAuthControl selection;
                TransportAuthControl proof;
                if (!read_control(selection)) {
                    const auto error = ppp::diagnostics::GetLastErrorCode() ==
                        ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid
                        ? ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid
                        : ppp::diagnostics::ErrorCode::SessionAuthFailed;
                    return fail(error);
                }
                if (!initiator.ConsumeSelection(selection, proof) ||
                    !send_control(proof)) {
                    return fail(ppp::diagnostics::ErrorCode::SessionAuthFailed);
                }

                TransportAuthControl acknowledgement;
                if (!read_control(acknowledgement)) {
                    const auto error = ppp::diagnostics::GetLastErrorCode() ==
                        ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid
                        ? ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid
                        : ppp::diagnostics::ErrorCode::SessionAuthFailed;
                    return fail(error);
                }
                ppp::cryptography::noise::NoisePskHandshakeResult result;
                if (!initiator.ConsumeAcknowledgement(acknowledgement) ||
                    !initiator.TakeNoiseResult(result) ||
                    !transmission->InstallNoiseAuthenticatedCarrierBinding(
                        std::move(result))) {
                    return fail(ppp::diagnostics::ErrorCode::SessionAuthFailed);
                }
                // v2.2.0: acknowledgement fully received and verified in the
                // legacy encoding; install the AEAD record protectors (now section 9).
                if (!transmission->InstallRecordProtectorsFromHandshake()) {
                    return fail(ppp::diagnostics::ErrorCode::SessionAuthFailed);
                }
                return true;
            }

            void VEthernetExchanger::ClearSessionResumeState() noexcept {
                session_resume_pending_.Clear();
                session_resume_root_.Clear();
                session_resume_id_.fill(0);
                session_resume_generation_ = 0;
                session_resume_armed_ = false;
            }

            bool VEthernetExchanger::SendSessionResumeControl(
                const ITransmissionPtr& transmission,
                const SessionResumeTranscriptFields& fields,
                const SessionResumeProof& proof,
                YieldContext& y) noexcept {
                SessionResumeControl control;
                control.action = fields.action;
                control.capabilities = fields.capabilities;
                control.session_id = EncodeSessionResumeHex(fields.session_id);
                control.generation = fields.generation;
                control.client_nonce = EncodeSessionResumeHex(fields.client_nonce);
                if (fields.action != SessionResumeAction::ResumeRequest &&
                    fields.action != SessionResumeAction::GenerationSync) {
                    control.server_nonce = EncodeSessionResumeHex(fields.server_nonce);
                }
                if (fields.action != SessionResumeAction::Accepted) {
                    control.candidate_binding = EncodeSessionResumeHex(fields.candidate_binding);
                }
                control.proof = EncodeSessionResumeHex(proof);
                if (!control.Valid()) {
                    return ppp::diagnostics::SetLastError(
                        ppp::diagnostics::ErrorCode::ProtocolEncodeFailed);
                }

                InformationEnvelope envelope;
                envelope.Base.Clear();
                envelope.Extensions.SessionResume = control;
                envelope.ExtendedJson = envelope.Extensions.ToJson();
                return DoInformation(transmission, envelope, y);
            }

            bool VEthernetExchanger::AcceptFreshSessionResumeOffer(
                const ITransmissionPtr& transmission,
                const InformationEnvelope& offer,
                YieldContext& y) noexcept {
                SessionResumeId offered_id{};
                SessionResumeArrayCleanser offered_id_cleanser(offered_id);
                SessionResumeNonce server_nonce{};
                SessionResumeArrayCleanser server_nonce_cleanser(server_nonce);
                SessionResumeId expected_id{};
                ppp::p2p::Int128ToBytes(GetId(), expected_id.data());
                if (!transmission || !IsClientSessionRecoveryCarrierEligible(
                        transmission->GetAuthenticatedCarrierKind(),
                        transmission->GetAuthenticatedCarrierMethod(),
                        transmission->IsAuthenticatedCarrierBindingActive(),
                        transmission->HasAuthenticatedSessionExporter()) ||
                    !DecodeFreshSessionResumeOffer(
                        offer.Extensions.SessionResume, offered_id, server_nonce) ||
                    offered_id != expected_id) {
                    ClearSessionResumeState();
                    return ppp::diagnostics::SetLastError(
                        ppp::diagnostics::ErrorCode::SessionAuthFailed);
                }

                SessionResumeExporter exporter =
                    [transmission](const char* label, const std::uint8_t* context,
                        std::size_t context_length, std::uint8_t* output,
                        std::size_t output_length) noexcept -> bool {
                        return transmission->ExportAuthenticatedSessionKey(
                            label, context, context_length, output, output_length);
                    };
                SessionResumeSecret candidate_root;
                if (!ppp::app::protocol::DeriveSessionResumeRetainedRoot(
                        exporter, expected_id, candidate_root)) {
                    ClearSessionResumeState();
                    return ppp::diagnostics::SetLastError(
                        ppp::diagnostics::ErrorCode::SessionAuthFailed);
                }

                session_resume_pending_.Clear();
                session_resume_pending_.active = true;
                session_resume_pending_.fields.action = SessionResumeAction::Accepted;
                session_resume_pending_.fields.capabilities =
                    SessionResumeControl::CapabilityV1;
                session_resume_pending_.fields.session_id = expected_id;
                session_resume_pending_.fields.server_nonce = server_nonce;
                if (!ppp::app::protocol::GenerateSessionResumeNonce(
                        session_resume_pending_.fields.client_nonce) ||
                    !ppp::app::protocol::ComputeSessionResumeProof(
                        candidate_root, session_resume_pending_.fields,
                        session_resume_pending_.proof)) {
                    ClearSessionResumeState();
                    return ppp::diagnostics::SetLastError(
                        ppp::diagnostics::ErrorCode::SessionAuthFailed);
                }

                const bool sent = SendSessionResumeControl(
                    transmission, session_resume_pending_.fields,
                    session_resume_pending_.proof, y);
                session_resume_pending_.Clear();
                if (!sent) {
                    ClearSessionResumeState();
                    return false;
                }

                session_resume_root_ = std::move(candidate_root);
                session_resume_id_ = expected_id;
                session_resume_generation_ = 1;
                session_resume_armed_ = true;
                return true;
            }

            VEthernetExchanger::SessionResumeNegotiationResult
            VEthernetExchanger::NegotiateSessionResume(
                const ITransmissionPtr& transmission,
                InformationEnvelope& initial_information,
                bool& has_initial_information,
                YieldContext& y) noexcept {
                has_initial_information = false;
                AppConfigurationPtr configuration = GetConfiguration();
                const bool recovery_carrier_eligible = transmission &&
                    IsClientSessionRecoveryCarrierEligible(
                        transmission->GetAuthenticatedCarrierKind(),
                        transmission->GetAuthenticatedCarrierMethod(),
                        transmission->IsAuthenticatedCarrierBindingActive(),
                        transmission->HasAuthenticatedSessionExporter());
                const ClientSessionResumePreamble preamble =
                    SelectClientSessionResumePreamble(configuration &&
                        configuration->client.session_resume.enabled,
                        switcher_ && switcher_->IsVNet(),
                        recovery_carrier_eligible,
                        session_resume_armed_, session_resume_root_.IsSet());
                if (preamble == ClientSessionResumePreamble::Legacy) {
                    ClearSessionResumeState();
                    return SessionResumeNegotiationResult::Fresh;
                }

                SessionResumeId expected_id{};
                ppp::p2p::Int128ToBytes(GetId(), expected_id.data());
                if (!session_resume_armed_ || !session_resume_root_.IsSet()) {
                    ClearSessionResumeState();
                    if (!ReadInformation(transmission, initial_information, y)) {
                        ClearSessionResumeState();
                        return SessionResumeNegotiationResult::Failed;
                    }
                    has_initial_information = true;

                    SessionResumeId offered_id{};
                    SessionResumeArrayCleanser offered_id_cleanser(offered_id);
                    SessionResumeNonce server_nonce{};
                    SessionResumeArrayCleanser server_nonce_cleanser(server_nonce);
                    if (!initial_information.Extensions.SessionResume.HasAny() ||
                        !DecodeFreshSessionResumeOffer(
                            initial_information.Extensions.SessionResume,
                            offered_id, server_nonce) || offered_id != expected_id) {
                        ClearSessionResumeState();
                        return SessionResumeNegotiationResult::Fresh;
                    }
                    if (!AcceptFreshSessionResumeOffer(
                            transmission, initial_information, y)) {
                        return SessionResumeNegotiationResult::Failed;
                    }
                    return SessionResumeNegotiationResult::Fresh;
                }

                if (session_resume_id_ != expected_id) {
                    ClearSessionResumeState();
                    return SessionResumeNegotiationResult::Fresh;
                }

                SessionResumeExporter exporter =
                    [transmission](const char* label, const std::uint8_t* context,
                        std::size_t context_length, std::uint8_t* output,
                        std::size_t output_length) noexcept -> bool {
                        return transmission->ExportAuthenticatedSessionKey(
                            label, context, context_length, output, output_length);
                    };
                SessionResumeCandidateBinding candidate_binding{};
                SessionResumeArrayCleanser candidate_binding_cleanser(candidate_binding);
                if (!ppp::app::protocol::DeriveSessionResumeCandidateBinding(
                        exporter, expected_id, candidate_binding)) {
                    ClearSessionResumeState();
                    return ppp::diagnostics::SetLastError(
                        ppp::diagnostics::ErrorCode::SessionAuthFailed,
                        SessionResumeNegotiationResult::Failed);
                }

                const auto terminal_failure = [this](
                    ppp::diagnostics::ErrorCode error) noexcept {
                    ClearSessionResumeState();
                    ppp::diagnostics::SetLastErrorCode(error);
                    return SessionResumeNegotiationResult::Failed;
                };
                unsigned int generation_sync_count = 0;
                for (;;) {
                    session_resume_pending_.Clear();
                    session_resume_pending_.active = true;
                    session_resume_pending_.fields.action =
                        SessionResumeAction::ResumeRequest;
                    session_resume_pending_.fields.capabilities =
                        SessionResumeControl::CapabilityV1;
                    session_resume_pending_.fields.session_id = expected_id;
                    session_resume_pending_.fields.generation =
                        session_resume_generation_;
                    session_resume_pending_.fields.candidate_binding =
                        candidate_binding;
                    if (!ppp::app::protocol::GenerateSessionResumeNonce(
                            session_resume_pending_.fields.client_nonce) ||
                        !ppp::app::protocol::ComputeSessionResumeProof(
                            session_resume_root_, session_resume_pending_.fields,
                            session_resume_pending_.proof)) {
                        return terminal_failure(
                            ppp::diagnostics::ErrorCode::SessionAuthFailed);
                    }
                    if (!SendSessionResumeControl(
                            transmission, session_resume_pending_.fields,
                            session_resume_pending_.proof, y)) {
                        session_resume_pending_.Clear();
                        return SessionResumeNegotiationResult::Failed;
                    }

                    InformationEnvelope response;
                    if (!ReadInformation(transmission, response, y)) {
                        session_resume_pending_.Clear();
                        if (IsTerminalSessionResumeError(
                                ppp::diagnostics::GetLastErrorCode())) {
                            ClearSessionResumeState();
                        }
                        return SessionResumeNegotiationResult::Failed;
                    }
                    const SessionResumeControl& control =
                        response.Extensions.SessionResume;
                    if (!control.HasAny()) {
                        session_resume_pending_.Clear();
                        ClearSessionResumeState();
                        initial_information = response;
                        has_initial_information = true;
                        return SessionResumeNegotiationResult::Fresh;
                    }

                    if (control.action == SessionResumeAction::Offer ||
                        IsBareSessionResumeReject(control)) {
                        const bool rejected = IsBareSessionResumeReject(control);
                        session_resume_pending_.Clear();
                        ClearSessionResumeState();
                        if (rejected) {
                            if (!ReadInformation(
                                    transmission, response, y)) {
                                return SessionResumeNegotiationResult::Failed;
                            }
                            if (!response.Extensions.SessionResume.HasAny()) {
                                initial_information = response;
                                has_initial_information = true;
                                return SessionResumeNegotiationResult::Fresh;
                            }
                        }

                        SessionResumeId offered_id{};
                        SessionResumeArrayCleanser offered_id_cleanser(offered_id);
                        SessionResumeNonce server_nonce{};
                        SessionResumeArrayCleanser server_nonce_cleanser(server_nonce);
                        if (!DecodeFreshSessionResumeOffer(
                                response.Extensions.SessionResume,
                                offered_id, server_nonce) ||
                            offered_id != expected_id) {
                            return terminal_failure(
                                ppp::diagnostics::ErrorCode::SessionAuthFailed);
                        }
                        initial_information = response;
                        has_initial_information = true;
                        if (!AcceptFreshSessionResumeOffer(
                                transmission, response, y)) {
                            return SessionResumeNegotiationResult::Failed;
                        }
                        return SessionResumeNegotiationResult::Fresh;
                    }

                    SessionResumePendingAttempt authenticated_response;
                    if (!DecodeAuthenticatedSessionResumeControl(
                            control, authenticated_response)) {
                        return terminal_failure(
                            ppp::diagnostics::ErrorCode::SessionAuthFailed);
                    }
                    const SessionResumeTranscriptFields& request =
                        session_resume_pending_.fields;
                    const SessionResumeTranscriptFields& received =
                        authenticated_response.fields;
                    const bool same_request =
                        received.session_id == request.session_id &&
                        received.client_nonce == request.client_nonce &&
                        received.candidate_binding == request.candidate_binding;

                    if (received.action == SessionResumeAction::GenerationSync) {
                        if (!same_request || generation_sync_count != 0 ||
                            !ppp::app::protocol::VerifySessionResumeProof(
                                session_resume_root_, received,
                                authenticated_response.proof)) {
                            return terminal_failure(
                                ppp::diagnostics::ErrorCode::SessionAuthFailed);
                        }
                        ++generation_sync_count;
                        session_resume_generation_ = received.generation;
                        session_resume_pending_.Clear();
                        continue;
                    }

                    if (received.action == SessionResumeAction::Reject) {
                        const bool authenticated = same_request &&
                            received.generation == request.generation &&
                            ppp::app::protocol::VerifySessionResumeProof(
                                session_resume_root_, received,
                                authenticated_response.proof);
                        (void)authenticated;
                        return terminal_failure(
                            ppp::diagnostics::ErrorCode::SessionAuthFailed);
                    }

                    if (received.action != SessionResumeAction::ResumeAccept ||
                        !same_request || received.generation != request.generation ||
                        !ppp::app::protocol::VerifySessionResumeProof(
                            session_resume_root_, received,
                            authenticated_response.proof) ||
                        request.generation ==
                            std::numeric_limits<std::uint64_t>::max()) {
                        return terminal_failure(
                            ppp::diagnostics::ErrorCode::SessionAuthFailed);
                    }

                    const std::uint64_t request_generation = request.generation;
                    session_resume_pending_.Clear();
                    session_resume_pending_.active = true;
                    session_resume_pending_.fields = received;
                    session_resume_pending_.fields.action =
                        SessionResumeAction::ResumeConfirm;
                    if (!ppp::app::protocol::ComputeSessionResumeProof(
                            session_resume_root_, session_resume_pending_.fields,
                            session_resume_pending_.proof)) {
                        return terminal_failure(
                            ppp::diagnostics::ErrorCode::SessionAuthFailed);
                    }
                    if (!SendSessionResumeControl(
                            transmission, session_resume_pending_.fields,
                            session_resume_pending_.proof, y)) {
                        session_resume_pending_.Clear();
                        return SessionResumeNegotiationResult::Failed;
                    }

                    InformationEnvelope committed_envelope;
                    if (!ReadInformation(
                            transmission, committed_envelope, y)) {
                        session_resume_pending_.Clear();
                        if (IsTerminalSessionResumeError(
                                ppp::diagnostics::GetLastErrorCode())) {
                            ClearSessionResumeState();
                        }
                        return SessionResumeNegotiationResult::Failed;
                    }
                    SessionResumePendingAttempt committed;
                    if (!DecodeAuthenticatedSessionResumeControl(
                            committed_envelope.Extensions.SessionResume,
                            committed) ||
                        committed.fields.action !=
                            SessionResumeAction::ResumeCommitted ||
                        committed.fields.session_id !=
                            session_resume_pending_.fields.session_id ||
                        committed.fields.client_nonce !=
                            session_resume_pending_.fields.client_nonce ||
                        committed.fields.server_nonce !=
                            session_resume_pending_.fields.server_nonce ||
                        committed.fields.candidate_binding !=
                            session_resume_pending_.fields.candidate_binding ||
                        committed.fields.generation != request_generation + 1 ||
                        !ppp::app::protocol::VerifySessionResumeProof(
                            session_resume_root_, committed.fields,
                            committed.proof)) {
                        return terminal_failure(
                            ppp::diagnostics::ErrorCode::SessionAuthFailed);
                    }

                    session_resume_generation_ = committed.fields.generation;
                    session_resume_armed_ = true;
                    session_resume_pending_.Clear();
                    return SessionResumeNegotiationResult::Resumed;
                }
            }

            bool VEthernetExchanger::ApplyPreDataInformation(
                const ITransmissionPtr& transmission,
                const InformationEnvelope& information,
                YieldContext& y) noexcept {
                InformationEnvelope ordinary = information;
                ordinary.Extensions.SessionResume.Clear();
                ordinary.ExtendedJson = ordinary.Extensions.HasAny()
                    ? ordinary.Extensions.ToJson() : ppp::string();
                return OnInformation(transmission, ordinary, y);
            }

            /** @brief Disposes and releases all owned runtime objects. */
            void VEthernetExchanger::Finalize() noexcept {
                /** @brief One-shot guard: only the first caller proceeds with cleanup. */
                if (disposed_.exchange(true, std::memory_order_acq_rel)) {
                    return;
                }
                multipath_paths_.Stop();
                {
                    std::lock_guard<std::mutex> lock(multipath_reconnect_mutex_);
                    if (multipath_reconnect_timer_) Socket::Cancel(*multipath_reconnect_timer_);
                }
                {
                    std::lock_guard<std::mutex> lock(multipath_session_mutex_);
                    multipath_ticket_ = ppp::app::multipath::SessionTicket();
                    multipath_create_request_id_.clear();
                    multipath_query_pending_create_ = false;
                }
                {
                    std::lock_guard<std::mutex> lock(multipath_primary_mutex_);
                    multipath_primary_transmission_.reset();
                    multipath_primary_mux_channel_.reset();
                    multipath_primary_path_id_.clear();
                    multipath_primary_mux_attached_.store(false, std::memory_order_release);
                }
                {
                    std::lock_guard<std::mutex> lock(multipath_link_attempts_mutex_);
                    multipath_link_attempts_.clear();
                }
                ClearSessionResumeState();
                {
                    std::lock_guard<std::mutex> scope(runtime_state_mutex_);
                    p2p_state_.store(ppp::p2p::P2PState::Disabled, std::memory_order_relaxed);
                }
                const uint64_t p2p_generation = ++p2p_offer_generation_;
                p2p_offer_session_.AdvanceGeneration(p2p_generation);
                ResetP2PCandidateTransport();

                ITransmissionPtr transmission;
                DeadlineTimerTable deadline_timers;
                std::shared_ptr<vmux::vmux_net> mux;

                /** @brief Atomically swaps internal tables/resources before releasing outside lock. */
                for (;;) {
                    SynchronizedObjectScope scope(syncobj_);

                    deadline_timers = std::move(deadline_timers_);
                    deadline_timers_.clear();

                    mux_vlan_ = 0;
                    mux = mux_coordinator_->Take();
                    transmission = std::move(transmission_);
                    break;
                }

                static_echo_.StaticEchoClean();
                if (NULLPTR != transmission) {
                    transmission->Dispose();
                }

                for (auto&& [_, deadline_timer] : deadline_timers) {
                    ppp::net::Socket::Cancel(*deadline_timer);
                }

                frp_registry_->ReleaseAll();
                datagram_manager_->Release();

                ppp::telemetry::Log(Level::kInfo, "client_exchanger", "exchanger finalized");

                if (NULLPTR != mux) {
                    mux->close_exec();
                }
            }

            /** @brief Posts exchanger finalization to execution context. */
            void VEthernetExchanger::Dispose() noexcept {
                auto self = shared_from_this();
                std::shared_ptr<boost::asio::io_context> context = GetContext();
                StrandPtr strand = owner_strand_;
                auto finalize = [self, this, context, strand]() noexcept {
                    Finalize();
                };
                if (strand) {
                    boost::asio::dispatch(*strand, std::move(finalize));
                }
                else {
                    boost::asio::dispatch(*context, std::move(finalize));
                }
            }

            template <typename TTransmission>
            typename std::enable_if<std::is_base_of<ITransmission, TTransmission>::value, std::shared_ptr<TTransmission>>::type
            VEthernetExchanger::NewWebsocketTransmission(
                const ContextPtr& context,
                const StrandPtr& strand,
                const std::shared_ptr<boost::asio::ip::tcp::socket>& socket,
                const ppp::string& host,
                const ppp::string& path) noexcept {

                std::shared_ptr<ppp::configurations::AppConfiguration> configuration = GetConfiguration();
                if (NULLPTR == configuration) {
                    return NULLPTR;
                }

                auto transmission = make_shared_object<TTransmission>(context, strand, socket, configuration);
                if (NULLPTR == transmission) {
                    return NULLPTR;
                }

                if (host.size() > 0 && path.size() > 0) {
                    transmission->Host = host;
                    transmission->Path = path;
                }

                return transmission;
            }

            template std::shared_ptr<IWebsocketTransmission> VEthernetExchanger::NewWebsocketTransmission<IWebsocketTransmission>(
                const ContextPtr& context,
                const StrandPtr& strand,
                const std::shared_ptr<boost::asio::ip::tcp::socket>& socket,
                const ppp::string& host,
                const ppp::string& path) noexcept;

            template std::shared_ptr<ISslWebsocketTransmission> VEthernetExchanger::NewWebsocketTransmission<ISslWebsocketTransmission>(
                const ContextPtr& context,
                const StrandPtr& strand,
                const std::shared_ptr<boost::asio::ip::tcp::socket>& socket,
                const ppp::string& host,
                const ppp::string& path) noexcept;

            /** @brief Creates a transport object based on selected protocol type. */
            VEthernetExchanger::ITransmissionPtr VEthernetExchanger::NewTransmission(
                const ContextPtr&                                                   context,
                const StrandPtr&                                                    strand,
                const std::shared_ptr<boost::asio::ip::tcp::socket>&                socket,
                ProtocolType                                                        protocol_type,
                const ppp::string&                                                  host,
                const ppp::string&                                                  path,
                ppp::transmissions::TcpTransmissionRole                             role) noexcept {

                ITransmissionPtr transmission;
                if (protocol_type == ProtocolType::ProtocolType_Http ||
                    protocol_type == ProtocolType::ProtocolType_WebSocket) {
                    transmission = NewWebsocketTransmission<IWebsocketTransmission>(context, strand, socket, host, path);
                }
                elif(protocol_type == ProtocolType::ProtocolType_HttpSSL ||
                    protocol_type == ProtocolType::ProtocolType_WebSocketSSL) {
                    transmission = NewWebsocketTransmission<ISslWebsocketTransmission>(context, strand, socket, host, path);
                }
                else {
                    std::shared_ptr<ppp::configurations::AppConfiguration> configuration = GetConfiguration();
                    transmission = make_shared_object<ITcpipTransmission>(context, strand, socket, configuration, role);
                }

                if (NULLPTR != transmission) {
                    transmission->QoS = switcher_->GetQoS();
                    std::atomic_store(&transmission->Statistics, switcher_->GetStatistics());
                    ppp::telemetry::Log(Level::kDebug, "client_exchanger", "transmission created: protocol=%d role=%s",
                        (int)protocol_type,
                        TransmissionRoleName(role));
                }

                return transmission;
            }

            /** @brief Creates and configures an asynchronous TCP socket. */
            std::shared_ptr<boost::asio::ip::tcp::socket> VEthernetExchanger::NewAsynchronousSocket(const ContextPtr& context, const StrandPtr& strand, const boost::asio::ip::tcp& protocol, ppp::coroutines::YieldContext& y) noexcept {
                if (disposed_.load(std::memory_order_acquire)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionDisposed, std::shared_ptr<boost::asio::ip::tcp::socket>(NULLPTR));
                }

                if (!context) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::RuntimeIoContextMissing, std::shared_ptr<boost::asio::ip::tcp::socket>(NULLPTR));
                }

                std::shared_ptr<boost::asio::ip::tcp::socket> socket = strand ?
                    make_shared_object<boost::asio::ip::tcp::socket>(*strand) : make_shared_object<boost::asio::ip::tcp::socket>(*context);
                if (!socket) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::MemoryAllocationFailed, std::shared_ptr<boost::asio::ip::tcp::socket>(NULLPTR));
                }

                std::shared_ptr<ppp::configurations::AppConfiguration> configuration = GetConfiguration();
                if (!configuration) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::AppConfigurationMissing, std::shared_ptr<boost::asio::ip::tcp::socket>(NULLPTR));
                }

                if (!ppp::coroutines::asio::async_open(y, *socket, protocol)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SocketOpenFailed, std::shared_ptr<boost::asio::ip::tcp::socket>(NULLPTR));
                }

                Socket::SetWindowSizeIfNotZero(socket->native_handle(), configuration->tcp.cwnd, configuration->tcp.rwnd);
                Socket::AdjustSocketOptional(*socket, protocol == boost::asio::ip::tcp::v4(),
                    configuration->tcp.fast_open,
                    configuration->tcp.turbo || configuration->mux.intent.enabled);
                return socket;
            }

            /** @brief Resolves, validates, and caches the remote server endpoint. */
            bool VEthernetExchanger::GetRemoteEndPoint(YieldContext* y, ppp::string& hostname, ppp::string& address, ppp::string& path, int& port, ProtocolType& protocol_type, ppp::string& server, boost::asio::ip::tcp::endpoint& remoteEP) noexcept {
                if (disposed_.load(std::memory_order_acquire)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionDisposed);
                }

                if (server_url_.port > IPEndPoint::MinPort && server_url_.port <= IPEndPoint::MaxPort) {
                    remoteEP      = server_url_.remoteEP;
                    hostname      = server_url_.hostname;
                    address       = server_url_.address;
                    path          = server_url_.path;
                    server        = server_url_.server;
                    port          = server_url_.port;
                    protocol_type = server_url_.protocol_type;
                    return true;
                }

                std::shared_ptr<ppp::configurations::AppConfiguration> configuration = GetConfiguration();
                if (!configuration) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::AppConfigurationMissing);
                }

                ppp::string& client_server_string = configuration->client.server;
                if (client_server_string.empty()) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::NetworkAddressInvalid);
                }

                std::shared_ptr<ppp::transmissions::proxys::IForwarding> forwarding = switcher_->GetForwarding(); ;
                if (NULLPTR != forwarding) {
                    ppp::string abs_url;
                    server = UriAuxiliary::Parse(client_server_string, hostname, address, path, port, protocol_type, &abs_url, *y, false);
                }
                else {
                    server = UriAuxiliary::Parse(client_server_string, hostname, address, path, port, protocol_type, *y);
                }

                if (server.empty()) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::NetworkAddressInvalid);
                }

                if (hostname.empty()) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::NetworkAddressInvalid);
                }

                ppp::telemetry::Count("client_exchanger.dns.resolve", 1);
                ppp::telemetry::Log(Level::kDebug, "client_exchanger", "dns resolved: %s", hostname.c_str());

                if (NULLPTR != forwarding) {
                    ppp::string session_guid = StringAuxiliary::Int128ToGuidString(GetId());
                    ppp::telemetry::SpanScope span("client.proxy.setup", session_guid.c_str());
                    struct ScopedProxySetupHistogram final {
                        std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();

                        ~ScopedProxySetupHistogram() noexcept {
                            int64_t elapsed = static_cast<int64_t>(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start).count());
                            ppp::telemetry::Histogram("client.proxy.setup.us", elapsed);
                        }
                    } proxy_setup_histogram;

                    boost::asio::ip::tcp::endpoint forwarding_to_endpoint = forwarding->GetLocalEndPoint();
                    if (int forwarding_to_port = forwarding_to_endpoint.port(); forwarding_to_port > IPEndPoint::MinPort && forwarding_to_port <= IPEndPoint::MaxPort) {
                        forwarding->SetRemoteEndPoint(hostname, port);
                        port = forwarding_to_port;
                        address = forwarding_to_endpoint.address().to_string();
                        ppp::telemetry::Count("client_exchanger.proxy.setup", 1);
                        ppp::telemetry::Log(Level::kInfo, "client_exchanger", "proxy forwarding setup: %s:%d", hostname.c_str(), port);
                    }
                }

                if (address.empty()) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::NetworkAddressInvalid);
                }

                if (port <= IPEndPoint::MinPort || port > IPEndPoint::MaxPort) {
                    ppp::telemetry::Log(Level::kInfo, "client_exchanger", "network port invalid in GetRemoteEndPoint port=%d server=%s hostname=%s address=%s", port, client_server_string.c_str(), hostname.c_str(), address.c_str());
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::NetworkPortInvalid);
                }

                IPEndPoint ipep(address.data(), port);
                if (IPEndPoint::IsInvalid(ipep)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::NetworkAddressInvalid);
                }

                remoteEP                  = IPEndPoint::ToEndPoint<boost::asio::ip::tcp>(ipep);
                server_url_.remoteEP      = remoteEP;
                server_url_.hostname      = hostname;
                server_url_.address       = address;
                server_url_.path          = path;
                server_url_.server        = server;
                server_url_.port          = port;
                server_url_.protocol_type = protocol_type;
                return true;
            }

            /** @brief Opens a transport connection to current remote endpoint. */
            VEthernetExchanger::ITransmissionPtr VEthernetExchanger::OpenTransmission(const ContextPtr& context, const StrandPtr& strand, YieldContext& y, ppp::transmissions::TcpTransmissionRole role,
                const ppp::function<bool()>& active,
                const ppp::function<void(const ppp::function<void()>&)>& register_cancel) noexcept {
                boost::asio::ip::tcp::endpoint remoteEP;
                ppp::string hostname;
                ppp::string address;
                ppp::string path;
                ppp::string server;
                int port = IPEndPoint::MinPort;
                ProtocolType protocol_type = ProtocolType::ProtocolType_PPP;

                if (!GetRemoteEndPoint(y.GetPtr(), hostname, address, path, port, protocol_type, server, remoteEP)) {
                    return NULLPTR;
                }

                boost::asio::ip::address remoteIP = remoteEP.address();
                if (IPEndPoint::IsInvalid(remoteIP)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::NetworkAddressInvalid, VEthernetExchanger::ITransmissionPtr(NULLPTR));
                }

                int remotePort = remoteEP.port();
                if (remotePort <= IPEndPoint::MinPort || remotePort > IPEndPoint::MaxPort) {
                    ppp::telemetry::Log(Level::kInfo, "client_exchanger", "network port invalid in OpenTransmission remote_port=%d server=%s hostname=%s address=%s", remotePort, server.c_str(), hostname.c_str(), address.c_str());
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::NetworkPortInvalid, VEthernetExchanger::ITransmissionPtr(NULLPTR));
                }

#if defined(_WIN32)
                bool windows_ipv6_route_staged = false;
                if (role == ppp::transmissions::TcpTransmissionRole::Main) {
                    const bool had_takeover = switcher_->HasActiveWindowsIPv6Takeover();
                    boost::asio::ip::tcp::endpoint egress_endpoint = remoteEP;
                    if (const auto forwarding = switcher_->GetForwarding(); forwarding) {
                        egress_endpoint = forwarding->GetProxyEndPoint();
                    }
                    const boost::asio::ip::address egress_address = egress_endpoint.address();
                    const bool proven_external =
                        !IPEndPoint::IsInvalid(egress_address) &&
                        !egress_address.is_unspecified() &&
                        !egress_address.is_multicast() &&
                        !egress_address.is_loopback();
                    const bool staged = switcher_->StageWindowsIPv6Egress(
                        egress_endpoint, proven_external);
                    const bool protected_route = staged && switcher_->EnsureWindowsIPv6Sink();
                    if (protected_route) {
                        windows_ipv6_route_staged = true;
                    }
                    else {
                        switcher_->RollbackWindowsIPv6Egress();
                        // Initial protection is best-effort. Once takeover exists, or an exact
                        // rollback is pending, never connect a candidate without a safe egress.
                        if (had_takeover || switcher_->HasPendingWindowsIPv6Cleanup()) {
                            return ppp::diagnostics::SetLastError(
                                ppp::diagnostics::ErrorCode::RouteAddFailed,
                                VEthernetExchanger::ITransmissionPtr(NULLPTR));
                        }
                    }
                }
#endif
                auto rollback_windows_ipv6_route = [&]() noexcept {
#if defined(_WIN32)
                    if (windows_ipv6_route_staged) {
                        switcher_->RollbackWindowsIPv6Egress();
                        windows_ipv6_route_staged = false;
                    }
#endif
                };

                std::shared_ptr<boost::asio::ip::tcp::socket> socket = NewAsynchronousSocket(context, strand, remoteEP.protocol(), y);
                if (!socket) {
                    rollback_windows_ipv6_route();
                    return NULLPTR;
                }
                if (active && !active()) {
                    rollback_windows_ipv6_route();
                    Socket::Closesocket(socket);
                    return NULLPTR;
                }
                if (register_cancel) {
                    register_cancel([socket]() noexcept { Socket::Closesocket(socket); });
                }

#if defined(_WIN32)
                // Opening the TAP can install its default gateway before the
                // hosted route transaction installs the server bypass. Keep
                // the control transport on the selected physical interface
                // throughout startup and reconnect, independent of that route.
                if (!switcher_->ProxyOnly(nullptr) && remoteIP.is_v4() &&
                    !remoteIP.is_loopback()) {
                    const auto network_interface = switcher_->GetUnderlyingNetworkInterface();
                    if (!network_interface || !ProtectClientUnderlyingSocket(
                            socket->native_handle(), network_interface->Name,
                            network_interface->Index)) {
                        rollback_windows_ipv6_route();
                        Socket::Closesocket(socket);
                        return ppp::diagnostics::SetLastError(
                            ppp::diagnostics::ErrorCode::TunnelProtectionConfigureFailed,
                            VEthernetExchanger::ITransmissionPtr(NULLPTR));
                    }
                    ppp::telemetry::Log(Level::kDebug, "client_exchanger",
                        "control socket protected: physical_interface_index=%d",
                        network_interface->Index);
                }
#endif
#if defined(_LINUX)
                // If IPV4 is not a loop IP address, it needs to be linked to a physical network adapter.
                // IPV6 does not need to be linked, because VPN is IPV4,
                // And IPV6 does not affect the physical layer network communication of the VPN.
                if (!remoteIP.is_loopback()) {
                    auto protector_network = switcher_->GetProtectorNetwork();
                    if (NULLPTR != protector_network) {
                        if (!protector_network->Protect(socket->native_handle(), y)) {
                            rollback_windows_ipv6_route();
                            return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::TunnelProtectionConfigureFailed, VEthernetExchanger::ITransmissionPtr(NULLPTR));
                        }
                    }
                }
#endif

                ppp::telemetry::Count("client_exchanger.connect.attempt", 1);
                ppp::telemetry::Log(Level::kInfo, "client_exchanger", "tcp connecting: %s:%d address=%s", hostname.c_str(), remotePort, remoteIP.to_string().c_str());

                AppConfigurationPtr configuration = GetConfiguration();
                if (NULLPTR == configuration) {
                    rollback_windows_ipv6_route();
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::AppConfigurationMissing, VEthernetExchanger::ITransmissionPtr(NULLPTR));
                }

                static constexpr int ConnectPending = 0;
                static constexpr int ConnectCompleted = 1;
                static constexpr int ConnectTimedOut = 2;
                std::shared_ptr<std::atomic_int> connect_state = make_shared_object<std::atomic_int>(ConnectPending);
                std::shared_ptr<boost::asio::steady_timer> connect_timer = strand
                    ? make_shared_object<boost::asio::steady_timer>(*strand)
                    : make_shared_object<boost::asio::steady_timer>(*context);
                if (NULLPTR == connect_state || NULLPTR == connect_timer) {
                    rollback_windows_ipv6_route();
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::MemoryAllocationFailed, VEthernetExchanger::ITransmissionPtr(NULLPTR));
                }

                const int64_t timeout_ms = std::max<int64_t>(1,
                    static_cast<int64_t>(configuration->tcp.connect.timeout) * 1000);
                connect_timer->expires_after(std::chrono::milliseconds(timeout_ms));
                connect_timer->async_wait(
                    [socket, connect_state](const boost::system::error_code& ec) noexcept {
                        int expected = ConnectPending;
                        if (ec == boost::system::errc::success &&
                            connect_state->compare_exchange_strong(expected, ConnectTimedOut, std::memory_order_acq_rel)) {
                            Socket::Closesocket(socket);
                        }
                    });

                bool ok = ppp::coroutines::asio::async_connect(*socket, remoteEP, y);
                int expected = ConnectPending;
                const bool timed_out = !connect_state->compare_exchange_strong(
                    expected, ConnectCompleted, std::memory_order_acq_rel) && expected == ConnectTimedOut;
                connect_timer->cancel();
                if (!ok || timed_out) {
                    const ppp::diagnostics::ErrorCode error = timed_out
                        ? ppp::diagnostics::ErrorCode::TcpConnectTimeout
                        : ppp::diagnostics::ErrorCode::TcpConnectFailed;
                    ppp::telemetry::Count("client_exchanger.connect.fail.tcp", 1);
                    ppp::telemetry::Log(Level::kInfo, "client_exchanger", "tcp connect failed: %s:%d address=%s error=%d", hostname.c_str(), remotePort, remoteIP.to_string().c_str(), (int)error);
                    rollback_windows_ipv6_route();
                    return ppp::diagnostics::SetLastError(error, VEthernetExchanger::ITransmissionPtr(NULLPTR));
                }

                ppp::telemetry::Log(Level::kInfo, "client_exchanger", "tcp connected: %s:%d role=%s", hostname.c_str(), remotePort, TransmissionRoleName(role));
                ITransmissionPtr transmission = NewTransmission(
                    context, strand, socket, protocol_type, hostname, path, role);
                if (!transmission) {
                    rollback_windows_ipv6_route();
                }
                return transmission;
            }

            VEthernetExchanger::ITransmissionPtr VEthernetExchanger::OpenMultipathPathTransmission(
                const ContextPtr& context, const StrandPtr& strand,
                const ppp::configurations::MultipathConfiguration::Path& path,
                const std::shared_ptr<ppp::app::multipath::PathAttempt>& attempt,
                const ppp::app::multipath::PathDialer::AddressLeaseAcquire& acquire_address,
                ppp::transmissions::TcpTransmissionRole role,
                YieldContext& y) noexcept {
                AppConfigurationPtr configuration = GetConfiguration();
                if (!configuration) {
                    return ppp::diagnostics::SetLastError(
                        ppp::diagnostics::ErrorCode::AppConfigurationMissing,
                        ITransmissionPtr());
                }

                ppp::app::multipath::PathDialer::AddressLeaseAcquire default_acquire_address =
                    [this](const boost::asio::ip::address& address, std::shared_ptr<void>& lifetime) noexcept {
                        auto lease = make_shared_object<ppp::app::multipath::BypassLeaseManager::Lease>();
                        if (!lease || !multipath_bypass_leases_.AcquireAddress(address, *lease)) {
                            return false;
                        }
                        lifetime = std::static_pointer_cast<void>(lease);
                        return true;
                    };

                ppp::app::multipath::PathDialer::Protector protector;
#if defined(_IPHONE) || defined(IPHONE)
                protector = [](const ppp::app::multipath::PathDialer::SocketPtr& socket,
                    const boost::asio::ip::tcp::endpoint&, YieldContext&) noexcept {
                    return socket && ppp::app::client::IsClientUnderlyingSocketHandleValid(socket->native_handle());
                };
#elif defined(_ANDROID)
                auto protector_network = switcher_->GetProtectorNetwork();
                protector = [protector_network](const ppp::app::multipath::PathDialer::SocketPtr& socket,
                    const boost::asio::ip::tcp::endpoint& endpoint, YieldContext& context) noexcept {
                    auto socket_protector = BuildClientUnderlyingSocketProtector(
                        endpoint.address().is_v4(), nullptr, protector_network);
                    return socket && socket_protector && socket_protector(socket->native_handle(), context);
                };
#else
                if (switcher_->ProxyOnly(nullptr)) {
                    protector = [](const ppp::app::multipath::PathDialer::SocketPtr& socket,
                        const boost::asio::ip::tcp::endpoint&, YieldContext&) noexcept {
                        return socket && ppp::app::client::IsClientUnderlyingSocketHandleValid(socket->native_handle());
                    };
                }
                else {
                    auto network_interface = switcher_->GetUnderlyingNetworkInterface();
                    protector = [network_interface](const ppp::app::multipath::PathDialer::SocketPtr& socket,
                        const boost::asio::ip::tcp::endpoint& endpoint, YieldContext& context) noexcept {
                        auto socket_protector = BuildClientUnderlyingSocketProtector(
                            endpoint.address().is_v4(), network_interface, nullptr);
                        return socket && socket_protector && socket_protector(socket->native_handle(), context);
                    };
                }
#endif

                const ppp::app::multipath::PathDialer::TransmissionFactory create_transmission =
                    [this, context, strand, role](const ppp::configurations::MultipathConfiguration::Path& entry,
                        const ppp::app::multipath::PathDialer::SocketPtr& socket) noexcept -> ITransmissionPtr {
                        ProtocolType protocol = ProtocolType::ProtocolType_PPP;
                        if (entry.transport == "ws") {
                            protocol = ProtocolType::ProtocolType_WebSocket;
                        }
                        elif(entry.transport == "wss") {
                            protocol = ProtocolType::ProtocolType_WebSocketSSL;
                        }

                        const ppp::string http_host = entry.http_host.empty()
                            ? entry.connect_host : entry.http_host;
                        const ppp::string ws_path = entry.ws_path;
                        ITransmissionPtr transmission = NewTransmission(
                            context, strand, socket, protocol, http_host, ws_path,
                            role);
                        if (auto websocket = std::dynamic_pointer_cast<IWebsocketTransmission>(transmission)) {
                            websocket->Host = http_host;
                            websocket->Path = ws_path;
                        }
                        elif(auto websocket = std::dynamic_pointer_cast<ISslWebsocketTransmission>(transmission)) {
                            websocket->Host = http_host;
                            websocket->HttpHost = http_host;
                            websocket->TlsServerName = entry.tls_server_name.empty()
                                ? entry.connect_host : entry.tls_server_name;
                            websocket->ForceVerifyPeer = true;
                            websocket->Path = ws_path;
                        }
                        return transmission;
                    };

                const auto& effective_acquire_address = acquire_address
                    ? acquire_address : default_acquire_address;
                return ppp::app::multipath::PathDialer::Connect(
                    context, strand, configuration, path, attempt, effective_acquire_address,
                    protector, create_transmission, y);
            }

            VEthernetExchanger::ITransmissionPtr VEthernetExchanger::OpenMultipathCarrier(
                const ContextPtr& context, const StrandPtr& strand,
                const ppp::app::multipath::PathManager::Attempt& path_slot,
                ppp::transmissions::TcpTransmissionRole role, bool resume,
                std::shared_ptr<ppp::app::multipath::PathAttempt>& path_attempt_out,
                YieldContext& y, bool* retry_other_operation) noexcept {
                using namespace ppp::app::multipath;
                using namespace ppp::app::multipath::wire;
                AppConfigurationPtr configuration = GetConfiguration();
                if (!configuration || !configuration->transport_auth_keyring || !path_slot.valid) {
                    ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid);
                    return nullptr;
                }
                const auto* key = configuration->transport_auth_keyring->active();
                if (!key || key->id.empty() || key->secret.size() != Secret32{}.size()) {
                    ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid);
                    return nullptr;
                }
                ppp::configurations::MultipathConfiguration::Path path;
                if (!multipath_paths_.GetPath(path_slot.path_index, path)) return nullptr;

                std::array<std::uint8_t, 16> random_id{};
                const auto make_id = [&random_id, &path](const char* prefix, std::string& output) noexcept {
                    if (RAND_bytes(random_id.data(), static_cast<int>(random_id.size())) != 1) return false;
                    static constexpr char hex[] = "0123456789abcdef";
                    try {
                        output.assign(prefix);
                        if (std::string_view(prefix).rfind("carrier/", 0) == 0) {
                            // Carry the configured path identity in the
                            // carrier admission id so the server-side VMUX
                            // preserves the same path partition for flow-v2
                            // scheduling. The framing prefix remains intact.
                            output.append(path.id);
                            output.push_back('/');
                        }
                        output.reserve(output.size() + random_id.size() * 2);
                        for (std::uint8_t value : random_id) {
                            output.push_back(hex[value >> 4]);
                            output.push_back(hex[value & 15]);
                        }
                    } catch (...) { return false; }
                    return true;
                };
                const char* const carrier_prefix = configuration->key.plaintext
                    ? "carrier/"
                    : ppp::transmissions::MultipathTransmission::BinaryFramingReplyCarrierIdPrefix;
                std::string carrier_id;
                if (!make_id(carrier_prefix, carrier_id)) return nullptr;

                const auto deadline_ms = static_cast<std::uint32_t>(std::max(1000,
                    configuration->tcp.connect.timeout * 1000 + configuration->transport_auth.handshake_timeout_ms));
                auto path_attempt = PathAttempt::Start(context, strand, deadline_ms, []() noexcept {});
                if (!path_attempt) return nullptr;
                ITransmissionPtr raw = OpenMultipathPathTransmission(context, strand, path,
                    path_attempt, {}, role, y);
                if (!raw || !path_attempt->IsActive()) {
                    path_attempt->Complete();
                    if (raw) raw->Dispose();
                    return nullptr;
                }

                const auto noise_started = std::chrono::steady_clock::now();
                const char* failure_stage = "secure_open";
                const auto fail_carrier = [&]() noexcept -> ITransmissionPtr {
                    ppp::telemetry::Log(Level::kInfo, "multipath",
                        "carrier open failed stage=%s path_index=%zu role=%u error=%d",
                        failure_stage, path_slot.path_index, static_cast<unsigned int>(role),
                        static_cast<int>(ppp::diagnostics::GetLastErrorCode()));
                    path_attempt->Complete();
                    raw->Dispose();
                    return nullptr;
                };

                ppp::cryptography::noise::Bytes32 psk_bytes{};
                std::memcpy(psk_bytes.data(), key->secret.data(), psk_bytes.size());
                ppp::cryptography::noise::Secret32 psk(std::move(psk_bytes));
                ppp::cryptography::noise::MultipathHandshakeParameters parameters;
                parameters.client_identity = key->id;
                parameters.server_identity = "openppp2-server";
                parameters.key_id = key->id;
                parameters.capabilities = { 1 };
                auto secured = make_shared_object<ppp::transmissions::MultipathTransmission>(
                    raw, std::move(parameters), std::move(psk),
                    ppp::cryptography::noise::HandshakeRole::NetworkClientInitiator);
                if (!secured || !path_attempt->AddCancel([secured]() noexcept { secured->Dispose(); }) ||
                    !secured->StartSecureClient(y) || !path_attempt->IsActive()) {
                    return fail_carrier();
                }
                const auto admission_started = std::chrono::steady_clock::now();
                ppp::telemetry::Histogram("multipath.dial.noise_ms",
                    std::chrono::duration_cast<std::chrono::milliseconds>(admission_started - noise_started).count());

                const SessionId client_session_id = ClientSessionIdFromInt128(GetId());
                const std::string identity = key->id;
                const auto bind_candidate = [&secured, &client_session_id](const std::string& request_id,
                    const std::string& selected_carrier, const Secret32& nonce, Secret32& binding) noexcept {
                    std::vector<std::uint8_t> context_bytes;
                    static constexpr char label[] = "multipath-session-join-candidate-v1";
                    const bool ok = BuildCandidateBindingContext(client_session_id, request_id,
                        selected_carrier, nonce, context_bytes) && secured->ExportAuthenticatedSessionKey(
                            label, context_bytes.data(), context_bytes.size(), binding.data(), binding.size());
                    ClearSensitivePayload(context_bytes);
                    return ok;
                };
                const auto send_record = [&secured, &path_attempt, &y](RecordType type,
                    std::vector<std::uint8_t>& request) noexcept {
                    const bool ok = path_attempt->IsActive() && secured->WriteSecureRecord(y,
                        static_cast<std::uint8_t>(type), request.data(), request.size());
                    ClearSensitivePayload(request);
                    return ok;
                };
                const auto receive_record = [&secured, &path_attempt, &y, &configuration, &path_slot](
                    RecordType type, std::vector<std::uint8_t>& response) noexcept {
                    std::uint8_t received_type = 0;
                    const bool ok = path_attempt->IsActive() &&
                        secured->ReadAdmissionResponse(y, received_type, response, !configuration->key.plaintext) &&
                        received_type == static_cast<std::uint8_t>(type) && path_attempt->IsActive();
                    if (!ok) {
                        ppp::telemetry::Log(Level::kInfo, "multipath",
                            "carrier admission exchange failed path_index=%zu expected=%u received=%u error=%d active=%u",
                            path_slot.path_index, static_cast<unsigned int>(type),
                            static_cast<unsigned int>(received_type),
                            static_cast<int>(ppp::diagnostics::GetLastErrorCode()),
                            path_attempt->IsActive() ? 1u : 0u);
                        ClearSensitivePayload(response);
                    }
                    return ok;
                };
                const auto exchange_record = [&send_record, &receive_record](RecordType request_type,
                    std::vector<std::uint8_t>& request, RecordType response_type,
                    std::vector<std::uint8_t>& response) noexcept {
                    return send_record(request_type, request) && receive_record(response_type, response);
                };

                SessionTicket ticket;
                bool has_ticket = false;
                std::string create_request_id;
                {
                    std::lock_guard<std::mutex> lock(multipath_session_mutex_);
                    if (multipath_ticket_.credential.IsSet()) {
                        ticket.id = multipath_ticket_.id;
                        ticket.client_session_id = multipath_ticket_.client_session_id;
                        ticket.generation = multipath_ticket_.generation;
                        ticket.credential = CleansedSecret(multipath_ticket_.credential.Value());
                        ticket.grace = multipath_ticket_.grace;
                        ticket.fast_resume = multipath_ticket_.fast_resume;
                        ticket.fast_resume_handshake = multipath_ticket_.fast_resume_handshake;

                        has_ticket = true;
                    }
                    create_request_id = multipath_create_request_id_;
                }

                if (!has_ticket) {
                    failure_stage = "create";
                    if (create_request_id.empty() && !make_id(FastResumeHandshakeCreatePrefix, create_request_id)) {
                        return fail_carrier();
                    }
                    bool recover_create;
                    {
                        std::lock_guard<std::mutex> lock(multipath_session_mutex_);
                        if (multipath_create_request_id_.empty()) multipath_create_request_id_ = create_request_id;
                        else create_request_id = multipath_create_request_id_;
                        recover_create = multipath_query_pending_create_;
                    }
                    Secret32 nonce{};
                    Secret32 binding{};
                    if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1 ||
                        !bind_candidate(create_request_id, carrier_id, nonce, binding)) {
                        return fail_carrier();
                    }
                    std::vector<std::uint8_t> request_payload, response_payload;
                    CreateResponse created;
                    if (recover_create) {
                        // Recover an ambiguous response, including after key rotation to verify-only.
                        QueryRequest query;
                        query.operation = QueryOperation::Create;
                        query.authenticated_identity = identity;
                        query.request_id = create_request_id;
                        query.carrier_id = carrier_id;
                        query.client_session_id = client_session_id;
                        query.client_nonce = nonce;
                        query.candidate_binding = binding;
                        QueryResponse response;
                        const bool decoded = EncodeQueryRequest(query, request_payload) &&
                            exchange_record(RecordType::QueryRequest, request_payload,
                                RecordType::QueryResponse, response_payload) &&
                            DecodeQueryResponse(response_payload.data(), response_payload.size(), response) &&
                            response.operation == QueryOperation::Create;
                        ClearSensitivePayload(response_payload);
                        if (!decoded) {
                            ppp::telemetry::Log(Level::kInfo, "multipath", "create recovery failed: no valid query response");
                            return fail_carrier();
                        }
                        created = response.create;
                        OPENSSL_cleanse(response.create.credential.data(), response.create.credential.size());
                        if (created.result == CreateResult::Rejected && created.client_session_id == client_session_id) {
                            // A miss ends this carrier. Retry the same idempotent Create
                            // only on a newly authenticated carrier with a fresh binding.
                            std::lock_guard<std::mutex> lock(multipath_session_mutex_);
                            multipath_query_pending_create_ = false;
                        }
                    }
                    else {
                        CreateRequest create;
                        create.authenticated_identity = identity;
                        create.request_id = create_request_id;
                        create.carrier_id = carrier_id;
                        create.client_session_id = client_session_id;
                        create.client_nonce = nonce;
                        create.candidate_binding = binding;
                        create.failover = configuration->client.multipath.policy == "failover";
                        if (!EncodeCreateRequest(create, request_payload)) {
                            return fail_carrier();
                        }
                        {
                            std::lock_guard<std::mutex> lock(multipath_session_mutex_);
                            multipath_query_pending_create_ = true;
                        }
                        const bool decoded = exchange_record(RecordType::CreateRequest, request_payload,
                                RecordType::CreateResponse, response_payload) &&
                            DecodeCreateResponse(response_payload.data(), response_payload.size(), created);
                        ClearSensitivePayload(response_payload);
                        if (!decoded) {
                            ppp::telemetry::Log(Level::kInfo, "multipath", "create failed: no valid create response");
                            return fail_carrier();
                        }
                    }
                    if (created.result != CreateResult::Accepted && created.result != CreateResult::Duplicate) {
                        ppp::telemetry::Log(Level::kInfo, "multipath", "create refused: recovery=%d result=%d",
                            recover_create ? 1 : 0, static_cast<int>(created.result));
                        OPENSSL_cleanse(created.credential.data(), created.credential.size());
                        return fail_carrier();
                    }
                    OPENSSL_cleanse(nonce.data(), nonce.size());
                    OPENSSL_cleanse(binding.data(), binding.size());
                    if (created.client_session_id != client_session_id || created.generation == 0 ||
                        created.grace_ms == 0 ||
                        created.failover != (configuration->client.multipath.policy == "failover")) {
                        OPENSSL_cleanse(created.credential.data(), created.credential.size());
                        return fail_carrier();
                    }
                    ticket.id = created.session_id;
                    ticket.client_session_id = created.client_session_id;
                    ticket.generation = created.generation;
                    ticket.credential = CleansedSecret(created.credential);
                    ticket.grace = std::chrono::milliseconds(created.grace_ms);
                    ticket.fast_resume = created.fast_resume;
                    ticket.fast_resume_handshake = created.fast_resume_handshake;
                    OPENSSL_cleanse(created.credential.data(), created.credential.size());
                    {
                        std::scoped_lock lock(multipath_session_mutex_, multipath_control_mutex_);
                        multipath_control_state_.Reset(ticket.generation);
                        multipath_ticket_ = std::move(ticket);
                        ticket.id = multipath_ticket_.id;
                        ticket.client_session_id = multipath_ticket_.client_session_id;
                        ticket.generation = multipath_ticket_.generation;
                        ticket.credential = CleansedSecret(multipath_ticket_.credential.Value());
                        ticket.grace = multipath_ticket_.grace;
                        ticket.fast_resume = multipath_ticket_.fast_resume;
                        ticket.fast_resume_handshake = multipath_ticket_.fast_resume_handshake;
                    }
                }

                failure_stage = "join_reserve";
                const bool fast_resume = resume && has_ticket && ticket.fast_resume;
                const bool with_handshake = fast_resume && ticket.fast_resume_handshake &&
                    role == ppp::transmissions::TcpTransmissionRole::Main;
                std::string join_request_id;
                if (fast_resume) {
                    // Keep the request ID across lost replies. Every attempt still
                    // uses a new nonce, carrier ID and Noise exporter binding.
                    try { join_request_id = "resume/fast/" + std::to_string(ticket.generation); }
                    catch (...) { return fail_carrier(); }
                }
                else if (!make_id(resume ? "resume/" : "join/", join_request_id)) {
                    return fail_carrier();
                }
                JoinRequest join;
                join.operation = resume ? JoinOperation::Resume : JoinOperation::Join;
                join.phase = JoinPhase::Reserve;
                join.authenticated_identity = identity;
                join.request_id = join_request_id;
                join.carrier_id = carrier_id;
                join.session_id = ticket.id;
                join.client_session_id = ticket.client_session_id;
                join.generation = ticket.generation;
                {
                    std::lock_guard<std::mutex> lock(multipath_control_mutex_);
                    join.peer_committed_operation_sequence =
                        multipath_control_state_.ReceiveOperationCommitted();
                }
                if (RAND_bytes(join.client_nonce.data(), static_cast<int>(join.client_nonce.size())) != 1 ||
                    !bind_candidate(join.request_id, carrier_id, join.client_nonce, join.candidate_binding)) {
                    return fail_carrier();
                }
                const auto send_join_phase = [&send_record, &ticket, &join](JoinPhase phase) noexcept {
                    join.phase = phase;
                    std::vector<std::uint8_t> payload;
                    const bool ok = ComputeJoinProof(ticket.credential.Value(), join, join.proof) &&
                        EncodeJoinRequest(join, payload) && send_record(RecordType::JoinRequest, payload);
                    ClearSensitivePayload(payload);
                    return ok;
                };
                const auto receive_join_phase = [&receive_record, &ticket, &join, retry_other_operation](
                    JoinPhase phase, JoinResponse& response) noexcept {
                    std::vector<std::uint8_t> response_payload;
                    const bool ok = receive_record(RecordType::JoinResponse, response_payload) &&
                        DecodeJoinResponse(response_payload.data(), response_payload.size(), response,
                            phase == JoinPhase::FastResumeHandshake);
                    ClearSensitivePayload(response_payload);
                    if (!ok) return false;
                    // Rejection arrives on the authenticated Noise carrier. It has
                    // no ticket proof, unlike a successful response, so it must be
                    // classified before the proof is verified.
                    if (response.result == JoinResult::Rejected && retry_other_operation &&
                        ((join.operation == JoinOperation::Join && phase == JoinPhase::Commit) ||
                         (join.operation == JoinOperation::Resume && phase == JoinPhase::Reserve))) {
                        *retry_other_operation = true;
                        return false;
                    }
                    if (phase != JoinPhase::Reserve && response.server_nonce != join.server_nonce) return false;
                    JoinRequest proof_request = join;
                    proof_request.phase = phase == JoinPhase::Reserve ? JoinPhase::Confirm : phase;
                    proof_request.server_nonce = response.server_nonce;
                    return VerifyJoinResponseProof(ticket.credential.Value(), proof_request,
                        response.server_committed_operation_sequence, response.proof, response.generation,
                        response.server_handshake);
                };
                std::vector<ControlMessage> replay_controls;
                JoinResponse join_response;
                if (fast_resume) {
                    const auto phase = with_handshake ? JoinPhase::FastResumeHandshake : JoinPhase::FastResume;
                    if (with_handshake) {
                        const Int128 nmux = secured->MakeFastResumeClientHandshake();
                        if (nmux == 0) return fail_carrier();
                        join.client_handshake = ClientSessionIdFromInt128(nmux);
                        join.client_handshake_kf = static_cast<std::uint32_t>(configuration->key.kf);
                    }
                    if (!send_join_phase(phase) ||
                        !receive_join_phase(phase, join_response) ||
                        join_response.result != JoinResult::Committed || join_response.generation <= ticket.generation) {
                        return fail_carrier();
                    }
                    if (with_handshake && !secured->AcceptFastResumeServerHandshake(
                            ClientSessionIdToInt128(join_response.server_handshake))) {
                        return fail_carrier();
                    }
                    ppp::telemetry::Count("multipath.dial.fast_resume", 1);
                    if (with_handshake) ppp::telemetry::Count("multipath.dial.fast_resume_handshake", 1);
                }
                else {
                    if (!send_join_phase(JoinPhase::Reserve) || !receive_join_phase(JoinPhase::Reserve, join_response) ||
                        (join_response.result != JoinResult::Accepted && join_response.result != JoinResult::Duplicate)) {
                        return fail_carrier();
                    }
                    join.server_nonce = join_response.server_nonce;
                    // Both proofs use the nonce from Reserve. The server verifies
                    // Confirm before reading Commit, and we still verify both replies.
                    if (!send_join_phase(JoinPhase::Confirm) || !send_join_phase(JoinPhase::Commit) ||
                        !receive_join_phase(JoinPhase::Confirm, join_response) ||
                        (join_response.result != JoinResult::Accepted && join_response.result != JoinResult::Duplicate) ||
                        !receive_join_phase(JoinPhase::Commit, join_response) || join_response.result != JoinResult::Committed) {
                        return fail_carrier();
                    }
                }
                if (resume) {
                    ppp::telemetry::Log(Level::kInfo, "multipath",
                        "resume committed generation_before=%llu generation_after=%llu",
                        static_cast<unsigned long long>(ticket.generation),
                        static_cast<unsigned long long>(join_response.generation));
                }

                ppp::telemetry::Histogram("multipath.dial.admission_ms",
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - admission_started).count());
                if (resume && join_response.generation > ticket.generation) {
                    bool reconciled = false;
                    {
                        std::scoped_lock lock(multipath_session_mutex_, multipath_control_mutex_);
                        reconciled = multipath_ticket_.id == ticket.id &&
                            multipath_ticket_.generation == ticket.generation &&
                            multipath_control_state_.AdvanceGeneration(
                                join_response.generation,
                                join_response.server_committed_operation_sequence,
                                replay_controls);
                        if (reconciled) {
                            multipath_ticket_.generation = join_response.generation;
                            multipath_resume_primary_.store(false, std::memory_order_release);
                        }
                    }
                    if (!reconciled) {
                        failure_stage = "join_reconcile";
                        return fail_carrier();
                    }
                }
                OPENSSL_cleanse(join.client_nonce.data(), join.client_nonce.size());
                OPENSSL_cleanse(join.candidate_binding.data(), join.candidate_binding.size());
                OPENSSL_cleanse(join.proof.data(), join.proof.size());
                std::weak_ptr<VEthernetExchanger> weak_self =
                    std::static_pointer_cast<VEthernetExchanger>(shared_from_this());
                std::weak_ptr<ppp::transmissions::MultipathTransmission> weak_secured = secured;
                if (!secured->SetControlRecordHandler([weak_self, weak_secured](std::uint8_t type,
                    const std::shared_ptr<const std::vector<std::uint8_t>>& payload) noexcept {
                    auto self = weak_self.lock();
                    auto secured = weak_secured.lock();
                    return self && secured &&
                        type == ppp::transmissions::MultipathTransmission::ControlRecord &&
                        self->HandleMultipathControlRecord(secured, payload);
                }) || !secured->BeginApplicationIO()) {
                    failure_stage = "application_io";
                    return fail_carrier();
                }
                failure_stage = "replay_control";
                for (const auto& replay : replay_controls) {
                    std::vector<std::uint8_t> encoded;
                    if (!EncodeControlMessage(replay, encoded) ||
                        !secured->WriteSecureRecord(y,
                            ppp::transmissions::MultipathTransmission::ControlRecord,
                            encoded.data(), encoded.size())) {
                        return fail_carrier();
                    }
                }
                path_attempt_out = path_attempt;
                return secured;
            }

            bool VEthernetExchanger::HandleMultipathControlRecord(
                const std::shared_ptr<ppp::transmissions::MultipathTransmission>& transmission,
                const std::shared_ptr<const std::vector<std::uint8_t>>& payload) noexcept {
                using namespace ppp::app::multipath;
                using namespace ppp::app::multipath::wire;
                if (!transmission || !payload) return false;
                try {
                std::vector<std::vector<std::uint8_t>> outbound;
                ControlMessage message;
                std::vector<ControlDelivery> ready;
                ControlReceive received;
                {
                    std::lock_guard<std::mutex> lock(multipath_control_mutex_);
                    if (!DecodeControlMessage(payload->data(), payload->size(), message)) return false;
                    if (!message.acknowledgement_only) {
                        ControlPayload validated_operation;
                        if (!DecodeControlPayload(message.payload.data(),
                                message.payload.size(), validated_operation) ||
                            (validated_operation.opcode != ControlOpcode::Ping &&
                                validated_operation.opcode != ControlOpcode::Pong)) return false;
                    }
                    received = multipath_control_state_.Receive(message, ready);
                    if (received == ControlReceive::Invalid || received == ControlReceive::OutOfWindow ||
                        received == ControlReceive::Capacity) return false;
                    for (const auto& delivery : ready) {
                        if (delivery.apply_operation) {
                            ControlPayload operation;
                            if (!DecodeControlPayload(delivery.message.payload.data(),
                                delivery.message.payload.size(), operation)) return false;
                            if (operation.opcode == ControlOpcode::Ping) {
                                operation.opcode = ControlOpcode::Pong;
                                std::vector<std::uint8_t> pong_payload, encoded;
                                ControlMessage pong;
                                const auto operation_sequence =
                                    multipath_control_state_.LastOperationAllocated() + 1;
                                const auto operation_id = MakeControlOperationId(ControlOpcode::Pong,
                                    delivery.message.session_generation, operation_sequence);
                                if (!EncodeControlPayload(operation, pong_payload) ||
                                    !multipath_control_state_.MakeMessage(
                                        delivery.message.session_generation, operation_sequence,
                                        operation_id, pong_payload.data(), pong_payload.size(), pong) ||
                                    !EncodeControlMessage(pong, encoded)) return false;
                                outbound.emplace_back(std::move(encoded));
                            }
                            else if (operation.opcode != ControlOpcode::Pong) {
                                return false;
                            }
                        }
                        if (!multipath_control_state_.CommitReceived(delivery.message.sequence)) return false;
                    }
                    if (received != ControlReceive::AckOnly) {
                        ControlMessage ack;
                        std::vector<std::uint8_t> encoded;
                        if (!multipath_control_state_.MakeAckOnly(ack) ||
                            !EncodeControlMessage(ack, encoded)) return false;
                        outbound.emplace_back(std::move(encoded));
                    }
                }
                for (const auto& encoded : outbound) {
                    if (!transmission->WriteSecureRecord(
                        ppp::transmissions::MultipathTransmission::ControlRecord,
                        encoded.data(), encoded.size(),
                        [transmission](bool ok) noexcept { if (!ok) transmission->Dispose(); })) {
                        return false;
                    }
                }
                return true;
                }
                catch (...) { return false; }
            }

            /** @brief Starts main asynchronous exchanger loop. */
            bool VEthernetExchanger::Open() noexcept {
                if (disposed_.load(std::memory_order_acquire)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionDisposed);
                }

                AppConfigurationPtr configuration = GetConfiguration();
                if (!configuration) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::AppConfigurationMissing);
                }

                ContextPtr context = GetContext();
                if (!context) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::RuntimeIoContextMissing);
                }

                auto self = shared_from_this();
                auto allocator = configuration->GetBufferAllocator();
                StrandPtr strand = make_shared_object<Executors::Strand>(
                    boost::asio::make_strand(*context));
                if (!strand) {
                    return ppp::diagnostics::SetLastError(
                        ppp::diagnostics::ErrorCode::MemoryAllocationFailed);
                }
                owner_strand_ = strand;

                return YieldContext::Spawn(allocator.get(), *context, strand.get(),
                    [self, this, context, strand](YieldContext& y) noexcept {
                        Loopback(context, strand, y);
                    });
            }

            /** @brief Schedules periodic maintenance tasks on exchanger context. */
            bool VEthernetExchanger::Update() noexcept {
                if (disposed_.load(std::memory_order_acquire)) {
                    return false;
                }

                auto self = shared_from_this();
                std::shared_ptr<boost::asio::io_context> context = GetContext();
                boost::asio::post(*context,
                    [self, this, context]() noexcept {
                        static thread_local VEthernetExchanger* in_update_owner = NULLPTR;
                        if (NULLPTR != in_update_owner) {
                            ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::TCPLinkDeadlockDetected);
                            return;
                        }

                        in_update_owner = this;
                        struct UpdateScope final {
                            VEthernetExchanger*& owner;

                            ~UpdateScope() noexcept {
                                owner = NULLPTR;
                            }
                        } update_scope{ in_update_owner };

                        uint64_t now = ppp::threading::Executors::GetTickCount();
                        SendEchoKeepAlivePacket(now, false);
                        DoMuxEvents();
                        DoKeepAlived(GetTransmission(), now);

                        // UDP datagram ports: the manager owns the session table and its own two-phase GC.
                        datagram_manager_->Tick(now);

                        TickP2PStunRefresh(GetTransmission(), P2PRecoveryNow());

                        bool v2_selected = false;
                        uint64_t recovery_registration = 0;
                        bool recovering = false;
                        { std::lock_guard<std::mutex> lock(p2p_offer_mutex_);
                          v2_selected = p2p_v2_selected_;
                          recovering = p2p_retry_step_ && !p2p_candidate_transport_;
                          recovery_registration = p2p_transport_registration_id_; }
                        if (recovering) {
                            RecoverP2PTransport(GetTransmission(), p2p_offer_generation_.load(), recovery_registration);
                            frp_registry_->Tick(now);
                            return;
                        }
                        if (v2_selected) {
                            TickP2PV2(GetTransmission(), now, p2p_offer_generation_.load());
                            frp_registry_->Tick(now);
                            return;
                        }
                        uint64_t expired_generation = 0;
                        std::shared_ptr<ppp::p2p::IP2PDatagramTransport> expired_transport;
                        bool offer_expired = false;
                        bool path_fallback = false;
                        {
                            std::lock_guard<std::mutex> offer_scope(p2p_offer_mutex_);
                            const uint64_t generation =
                                p2p_offer_generation_.load(std::memory_order_acquire);
                            offer_expired = p2p_offer_session_.Expire(
                                now, &expired_generation);
                            if (offer_expired && expired_generation == generation) {
                                p2p_direct_data_path_.Fallback(
                                    ppp::p2p::P2PFallbackReason::Timeout,
                                    true, expired_generation);
                                expired_transport = std::move(p2p_candidate_transport_);
                                p2p_registered_candidates_.clear();
                                p2p_registered_transmission_.reset();
                                p2p_local_candidate_ = {};
                                p2p_peer_candidate_ = {};
                                p2p_transport_registration_id_ = 0;
                                p2p_registered_virtual_ip_ = 0;
                                p2p_peer_virtual_ip_ = 0;
                                p2p_last_heartbeat_tx_ms_ = 0;
                                p2p_heartbeat_misses_ = 0;
                                p2p_suspect_since_ms_ = 0;
                                p2p_migrate_started_ms_ = 0;
                            }
                            else if (p2p_candidate_transport_ &&
                                p2p_direct_data_path_.State() == ppp::p2p::P2PState::Direct) {
                                const auto configuration = GetConfiguration();
                                const int interval_ms = configuration
                                    ? configuration->p2p.heartbeat_interval_ms : 1000;
                                const int miss_max = configuration
                                    ? configuration->p2p.heartbeat_miss_max : 2;
                                const int suspect_timeout_ms = configuration
                                    ? configuration->p2p.suspect_timeout_ms : 2000;
                                const uint64_t last_rx =
                                    p2p_offer_session_.LastReceiveActivityMs();
                                if (last_rx != 0 &&
                                    now - last_rx >= static_cast<uint64_t>(interval_ms)) {
                                    if (p2p_last_heartbeat_tx_ms_ == 0 ||
                                        now - p2p_last_heartbeat_tx_ms_ >=
                                            static_cast<uint64_t>(interval_ms)) {
                                        std::vector<std::uint8_t> heartbeat;
                                        if (p2p_offer_session_.SealHeartbeat(
                                                now, generation, heartbeat) &&
                                            p2p_candidate_transport_->SendTo(
                                                heartbeat.data(),
                                                static_cast<int>(heartbeat.size()),
                                                p2p_peer_candidate_)) {
                                            p2p_last_heartbeat_tx_ms_ = now;
                                            ++p2p_heartbeat_misses_;
                                            ppp::telemetry::Count("p2p.heartbeat.sent", 1);
                                        }
                                    }
                                }
                                if (p2p_heartbeat_misses_ >= miss_max) {
                                    if (p2p_direct_data_path_.MarkSuspect(generation)) {
                                        p2p_suspect_since_ms_ = now;
                                        p2p_state_.store(
                                            ppp::p2p::P2PState::Suspect,
                                            std::memory_order_relaxed);
                                        ppp::telemetry::Count("p2p.heartbeat.suspect", 1);
                                    }
                                }
                                if (p2p_direct_data_path_.State() ==
                                        ppp::p2p::P2PState::Suspect &&
                                    p2p_suspect_since_ms_ != 0 &&
                                    now - p2p_suspect_since_ms_ >=
                                        static_cast<uint64_t>(suspect_timeout_ms)) {
                                    p2p_direct_data_path_.Fallback(
                                        ppp::p2p::P2PFallbackReason::Timeout,
                                        true, generation);
                                    path_fallback = true;
                                    p2p_last_heartbeat_tx_ms_ = 0;
                                    p2p_heartbeat_misses_ = 0;
                                    p2p_suspect_since_ms_ = 0;
                                    p2p_migrate_started_ms_ = 0;
                                }
                                if (p2p_migrate_started_ms_ != 0) {
                                    const int grace_ms = configuration
                                        ? configuration->p2p.migration_grace_ms : 5000;
                                    if (now - p2p_migrate_started_ms_ >=
                                        static_cast<uint64_t>(grace_ms)) {
                                        p2p_direct_data_path_.Fallback(
                                            ppp::p2p::P2PFallbackReason::MigrationFailure,
                                            true, generation);
                                        path_fallback = true;
                                        p2p_migrate_started_ms_ = 0;
                                        p2p_last_heartbeat_tx_ms_ = 0;
                                        p2p_heartbeat_misses_ = 0;
                                        p2p_suspect_since_ms_ = 0;
                                    }
                                }
                            }
                            else if (p2p_candidate_transport_ &&
                                p2p_direct_data_path_.State() == ppp::p2p::P2PState::Suspect) {
                                const auto configuration = GetConfiguration();
                                const int suspect_timeout_ms = configuration
                                    ? configuration->p2p.suspect_timeout_ms : 2000;
                                if (p2p_suspect_since_ms_ != 0 &&
                                    now - p2p_suspect_since_ms_ >=
                                        static_cast<uint64_t>(suspect_timeout_ms)) {
                                    p2p_direct_data_path_.Fallback(
                                        ppp::p2p::P2PFallbackReason::Timeout,
                                        true, generation);
                                    path_fallback = true;
                                    p2p_last_heartbeat_tx_ms_ = 0;
                                    p2p_heartbeat_misses_ = 0;
                                    p2p_suspect_since_ms_ = 0;
                                    p2p_migrate_started_ms_ = 0;
                                }
                            }
                        }
                        if (expired_transport) expired_transport->Close();
                        if (offer_expired || path_fallback) {
                            std::lock_guard<std::mutex> state_scope(runtime_state_mutex_);
                            if (!disposed_.load(std::memory_order_acquire) &&
                                network_state_.load(std::memory_order_relaxed) == NetworkState_Established &&
                                (offer_expired
                                    ? expired_generation
                                    : p2p_offer_generation_.load(std::memory_order_acquire)) ==
                                    p2p_offer_generation_.load(std::memory_order_acquire)) {
                                p2p_state_.store(
                                    ppp::p2p::P2PState::Relay,
                                    std::memory_order_relaxed);
                            }
                        }

                        frp_registry_->Tick(now);
                    });
                return true;
            }

            /** @brief Executes keepalive timeout logic for established state. */
            bool VEthernetExchanger::DoKeepAlived(const ITransmissionPtr& transmission, uint64_t now) noexcept {
                if (disposed_.load(std::memory_order_acquire)) {
                    return false;
                }

                NetworkState network_state = GetNetworkState();
                if (network_state != NetworkState_Established) {
                    return true;
                }

                if (VirtualEthernetLinklayer::DoKeepAlived(transmission, now)) {
                    return true;
                }

                ppp::telemetry::Log(Level::kInfo, "client_exchanger",
                    "main linklayer keepalive failed error=%d",
                    static_cast<int>(ppp::diagnostics::GetLastErrorCode()));
                if (auto carrier = std::dynamic_pointer_cast<ppp::transmissions::MultipathTransmission>(transmission)) {
                    carrier->LogReceiveState("client_linklayer_keepalive");
                }
                IDisposable::Dispose(transmission);
                return false;
            }

            /** @brief Connects and handshakes a child transmission for mux use. */
            VEthernetExchanger::ITransmissionPtr VEthernetExchanger::ConnectTransmission(const ContextPtr& context, const StrandPtr& strand, YieldContext& y, uint64_t* ios_child_slot_generation,
                const ppp::function<bool()>& active,
                const ppp::function<void(const ppp::function<void()>&)>& register_cancel) noexcept {
                if (NULLPTR == context) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::RuntimeIoContextMissing, VEthernetExchanger::ITransmissionPtr(NULLPTR));
                }

                if (disposed_.load(std::memory_order_acquire)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionDisposed, VEthernetExchanger::ITransmissionPtr(NULLPTR));
                }
                if (active && !active()) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionDisposed, VEthernetExchanger::ITransmissionPtr(NULLPTR));
                }

                // VPN client A link can be created only after a link is established between the local switch and the remote VPN server.
                ITransmissionPtr owner_link = transmission_;
                if (NULLPTR == owner_link) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionTransportMissing, VEthernetExchanger::ITransmissionPtr(NULLPTR));
                }

                AppConfigurationPtr configuration = GetConfiguration();
                StrandPtr transport_strand = strand;
                if (configuration && configuration->client.transport_auth.enabled &&
                    NULLPTR == transport_strand) {
                    transport_strand = make_shared_object<Executors::Strand>(
                        boost::asio::make_strand(*context));
                    if (NULLPTR == transport_strand) {
                        return ppp::diagnostics::SetLastError(
                            ppp::diagnostics::ErrorCode::MemoryAllocationFailed,
                            VEthernetExchanger::ITransmissionPtr(NULLPTR));
                    }
                }

#if defined(_IPHONE)
                const bool ios_child_slot = (NULLPTR != ios_child_slot_generation);
                uint64_t ios_reserved_generation = 0;
                if (NULLPTR != ios_child_slot_generation) {
                    *ios_child_slot_generation = 0;
                }
                if (ios_child_slot) {
                    if (!TryReserveIosChildTransmissionSlot(context, y, ios_reserved_generation, active)) {
                        if (disposed_.load(std::memory_order_acquire)) {
                            return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionDisposed, VEthernetExchanger::ITransmissionPtr(NULLPTR));
                        }

                        ppp::diagnostics::ErrorCode code = ppp::diagnostics::GetLastErrorCode();
                        if (code == ppp::diagnostics::ErrorCode::Success) {
                            code = ppp::diagnostics::ErrorCode::SessionQuotaExceeded;
                        }

                        return ppp::diagnostics::SetLastError(code, VEthernetExchanger::ITransmissionPtr(NULLPTR));
                    }
                }
#endif

                ITransmissionPtr transmission = OpenTransmission(context, transport_strand, y, ppp::transmissions::TcpTransmissionRole::Child, active, register_cancel);
                if (NULLPTR == transmission) {
                    if (register_cancel) register_cancel({});
#if defined(_IPHONE)
                    if (ios_child_slot) {
                        ReleaseIosChildTransmissionSlot(ios_reserved_generation);
                    }
#endif
                    return NULLPTR;
                }

                if (register_cancel) {
                    register_cancel([transmission]() noexcept { transmission->Dispose(); });
                }
                if (active && !active()) {
                    transmission->Dispose();
                    if (register_cancel) register_cancel({});
#if defined(_IPHONE)
                    if (ios_child_slot) ReleaseIosChildTransmissionSlot(ios_reserved_generation);
#endif
                    return NULLPTR;
                }

                bool noerror = transmission->HandshakeServer(y, GetId(), false);
                const auto auth_kind = transmission->GetAuthenticatedCarrierKind();
                const auto transport_kind = transmission->GetTransportCarrierKind();
                const bool auth_policy_enabled = configuration &&
                    configuration->client.transport_auth.enabled;
                const bool peer_supports_auth = transmission->PeerSupportsTransportAuthV1();
                const bool peer_enables_auth = transmission->PeerEnablesTransportAuthV1();
                if (noerror && configuration) {
                    // v2.2.0 strict transport-auth: an asymmetric configuration
                    // (local enabled != peer enabled) is a misconfiguration; fail the
                    // child connection instead of silently falling back to the
                    // unauthenticated legacy data path.  Loopback destinations are
                    // exempt (the server advertises no transport-auth capability for
                    // loopback ingress).
                    const bool loopback_destination = IsLoopbackServerDestination(configuration);
                    if (!loopback_destination &&
                        (transport_kind == ppp::transmissions::AuthenticatedCarrierKind::Tcp ||
                         transport_kind == ppp::transmissions::AuthenticatedCarrierKind::WebSocket) &&
                        auth_policy_enabled != peer_enables_auth) {
                        ppp::telemetry::Count("client.transport_auth.strict_reject", 1);
                        ppp::telemetry::Log(ppp::telemetry::Level::kInfo, "client_exchanger",
                            "child transport-auth mismatch: local_enabled=%d peer_enables=%d; failing connection",
                            auth_policy_enabled ? 1 : 0, peer_enables_auth ? 1 : 0);
                        noerror = false;
                    }
                }
                const bool run_transport_auth = noerror && ShouldRunClientTransportAuth(
                    transport_kind, auth_policy_enabled, peer_supports_auth, peer_enables_auth);
                ppp::telemetry::Log(Level::kInfo, "transport_auth",
                    "client child decision handshake_ok=%u auth_kind=%u transport_kind=%u policy=%u peer_v1=%u peer_enabled=%u run=%u",
                    noerror ? 1u : 0u, static_cast<unsigned int>(auth_kind),
                    static_cast<unsigned int>(transport_kind),
                    auth_policy_enabled ? 1u : 0u, peer_supports_auth ? 1u : 0u,
                    peer_enables_auth ? 1u : 0u, run_transport_auth ? 1u : 0u);
                if (noerror && active && !active()) {
                    noerror = false;
                }
                bool transport_auth_ran = false;
                if (run_transport_auth && noerror) {
                    StrandPtr auth_strand = transmission->GetStrand();
                    if (NULLPTR == auth_strand) {
                        ppp::diagnostics::SetLastErrorCode(
                            ppp::diagnostics::ErrorCode::SessionAuthFailed);
                        noerror = false;
                    }
                    else {
                        std::shared_ptr<TransportAuthCompletion> auth_completion =
                            make_shared_object<TransportAuthCompletion>();
                        std::shared_ptr<boost::asio::steady_timer> auth_timer =
                            make_shared_object<boost::asio::steady_timer>(*auth_strand);
                        if (!auth_completion || !auth_timer) {
                            ppp::diagnostics::SetLastErrorCode(
                                ppp::diagnostics::ErrorCode::MemoryAllocationFailed);
                            noerror = false;
                        }
                        else {
                            auth_timer->expires_after(std::chrono::milliseconds(std::max<int64_t>(
                                1, configuration->transport_auth.handshake_timeout_ms)));
                            auth_timer->async_wait(
                                [transmission, auth_completion](const boost::system::error_code& ec) noexcept {
                                    if (ec == boost::system::errc::success &&
                                        auth_completion->TryTimeout()) {
                                        transmission->Dispose();
                                    }
                                });

                            transport_auth_ran = true;
                            ppp::diagnostics::ErrorCode auth_error =
                                ppp::diagnostics::ErrorCode::SessionAuthFailed;
                            if (auth_strand->running_in_this_thread()) {
                                noerror = AuthenticatePlainTransport(transmission, y);
                                auth_error = ppp::diagnostics::GetLastErrorCode();
                                auth_completion->TryComplete(noerror, auth_error);
                            }
                            else {
                                auto auth_context = transmission->GetContext();
                                const YieldContext::Anchor completion_anchor = y.Arm();
                                if (!auth_context || !completion_anchor) {
                                    ppp::diagnostics::SetLastErrorCode(
                                        ppp::diagnostics::ErrorCode::RuntimeInitializationFailed);
                                    noerror = false;
                                }
                                else {
                                    const bool spawned = YieldContext::Spawn(
                                        transmission->BufferAllocator.get(), *auth_context,
                                        auth_strand.get(),
                                        [this, transmission, auth_completion, completion_anchor](
                                            YieldContext& auth_y) noexcept {
                                            const bool success = AuthenticatePlainTransport(
                                                transmission, auth_y);
                                            auth_completion->TryComplete(success,
                                                ppp::diagnostics::GetLastErrorCode());
                                            completion_anchor.R();
                                        });
                                    if (!spawned) {
                                        ppp::diagnostics::SetLastErrorCode(
                                            ppp::diagnostics::ErrorCode::RuntimeInitializationFailed);
                                        noerror = false;
                                    }
                                    else {
                                        y.Suspend(completion_anchor);
                                    }
                                }
                            }
                            const auto auth_state = auth_completion->GetState();
                            noerror = auth_state == TransportAuthCompletion::State::Succeeded;
                            const bool timed_out =
                                auth_state == TransportAuthCompletion::State::TimedOut;
                            if (!noerror && !timed_out &&
                                auth_state == TransportAuthCompletion::State::Failed) {
                                auth_error = auth_completion->GetError();
                                ppp::diagnostics::SetLastErrorCode(auth_error);
                            }
                            try { auth_timer->cancel(); }
                            catch (...) {}
                            if (timed_out) {
                                ppp::diagnostics::SetLastErrorCode(
                                    ppp::diagnostics::ErrorCode::SessionAuthFailed);
                                noerror = false;
                            }
                            if (noerror && active && !active()) {
                                ppp::diagnostics::SetLastErrorCode(
                                    ppp::diagnostics::ErrorCode::SessionDisposed);
                                noerror = false;
                            }
                        }
                    }
                }
                ppp::telemetry::Log(Level::kInfo, "transport_auth",
                    "client child result=%s error=%d",
                    transport_auth_ran ? (noerror ? "ok" : "failed") : "not_run",
                    noerror ? 0 : static_cast<int>(ppp::diagnostics::GetLastErrorCode()));
                if (noerror && (!active || active())) {
                    if (register_cancel) register_cancel({});
#if defined(_IPHONE)
                    if (ios_child_slot && NULLPTR != ios_child_slot_generation) {
                        *ios_child_slot_generation = ios_reserved_generation;
                    }
#endif
                    return transmission;
                }
                else {
                    if (active && !active()) {
                        ppp::diagnostics::SetLastErrorCode(
                            ppp::diagnostics::ErrorCode::SessionDisposed);
                    }
                    elif(ppp::diagnostics::ErrorCode::Success == ppp::diagnostics::GetLastErrorCode()) {
                        ppp::diagnostics::SetLastErrorCode(
                            ppp::diagnostics::ErrorCode::SessionHandshakeFailed);
                    }
                    transmission->Dispose();
                    if (register_cancel) register_cancel({});
#if defined(_IPHONE)
                    if (ios_child_slot) {
                        ReleaseIosChildTransmissionSlot(ios_reserved_generation);
                    }
#endif
                    return NULLPTR;
                }
            }

#if defined(_IPHONE)
            bool VEthernetExchanger::IosPeerConnectBackpressured() const noexcept {
                std::shared_ptr<vmux::vmux_net> mux = mux_coordinator_->Session();
                if (NULLPTR != mux && mux->is_established()) {
                    return false;
                }

                return ios_child_connect_waiters_.load(std::memory_order_relaxed) >= IOS_CHILD_CONNECT_WAITER_BURST_LIMIT;
            }

            void VEthernetExchanger::ResetIosChildTransmissionSlots(const char* reason) noexcept {
                int stale_active = 0;
                uint64_t generation = 0;
                {
                    std::lock_guard<std::mutex> lock(ios_child_slots_mutex_);
                    stale_active = ios_child_transmission_active_.exchange(0, std::memory_order_acq_rel);
                    generation = ios_child_slot_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
                }
                if (stale_active > 0) {
                    ppp::telemetry::Log(Level::kInfo, "client_exchanger",
                        "ios child slots reset reason=%s stale_active=%d generation=%llu",
                        (NULLPTR != reason && reason[0] != '\0') ? reason : "unknown",
                        stale_active,
                        (unsigned long long)generation);
                }
            }

            void VEthernetExchanger::ReleaseIosChildTransmissionSlot(uint64_t generation) noexcept {
                if (generation == 0) {
                    return;
                }

                std::lock_guard<std::mutex> lock(ios_child_slots_mutex_);
                uint64_t current_generation = ios_child_slot_generation_.load(std::memory_order_acquire);
                if (generation != current_generation) {
                    ppp::telemetry::Log(Level::kDebug, "client_exchanger",
                        "ios child slot stale release ignored generation=%llu current=%llu active=%d",
                        (unsigned long long)generation,
                        (unsigned long long)current_generation,
                        ios_child_transmission_active_.load(std::memory_order_acquire));
                    return;
                }

                int active = ios_child_transmission_active_.load(std::memory_order_acquire);
                if (active <= 0) {
                    ios_child_transmission_active_.store(0, std::memory_order_release);
                    return;
                }
                ios_child_transmission_active_.store(active - 1, std::memory_order_release);
            }

            bool VEthernetExchanger::TryReserveIosChildTransmissionSlot(const ContextPtr& context, YieldContext& y, uint64_t& generation,
                const ppp::function<bool()>& active) noexcept {
                generation = 0;
                ios_child_connect_waiters_.fetch_add(1, std::memory_order_relaxed);
                struct WaiterGuard final {
                    std::atomic<int>& counter;
                    bool released = false;
                    ~WaiterGuard() noexcept {
                        if (!released) {
                            counter.fetch_sub(1, std::memory_order_relaxed);
                        }
                    }
                } waiter_guard{ios_child_connect_waiters_};

                int waited_ms = 0;
                for (;;) {
                    if (active && !active()) {
                        return false;
                    }
                    if (disposed_.load(std::memory_order_acquire)) {
                        return false;
                    }

                    if (GetNetworkState() != NetworkState_Established) {
                        return false;
                    }

                    if (NULLPTR == transmission_) {
                        return false;
                    }

                    const int waiters = ios_child_connect_waiters_.load(std::memory_order_relaxed);
                    int active = 0;
                    {
                        std::lock_guard<std::mutex> lock(ios_child_slots_mutex_);
                        active = ios_child_transmission_active_.load(std::memory_order_acquire);
                        if (active < IOS_CHILD_TRANSMISSION_LIMIT) {
                            ios_child_transmission_active_.store(active + 1, std::memory_order_release);
                            generation = ios_child_slot_generation_.load(std::memory_order_acquire);
                            waiter_guard.released = true;
                            ios_child_connect_waiters_.fetch_sub(1, std::memory_order_relaxed);
                            ppp::telemetry::Histogram("client_exchanger.ios_child_slot.active", active + 1);
                            if (waited_ms > 0) {
                                ppp::telemetry::Histogram("client_exchanger.ios_child_slot.wait_ms", waited_ms);
                            }
                            return true;
                        }
                    }

                    if (waiters > IOS_CHILD_CONNECT_WAITER_BURST_LIMIT) {
                        ppp::telemetry::Count("client_exchanger.ios_child_slot.waiter_rejected", 1);
                        ppp::telemetry::Log(Level::kInfo, "client_exchanger",
                            "ios child slot waiter burst rejected waiters=%d active=%d active_limit=%d burst_limit=%d",
                            waiters,
                            active,
                            IOS_CHILD_TRANSMISSION_LIMIT,
                            IOS_CHILD_CONNECT_WAITER_BURST_LIMIT);
                        ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::SessionQuotaExceeded);
                        return false;
                    }

                    if (waiters > IOS_CHILD_CONNECT_WAITER_SOFT_LIMIT) {
                        ppp::telemetry::Count("client_exchanger.ios_child_slot.wait.backpressure", 1);
                    }
                    else {
                        ppp::telemetry::Count("client_exchanger.ios_child_slot.wait", 1);
                    }

                    if (!Sleep(IOS_CHILD_SLOT_WAIT_INTERVAL_MS, context, y)) {
                        if (!disposed_.load(std::memory_order_acquire)
                            && GetNetworkState() == NetworkState_Established
                            && NULLPTR != transmission_
                            && ppp::diagnostics::GetLastErrorCode() == ppp::diagnostics::ErrorCode::Success) {
                            ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::SessionQuotaExceeded);
                        }
                        return false;
                    }

                    waited_ms += IOS_CHILD_SLOT_WAIT_INTERVAL_MS;
                    if (waited_ms >= IOS_CHILD_SLOT_WAIT_MAX_MS) {
                        ppp::telemetry::Count("client_exchanger.ios_child_slot.wait_timeout", 1);
                        ppp::telemetry::Log(Level::kInfo, "client_exchanger",
                            "ios child slot wait timeout waiters=%d active=%d active_limit=%d waited_ms=%d",
                            waiters,
                            active,
                            IOS_CHILD_TRANSMISSION_LIMIT,
                            waited_ms);
                        ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::SessionQuotaExceeded);
                        return false;
                    }
                }
            }
#endif

#if defined(_ANDROID)
            /** @brief Waits until Android protector JNI context becomes available. */
            bool VEthernetExchanger::AwaitJniAttachThread(const ContextPtr& context, YieldContext& y) noexcept {
                // On the Android platform, when the VPN tunnel transport layer is enabled,
                // Ensure that the JVM thread has been attached to the PPP. Otherwise, the link cannot be protected,
                // Resulting in loop problems and VPN loopback crashes.
                bool attach_ok = false;
                while (!disposed_.load(std::memory_order_acquire)) {
                    if (std::shared_ptr<ppp::net::ProtectorNetwork> protector = switcher_->GetProtectorNetwork(); NULLPTR != protector) {
                        if (NULLPTR != protector->GetContext() && NULLPTR != protector->GetEnvironment()) {
                            attach_ok = true;
                            break;
                        }
                    }

                    bool sleep_ok = Sleep(10, context, y); // Poll.
                    if (!sleep_ok) {
                        break;
                    }
                }

                return attach_ok;
            }
#endif

            /** @brief Runs connect-handshake-run-reconnect loop until disposed. */
            bool VEthernetExchanger::Loopback(const ContextPtr& context, const StrandPtr& strand, YieldContext& y) noexcept {
                AppConfigurationPtr configuration = GetConfiguration();
                if (!configuration) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::AppConfigurationMissing);
                }
#if defined(_ANDROID)
                elif(!AwaitJniAttachThread(context, y)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::TunnelProtectionConfigureFailed);
                }
#endif
                const uint64_t base_delay_ms = static_cast<uint64_t>(configuration->client.reconnections.timeout) * 1000;
                const uint64_t max_delay_ms = static_cast<uint64_t>(configuration->client.reconnections.max_delay) * 1000;
                ClientReconnectionPolicy reconnection_policy(
                    base_delay_ms, max_delay_ms,
                    static_cast<uint32_t>(configuration->client.reconnections.jitter_percent));
                const bool multipath_enabled = configuration->client.multipath.enabled;
                if (multipath_enabled && !multipath_paths_.IsRunning() &&
                    !multipath_paths_.Start(configuration->client.multipath)) {
                    return ppp::diagnostics::SetLastError(
                        ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid);
                }

                bool run_once = false;
                std::optional<bool> next_primary_resume;
                std::optional<std::uint16_t> previous_primary_path;
                while (!disposed_.load(std::memory_order_acquire)) {
                    ExchangeToConnectingState();
#if defined(_IPHONE)
                    bool session_established = false;
#endif
                    bool mappings_registered = false;
                    ppp::app::multipath::PathManager::Attempt primary_path_slot;
                    std::shared_ptr<void> primary_path_lifetime;
                    bool primary_path_joined = false;
                    bool primary_ran = false;
                    bool retry_primary_immediately = false;
                    ITransmissionPtr transmission;
                    if (multipath_enabled) {
                        bool primary_slot_acquired = false;
                        {
                            std::lock_guard<std::mutex> lock(multipath_reconnect_mutex_);
                            multipath_reconnect_pending_ = false;
                            primary_slot_acquired = multipath_paths_.BeginAttemptReserved(
                                Executors::GetTickCount(), primary_path_slot, 0, previous_primary_path);
                        }
                        if (primary_slot_acquired) {
                            previous_primary_path = primary_path_slot.path_index;
                            multipath_paths_.MarkAuthenticating(primary_path_slot);
                            std::shared_ptr<ppp::app::multipath::PathAttempt> path_attempt;
                            // Surviving child carriers keep the server's ticket Active.
                            const bool resume = next_primary_resume.value_or(
                                multipath_resume_primary_.load(std::memory_order_acquire) &&
                                    multipath_paths_.JoinedCarriers() == 0);
                            bool retry_other_operation = false;
                            transmission = OpenMultipathCarrier(context, strand, primary_path_slot,
                                ppp::transmissions::TcpTransmissionRole::Main,
                                resume, path_attempt, y, &retry_other_operation);
                            if (retry_other_operation) {
                                next_primary_resume = !resume;
                                ppp::telemetry::Log(Level::kInfo, "multipath",
                                    "primary admission rejected; next operation=%s", resume ? "join" : "resume");
                            }
                            if (transmission && path_attempt) {
                                next_primary_resume.reset();
                                primary_path_lifetime = path_attempt->TakeLifetime();
                                path_attempt->Complete();
                                primary_path_joined = multipath_paths_.MarkJoined(
                                    primary_path_slot, primary_path_lifetime);
                                if (primary_path_joined) {
                                    std::lock_guard<std::mutex> lock(multipath_primary_mutex_);
                                    multipath_primary_transmission_ = transmission;
                                    multipath_primary_mux_channel_.reset();
                                    ppp::configurations::MultipathConfiguration::Path primary_path;
                                    if (multipath_paths_.GetPath(primary_path_slot.path_index, primary_path)) {
                                        multipath_primary_path_id_.assign(
                                            primary_path.id.data(), primary_path.id.size());
                                    }
                                    else {
                                        multipath_primary_path_id_.clear();
                                    }
                                    multipath_primary_mux_attached_.store(false,
                                        std::memory_order_release);
                                }
                                else {
                                    multipath_paths_.Fail(primary_path_slot,
                                        Executors::GetTickCount(),
                                        ppp::app::multipath::PathManager::Failure::Network);
                                    transmission->Dispose();
                                    transmission.reset();
                                }
                                primary_path_lifetime.reset();
                            }
                            else {
                                multipath_paths_.Fail(primary_path_slot, Executors::GetTickCount(),
                                    ppp::app::multipath::PathManager::Failure::Network);
                            }
                        }
                    }
                    else {
                        transmission = OpenTransmission(
                            context, strand, y, ppp::transmissions::TcpTransmissionRole::Main);
                    }
                    if (NULLPTR == transmission) {
                        server_url_.port = 0;
                        ppp::telemetry::Count("client_exchanger.connect.fail.open_transmission", 1);
                        ppp::telemetry::Log(Level::kInfo, "client_exchanger", "open transmission failed error=%d", (int)ppp::diagnostics::GetLastErrorCode());
                    }
                    else {
                        static constexpr int HandshakePending = 0;
                        static constexpr int HandshakeCompleted = 1;
                        static constexpr int HandshakeTimedOut = 2;
                        std::shared_ptr<std::atomic_int> handshake_state =
                            make_shared_object<std::atomic_int>(HandshakePending);
                        std::shared_ptr<boost::asio::steady_timer> handshake_timer =
                            make_shared_object<boost::asio::steady_timer>(*strand);
                        bool established = false;
                        bool transport_auth_failed = false;
                        if (NULLPTR == handshake_state || NULLPTR == handshake_timer) {
                            ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::MemoryAllocationFailed);
                        }
                        else {
                            const auto arm_handshake_timer =
                                [transmission, handshake_state, handshake_timer](
                                    int64_t timeout_ms) noexcept {
                                    handshake_timer->expires_after(
                                        std::chrono::milliseconds(std::max<int64_t>(1, timeout_ms)));
                                    handshake_timer->async_wait(
                                        [transmission, handshake_state](
                                            const boost::system::error_code& ec) noexcept {
                                            int expected = HandshakePending;
                                            if (ec == boost::system::errc::success &&
                                                handshake_state->compare_exchange_strong(
                                                    expected, HandshakeTimedOut,
                                                    std::memory_order_acq_rel)) {
                                                transmission->Dispose();
                                            }
                                        });
                                };
                            arm_handshake_timer(
                                static_cast<int64_t>(configuration->tcp.connect.timeout) * 1000);

                            InformationEnvelope initial_information;
                            bool has_initial_information = false;
                            bool sent_fresh_probe = false;
                            SessionResumeNegotiationResult negotiation =
                                SessionResumeNegotiationResult::Fresh;
                            const char* handshake_stage = "inner_handshake";
                            established = (multipath_enabled && transmission->IsHandshakeComplete()) ||
                                transmission->HandshakeServer(y, GetId(), true);
                            ppp::telemetry::Log(Level::kInfo, "multipath",
                                "primary handshake result ok=%u error=%d auth_method=%u binding=%u exporter=%u",
                                established ? 1u : 0u,
                                static_cast<int>(ppp::diagnostics::GetLastErrorCode()),
                                static_cast<unsigned int>(transmission->GetAuthenticatedCarrierMethod()),
                                transmission->IsAuthenticatedCarrierBindingActive() ? 1u : 0u,
                                transmission->HasAuthenticatedSessionExporter() ? 1u : 0u);

                            if (established && !multipath_enabled) {
                                // v2.2.0 strict transport-auth: an asymmetric configuration
                                // (local enabled != peer enabled) is a misconfiguration; fail
                                // the session instead of silently falling back to the
                                // unauthenticated legacy data path.  Loopback destinations
                                // are exempt (the server advertises no transport-auth
                                // capability for loopback ingress).
                                const auto transport_kind = transmission->GetTransportCarrierKind();
                                const bool loopback_destination = IsLoopbackServerDestination(configuration);
                                if (!loopback_destination &&
                                    (transport_kind == ppp::transmissions::AuthenticatedCarrierKind::Tcp ||
                                     transport_kind == ppp::transmissions::AuthenticatedCarrierKind::WebSocket) &&
                                    configuration->client.transport_auth.enabled !=
                                        transmission->PeerEnablesTransportAuthV1()) {
                                    ppp::telemetry::Count("client.transport_auth.strict_reject", 1);
                                    ppp::telemetry::Log(ppp::telemetry::Level::kInfo, "client_exchanger",
                                        "transport-auth mismatch: local_enabled=%d peer_enables=%d; failing session",
                                        configuration->client.transport_auth.enabled ? 1 : 0,
                                        transmission->PeerEnablesTransportAuthV1() ? 1 : 0);
                                    ppp::diagnostics::SetLastErrorCode(
                                        ppp::diagnostics::ErrorCode::SessionAuthFailed);
                                    established = false;
                                }
                            }
                            if (established && multipath_enabled) {
                                // RunMultipath has already authenticated and committed this carrier.
                                // Its inner handshake advertises the underlying TCP/WS capabilities,
                                // but Establish does not accept another transport-auth INFO exchange.
                                established = IsClientMultipathCarrierAuthenticated(
                                    transmission->GetAuthenticatedCarrierMethod(),
                                    transmission->IsAuthenticatedCarrierBindingActive(),
                                    transmission->HasAuthenticatedSessionExporter());
                                if (!established) {
                                    transport_auth_failed = true;
                                    ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::SessionAuthFailed);
                                    ppp::telemetry::Log(Level::kInfo, "multipath", "admission failed stage=inner-handshake-binding");
                                }
                            }
                            elif(established && ShouldRunClientTransportAuth(
                                    transmission->GetAuthenticatedCarrierKind(),
                                    configuration->client.transport_auth.enabled,
                                    transmission->PeerSupportsTransportAuthV1(),
                                    transmission->PeerEnablesTransportAuthV1())) {
                                arm_handshake_timer(
                                    configuration->transport_auth.handshake_timeout_ms);
                                established = AuthenticatePlainTransport(transmission, y);
                                transport_auth_failed = !established;
                            }
                            if (established) {
                                const bool recovery_carrier_eligible =
                                    IsClientSessionRecoveryCarrierEligible(
                                        transmission->GetAuthenticatedCarrierKind(),
                                        transmission->GetAuthenticatedCarrierMethod(),
                                        transmission->IsAuthenticatedCarrierBindingActive(),
                                        transmission->HasAuthenticatedSessionExporter());
                                const ClientSessionResumePreamble preamble =
                                    SelectClientSessionResumePreamble(
                                        configuration->client.session_resume.enabled,
                                        switcher_->IsVNet(),
                                        recovery_carrier_eligible,
                                        session_resume_armed_, session_resume_root_.IsSet());
                                if (preamble == ClientSessionResumePreamble::FreshProbe) {
                                    handshake_stage = "fresh_probe";
                                    established = EchoLanToRemoteExchanger(
                                        transmission, y) > -1;
                                    sent_fresh_probe = established;
                                }
                            }
                            if (established) {
                                handshake_stage = "session_negotiation";
                                negotiation = NegotiateSessionResume(transmission,
                                    initial_information,
                                    has_initial_information, y);
                                established = negotiation !=
                                    SessionResumeNegotiationResult::Failed;
                            }
                            if (established && multipath_enabled) {
                                multipath_resume_primary_.store(false, std::memory_order_release);
                                std::uint32_t grace = 0;
                                {
                                    std::lock_guard<std::mutex> lock(multipath_session_mutex_);
                                    grace = static_cast<std::uint32_t>(std::min<std::int64_t>(
                                        30000, std::chrono::duration_cast<std::chrono::milliseconds>(
                                            multipath_ticket_.grace).count()));
                                }
                                if (auto mux = mux_coordinator_->Session(); mux && !mux->is_disposed()) {
                                    mux->set_carrier_resume_policy(grace != 0, grace);
                                    mux->set_multipath_scheduler_policy(true,
                                        configuration->client.multipath.policy == "failover");
                                }
                            }
                            if (established) {
                                if (negotiation == SessionResumeNegotiationResult::Resumed) {
                                    established = datagram_manager_->RebindTransmission(transmission);
                                    if (!established) {
                                        ppp::diagnostics::SetLastErrorCode(
                                            ppp::diagnostics::ErrorCode::SessionTransportMissing);
                                    }
                                }
                                else {
                                    // A fresh session cannot inherit server-side UDP flow state.
                                    // Keep local handlers registered, but discard retained ports.
                                    datagram_manager_->ResetPorts();
                                }
                            }
                            if (established && has_initial_information) {
                                handshake_stage = "initial_information";
                                established = ApplyPreDataInformation(
                                    transmission, initial_information, y);
                            }
                            if (established && !sent_fresh_probe) {
                                handshake_stage = "lan_registration";
                                established = EchoLanToRemoteExchanger(transmission, y) > -1;
                            }

                            int expected = HandshakePending;
                            const bool handshake_timed_out = !handshake_state->compare_exchange_strong(
                                expected, HandshakeCompleted, std::memory_order_acq_rel) && expected == HandshakeTimedOut;
                            handshake_timer->cancel();
                            if (handshake_timed_out) {
                                if (multipath_enabled) {
                                    ppp::telemetry::Log(Level::kInfo, "multipath",
                                        "primary handshake timed out stage=%s", handshake_stage);
                                }
                                established = false;
                                ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::SocketTimeout);
                            }
                        }

#if defined(_WIN32)
                        if (established && !switcher_->CommitWindowsIPv6Egress()) {
                            switcher_->RollbackWindowsIPv6Egress();
                            established = false;
                            ppp::diagnostics::SetLastErrorCode(
                                ppp::diagnostics::ErrorCode::RouteAddFailed);
                        }
#endif
#if !defined(_ANDROID) && !defined(_IPHONE)
                        if (established) {
                            if (std::shared_ptr<VEthernetNetworkSwitcher> switcher = switcher_; NULLPTR != switcher) {
                                // Apply host routes and DNS before publishing
                                // Established. A failed system-state apply must
                                // follow the normal reconnect/failure path.
                                if (!switcher->TryApplyHostedNetworkRoutes(true)) {
                                    established = false;
                                    ppp::telemetry::Count("client_exchanger.route_setup.fail", 1);
                                }
                            }
                        }
#endif
#if defined(_WIN32)
                        if (!established) {
                            switcher_->RollbackWindowsIPv6Egress();
                        }
#endif
                        if (!established) {
                            if (multipath_enabled && primary_path_slot.valid && !primary_path_joined) {
                                multipath_paths_.Fail(primary_path_slot, Executors::GetTickCount(),
                                    ppp::app::multipath::PathManager::Failure::Network);
                                std::lock_guard<std::mutex> lock(multipath_session_mutex_);
                                if (multipath_ticket_.credential.IsSet()) {
                                    multipath_resume_primary_.store(true, std::memory_order_release);
                                    ppp::telemetry::Log(Level::kInfo, "multipath",
                                        "primary reconnect scheduled reason=primary_open_failed joined=%zu",
                                        multipath_paths_.JoinedCarriers());
                                }
                            }
                            if (!transport_auth_failed && IsTerminalSessionResumeError(
                                    ppp::diagnostics::GetLastErrorCode())) {
                                ClearSessionResumeState();
                            }
                            server_url_.port = 0;
                            ppp::telemetry::Count("client_exchanger.connect.fail.handshake", 1);
                            ppp::telemetry::Log(Level::kInfo, "client_exchanger", "exchanger handshake failed error=%d", (int)ppp::diagnostics::GetLastErrorCode());
                        }
                        else {
#if defined(_IPHONE)
                            session_established = true;
#endif
                            transmission_ = transmission;
                            ExchangeToEstablishState();
                            previous_primary_path.reset();
                            ppp::telemetry::Count("client_exchanger.connect", 1);
                            ppp::telemetry::Log(Level::kInfo, "client_exchanger", "exchanger connected");
                            bool main_run_ok = false;
                            if (SendRequestedIPv6Configuration(transmission, y)) {
                                RegisterAllMappingPorts();
                                mappings_registered = true;
                                ppp::telemetry::Log(Level::kInfo, "protocol", "session established role=main");
                                if (static_echo_.StaticEchoAllocatedToRemoteExchanger(y)) {
                                    reconnection_policy.Reset();
                                    primary_ran = true;
                                    if (Run(transmission, y)) {
                                        main_run_ok = true;
                                        run_once = true;
                                    }
                                }
                            }
                            if (IsTerminalSessionResumeError(
                                    ppp::diagnostics::GetLastErrorCode())) {
                                ClearSessionResumeState();
                            }
                            ppp::telemetry::Log(Level::kInfo, "protocol",
                                "session disposed role=main reason=loop_end ok=%d error=%d",
                                main_run_ok ? 1 : 0,
                                (int)ppp::diagnostics::GetLastErrorCode());

                            link_telemetry_.RecordFault();
                            ppp::diagnostics::LinkTelemetryGlobal::GetInstance().GetTotal().RecordFault();
                            ppp::telemetry::Count("client_exchanger.disconnect", 1);
                            ppp::telemetry::Log(Level::kInfo, "client_exchanger", "exchanger disconnecting");
                        }
                    }

                    if (!disposed_.load(std::memory_order_acquire)) {
                        ExchangeToReconnectingState();
                    }

                    // Multipath child carriers can keep VMUX alive while the primary
                    // PPP carrier reconnects. Legacy sessions still retire VMUX here.
                    if (!multipath_enabled) {
                        std::shared_ptr<vmux::vmux_net> mux = mux_coordinator_->Take();
                        mux_vlan_ = 0;
                        if (NULLPTR != mux) {
                            mux->close_exec();
                        }
                    }
                    datagram_manager_->RebindTransmission(NULLPTR);
                    static_echo_.StaticEchoClean();
                    if (mappings_registered) {
                        UnregisterAllMappingPorts();
                    }
                    if (transmission_ == transmission) {
                        transmission_.reset();
                    }
                    if (multipath_enabled && primary_path_joined) {
                        bool lost = false;
                        {
                            std::lock_guard<std::mutex> lock(multipath_primary_mutex_);
                            lost = multipath_paths_.CarrierLost(primary_path_slot,
                                Executors::GetTickCount(), primary_ran ? &retry_primary_immediately : nullptr);
                            if (multipath_primary_transmission_ == transmission) {
                                multipath_primary_transmission_.reset();
                                multipath_primary_mux_channel_.reset();
                                multipath_primary_mux_attached_.store(false,
                                    std::memory_order_release);
                            }
                        }
                        if (lost) {
                            std::lock_guard<std::mutex> lock(multipath_session_mutex_);
                            if (multipath_ticket_.credential.IsSet()) {
                                multipath_resume_primary_.store(true, std::memory_order_release);
                                ppp::telemetry::Log(Level::kInfo, "multipath",
                                    "primary reconnect scheduled reason=primary_lost joined=%zu",
                                    multipath_paths_.JoinedCarriers());
                            }
                        }
                    }
#if defined(_IPHONE)
                    if (session_established) {
                        ResetIosChildTransmissionSlots("main_transmission_end");
                    }
#endif
                    if (NULLPTR != transmission) {
                        transmission->Dispose();
                    }

                    if (disposed_.load(std::memory_order_acquire)) {
                        break;
                    }
                    if (retry_primary_immediately) {
                        ppp::telemetry::Count("multipath.primary.retry_immediately", 1);
                        continue;
                    }
                    const uint64_t entropy =
                        (static_cast<uint64_t>(static_cast<uint32_t>(RandomNext())) << 32) |
                        static_cast<uint32_t>(RandomNext());
                    const uint64_t delay_ms = reconnection_policy.OnFailure(entropy);
                    const bool retry = multipath_enabled ? WaitForMultipathReconnect(delay_ms, context, y)
                        : Sleep(static_cast<int64_t>(delay_ms), context, y);
                    if (!retry) {
                        break;
                    }
                }
                return run_once;
            }

            /** @brief Maintains vmux session and negotiates mux when required. */
            bool VEthernetExchanger::DoMuxEvents() noexcept {
                bool successes = false;
                while (!disposed_.load(std::memory_order_acquire)) {
                    AppConfigurationPtr configuration = GetConfiguration();
                    if (NULLPTR == configuration) {
                        break;
                    }
                    uint16_t max_connections = switcher_->mux_;
                    if (configuration && configuration->client.multipath.enabled) {
                        const int available = std::max(0, std::min(
                            configuration->client.multipath.max_connections,
                            static_cast<int>(multipath_paths_.SlotCount())));
                        max_connections = static_cast<std::uint16_t>(available);
                    }
                    if (max_connections == 0) {
                        break;
                    }

                    if (network_state_.load() != NetworkState_Established &&
                        !configuration->client.multipath.enabled) {
                        break;
                    }

                    std::shared_ptr<vmux::vmux_net> mux = mux_coordinator_->Session();
                    if (NULLPTR != mux) {
                        bool breaking = true;
                        successes = true;

                        if (mux->Vlan != mux_vlan_) {
                            mux->close_exec();
                        }
                        elif(!mux->update()) {
                            int64_t reconnection_timeout = static_cast<int64_t>(configuration->client.reconnections.timeout) * 1000;
                            uint64_t mux_last = mux->get_last();

                            uint64_t now = mux->now_tick();
                            if (now >= (mux_last + (uint64_t)reconnection_timeout)) {
                                mux_coordinator_->ResetIfCurrent(mux);
                                breaking = false;
                            }

                            mux->close_exec();
                        }

                        if (breaking) {
                            if (mux->is_established() && configuration->client.multipath.enabled &&
                                (!multipath_primary_mux_attached_.load(std::memory_order_acquire) ||
                                 multipath_paths_.JoinedCarriers() < mux->get_pool_target())) {
                                MuxConnectAllLinklayers(switcher_->GetBufferAllocator(), mux,
                                    GetTransmission());
                            }
                            break;
                        }
                    }
                    if (network_state_.load() != NetworkState_Established) {
                        break;
                    }

                    ppp::threading::Executors::StrandPtr vmux_strand;
                    ppp::threading::Executors::ContextPtr vmux_context = ppp::threading::Executors::SelectScheduler(vmux_strand);
                    if (NULLPTR == vmux_context) {
                        break;
                    }
                    if (NULLPTR == vmux_strand) {
                        vmux_strand = make_shared_object<ppp::threading::Executors::Strand>(vmux_context->get_executor());
                        if (NULLPTR == vmux_strand) {
                            break;
                        }
                    }
                    {
                        vmux::vmux_net::mux_mode mux_mode = vmux::vmux_net::parse_mode(configuration->GetEffectiveMuxMode());
                        mux = make_shared_object<vmux::vmux_net>(vmux_context, vmux_strand, max_connections, false, (switcher_->mux_acceleration_ & PPP_MUX_ACCELERATION_LOCAL) != 0, mux_mode);
                        if (NULLPTR == mux) {
                            break;
                        }
                        {
                            ppp::app::mux::TcpIntentConfig intent;
                            intent.enabled = configuration->mux.intent.enabled;
                            intent.mode = configuration->mux.intent.mode;
                            intent.window_ms = static_cast<std::uint64_t>(std::max(1, configuration->mux.intent.window_ms));
                            intent.min_samples = static_cast<std::size_t>(std::max(1, configuration->mux.intent.min_samples));
                            intent.hysteresis = static_cast<double>(configuration->mux.intent.hysteresis) / 100.0;
                            intent.hold_ms = static_cast<std::uint64_t>(std::max(0, configuration->mux.intent.hold_ms));
                            std::vector<ppp::app::mux::TcpIntentRule> rules;
                            for (const auto& configured : configuration->mux.intent.rules) {
                                const auto intent_value = configured.intent == "latency"
                                    ? ppp::app::mux::TcpIntent::Latency
                                    : configured.intent == "bandwidth"
                                        ? ppp::app::mux::TcpIntent::Bandwidth
                                        : ppp::app::mux::TcpIntent::Unknown;
                                for (const int port : configured.ports) {
                                    if (port < 1 || port > 65535 || intent_value == ppp::app::mux::TcpIntent::Unknown) continue;
                                    rules.push_back({intent_value, static_cast<std::uint16_t>(port), static_cast<std::uint16_t>(port), {}});
                                }
                            }
                            mux->set_intent_config(intent);
                            mux->set_intent_rules(rules);
                        }
                        const bool multipath_enabled = configuration->client.multipath.enabled;
                        std::weak_ptr<VEthernetExchanger> weak_self =
                            std::static_pointer_cast<VEthernetExchanger>(shared_from_this());
                        std::weak_ptr<vmux::vmux_net> weak_mux = mux;
                        mux->set_pool_grow_callback([weak_self, weak_mux, multipath_enabled](uint64_t token) noexcept -> bool {
                            auto self = weak_self.lock();
                            auto mux = weak_mux.lock();
                            if (!token || !self || !mux || self->disposed_.load(std::memory_order_acquire) ||
                                !self->mux_coordinator_->IsCurrent(mux) || mux->is_disposed() || !mux->is_established()) {
                                return false;
                            }
                            return multipath_enabled
                                ? self->MuxConnectAllLinklayers(mux->BufferAllocator, mux, nullptr, token)
                                : self->MuxGrowLinklayers(mux->BufferAllocator, mux, token);
                        });
                        if (multipath_enabled) {
                            mux->set_link_exit_callback([weak_self](const ITransmissionPtr& transmission, bool retired) noexcept {
                                auto self = weak_self.lock();
                                if (!self || !transmission) return;
                                {
                                    std::lock_guard<std::mutex> lock(self->multipath_primary_mutex_);
                                    if (self->multipath_primary_mux_channel_ == transmission) {
                                        self->multipath_primary_mux_channel_.reset();
                                        self->multipath_primary_mux_attached_.store(false,
                                            std::memory_order_release);
                                        return;
                                    }
                                }
                                ppp::app::multipath::PathManager::Attempt attempt;
                                {
                                    std::lock_guard<std::mutex> lock(self->multipath_link_attempts_mutex_);
                                    auto found = self->multipath_link_attempts_.find(transmission.get());
                                    if (found == self->multipath_link_attempts_.end()) return;
                                    attempt = found->second;
                                    self->multipath_link_attempts_.erase(found);
                                }
                                std::lock_guard<std::mutex> lock(self->multipath_reconnect_mutex_);
                                if (self->disposed_.load(std::memory_order_acquire)) return;
                                bool retry_immediately = false;
                                const bool removed = retired ? self->multipath_paths_.CarrierRetired(attempt)
                                    : self->multipath_paths_.CarrierLost(attempt, Executors::GetTickCount(),
                                        &retry_immediately);
                                if (!removed) return;
                                if (self->multipath_paths_.JoinedCarriers() == 0) {
                                    self->multipath_resume_primary_.store(true,
                                        std::memory_order_release);
                                }
                                if (retry_immediately) {
                                    self->multipath_reconnect_pending_ = true;
                                    if (self->multipath_reconnect_timer_) {
                                        Socket::Cancel(*self->multipath_reconnect_timer_);
                                    }
                                    ppp::telemetry::Count("multipath.primary.retry_after_child_loss", 1);
                                }
                            });
                            std::uint32_t grace_ms = 0;
                            {
                                std::lock_guard<std::mutex> lock(multipath_session_mutex_);
                                if (multipath_ticket_.credential.IsSet()) {
                                    grace_ms = static_cast<std::uint32_t>(std::min<std::int64_t>(
                                        30000, std::chrono::duration_cast<std::chrono::milliseconds>(
                                            multipath_ticket_.grace).count()));
                                }
                            }
                            mux->set_carrier_resume_policy(grace_ms != 0, grace_ms);
                            mux->set_multipath_scheduler_policy(true,
                                configuration->client.multipath.policy == "failover");
                        }

                        // turbo dynamic pool: raise the carrier-link ceiling to
                        // base * PPP_MUX_TURBO_FACTOR_MAX so the quality controller
                        // can grow the pool past --tun-mux under poor quality. The
                        // base (max_connections) is still what is established and
                        // negotiated on the wire; growth happens at runtime.
                        if (mux_mode == vmux::vmux_net::mux_mode_flow &&
                            NULLPTR != configuration && configuration->mux.turbo) {
                            uint32_t hard = (uint32_t)max_connections * (uint32_t)PPP_MUX_TURBO_FACTOR_MAX;
                            if (hard > UINT16_MAX) {
                                hard = UINT16_MAX;
                            }
                            mux->set_pool_hard_max((uint16_t)hard);
                        }
                    }

                    ITransmissionPtr vnet_transmission = GetTransmission();
                    if (NULLPTR == vnet_transmission) {
                        break;
                    }

                    ppp::threading::Executors::ContextPtr vnet_context = GetContext();
                    if (NULLPTR == vnet_context) {
                        break;
                    }

                    std::shared_ptr<ppp::threading::BufferswapAllocator> buffer_allocator = switcher_->GetBufferAllocator();
                    mux->AppConfiguration = configuration;
                    mux->BufferAllocator  = buffer_allocator;
#if defined(_LINUX)
                    mux->ProtectorNetwork = switcher_->GetProtectorNetwork();
#endif

                    for (;;) {
                        uint16_t vlan = (uint16_t)vmux::vmux_net::ftt_random_aid(1, UINT16_MAX);
                        if (vlan != 0 && vlan != mux_vlan_) {
                            mux_vlan_ = vlan;
                            mux->Vlan = vlan;
                            break;
                        }
                    }

                    std::shared_ptr<VirtualEthernetLinklayer> self = shared_from_this();
                    mux_coordinator_->Replace(mux);

                    successes = YieldContext::Spawn(buffer_allocator.get(), *vnet_context,
                        [self, this, vnet_transmission, mux, vnet_context, configuration](YieldContext& y) noexcept {
                            bool ok = false;
                            if (!disposed_.load(std::memory_order_acquire)) {
                                uint16_t max_connections = mux->get_max_connections();
                                // Advertise FLOW_V2 as an implementation capability, independent
                                // of the current scheduler preset. Whether it is *used* is decided
                                // later by the scheduler/intent request and peer intersection.
                                Byte ordering_caps = (Byte)vmux::vmux_net::ordering_caps_flow_v2;
                                ordering_caps |= (Byte)vmux::vmux_net::ordering_caps_write_fin;
                                // Separately ask for flow_v2 when this client's own preset needs
                                // it (flow+turbo / balance / stripe): the server otherwise decides
                                // from its own preset and may keep a compat global sequence space
                                // under this client's multi-link competition.
                                if (NULLPTR != configuration &&
                                    (configuration->client.multipath.enabled ||
                                     configuration->mux.intent.enabled ||
                                     vmux::vmux_net::mode_requires_flow_v2(
                                         mux->get_mode(), configuration->mux.turbo))) {
                                    ordering_caps |= (Byte)vmux::vmux_net::ordering_caps_flow_v2_request;
                                }
                                // Advertise reliability / FEC when enabled locally; the server
                                // intersects both ends and echoes the authoritative result.
                                if (NULLPTR != configuration &&
                                    (configuration->mux.reliability.enabled ||
                                        configuration->client.multipath.enabled)) {
                                    ordering_caps |= (Byte)vmux::vmux_net::ordering_caps_reliability;
                                    if (configuration->mux.fec.enabled) {
                                        ordering_caps |= (Byte)vmux::vmux_net::ordering_caps_fec;
                                    }
                                }
                                if (configuration->client.multipath.enabled &&
                                    (configuration->client.multipath.policy == "failover" || configuration->mux.turbo)) {
                                    ordering_caps |= (Byte)vmux::vmux_net::ordering_caps_lazy_pool;
                                }
                                ok = DoMux(vnet_transmission, mux->Vlan, max_connections, (switcher_->mux_acceleration_ & PPP_MUX_ACCELERATION_REMOTE) != 0, ordering_caps, y);
                            }

                            if (!ok) {
                                mux->close_exec();
                            }
                        });
                    break;
                }

                if (!successes) {
                    std::shared_ptr<vmux::vmux_net> mux = mux_coordinator_->Take();
                    if (NULLPTR != mux) {
                        mux->close_exec();
                    }
                }

                return successes;
            }

            /** @brief Derives mux state from current vmux runtime object. */
            VEthernetExchanger::NetworkState VEthernetExchanger::GetMuxNetworkState() noexcept {
                if (disposed_.load(std::memory_order_acquire)) {
                    return NetworkState_Reconnecting;
                }

                std::shared_ptr<vmux::vmux_net> mux = mux_coordinator_->Session();
                if (NULLPTR == mux) {
                    return NetworkState_Connecting;
                }

                if (mux->is_disposed()) {
                    return NetworkState_Reconnecting;
                }

                if (mux->is_established()) {
                    return NetworkState_Established;
                }

                return NetworkState_Connecting;
            }

            ppp::app::mux::MuxRuntimeState VEthernetExchanger::GetMuxRuntimeState() noexcept {
                if (std::shared_ptr<vmux::vmux_net> mux = mux_coordinator_->Session(); NULLPTR != mux) {
                    return mux_coordinator_->RuntimeState();
                }

                ppp::app::mux::MuxRuntimeState state;
                if (auto configuration = GetConfiguration(); NULLPTR != configuration) {
                    const ppp::string requested = configuration->GetEffectiveMuxMode();
                    state.requested_mode.assign(requested.data(), requested.size());
                }
                if (state.requested_mode.empty()) {
                    state.requested_mode = "compat";
                }
                state.effective_mode = "compat";
                state.receiver_ordering = "compat";
                if (state.requested_mode != "compat") {
                    state.fallback_reason = "mux_inactive";
                }
                ppp::app::mux::FillMuxPresentation(state);
                return state;
            }

            /** @brief Establishes all required vmux child linklayers. */
            bool VEthernetExchanger::MuxConnectAllLinklayers(
                const std::shared_ptr<ppp::threading::BufferswapAllocator>& allocator,
                const std::shared_ptr<void>& session,
                const ITransmissionPtr& primary_transmission, uint64_t token) noexcept {
                using ppp::app::protocol::VirtualEthernetTcpipConnection;
                const std::shared_ptr<vmux::vmux_net> mux =
                    std::static_pointer_cast<vmux::vmux_net>(session);

                std::shared_ptr<boost::asio::io_context> context = mux->get_context();
                if (NULLPTR == context) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::RuntimeIoContextMissing);
                }

                auto self = std::static_pointer_cast<VEthernetExchanger>(shared_from_this());
                auto strand = mux->get_strand();
                const auto configuration = GetConfiguration();
                const bool multipath_enabled = configuration && configuration->client.multipath.enabled;
                if (token && !multipath_enabled) return false;
                if (multipath_enabled && multipath_child_connecting_.exchange(true, std::memory_order_acq_rel)) {
                    return !token; // a normal fill is already in progress; a trial has not been claimed
                }

                const bool spawned = YieldContext::Spawn(allocator.get(), *context, strand.get(),
                    [self, this, mux, context, strand, multipath_enabled,
                        primary_transmission, token](YieldContext& y) noexcept -> bool {
                        struct ConnectGuard final {
                            std::atomic_bool* active;
                            ~ConnectGuard() { if (active) active->store(false, std::memory_order_release); }
                        } connect_guard{multipath_enabled ? &multipath_child_connecting_ : nullptr};
                        if (disposed_.load(std::memory_order_acquire) || !mux_coordinator_->IsCurrent(mux) ||
                            mux->is_disposed() || (token && !mux->is_established())) {
                            if (token) {
                                mux->pool_dial_failed(token);
                                return false;
                            }
                            mux->close_exec();
                            return false;
                        }

                        int max_connections = mux->get_max_connections();
                        int bok_connections = 0;

                        const uint32_t& tx_seq = mux->get_tx_seq();
                        const uint32_t& rx_ack = mux->get_rx_ack();
                        if (!token && !mux->is_established() && !mux->ftt(vmux::vmux_net::ftt_random_aid(1, INT32_MAX), vmux::vmux_net::ftt_random_aid(1, INT32_MAX))) {
                            mux->close_exec();
                            return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::ProtocolMuxFailed);
                        }

                        if (multipath_enabled) {
                            int attached_count = 0;
                            ITransmissionPtr main;
                            std::string primary_path_id;
                            if (!token) {
                                std::lock_guard<std::mutex> lock(multipath_primary_mutex_);
                                main = primary_transmission ? primary_transmission : multipath_primary_transmission_;
                                primary_path_id = multipath_primary_path_id_;
                            }
                            if (main && !multipath_primary_mux_attached_.load(std::memory_order_acquire)) {
                                auto secured = std::dynamic_pointer_cast<ppp::transmissions::MultipathTransmission>(main);
                                ITransmissionPtr mux_channel = secured ? secured->CreateMuxSubchannel() : nullptr;
                                // Primary forwarding gets its own strand on the VMUX context, so
                                // this path's handshake/forwarding coroutine never queues behind
                                // mux-wide work on the VMUX strand. Only the connection moves: the
                                // main transmission keeps the strand that owns its socket, and the
                                // attach itself still runs on the VMUX strand through do_yield().
                                std::shared_ptr<VirtualEthernetTcpipConnection> connection;
                                if (mux_channel) {
                                    ppp::threading::Executors::StrandPtr primary_connection_strand =
                                        make_shared_object<ppp::threading::Executors::Strand>(context->get_executor());
                                    if (NULLPTR == primary_connection_strand) {
                                        ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::MemoryAllocationFailed);
                                    }
                                    else {
                                        std::shared_ptr<boost::asio::ip::tcp::socket> default_socket;
                                        connection = make_shared_object<VirtualEthernetTcpipConnection>(
                                            mux->AppConfiguration, context, primary_connection_strand, GetId(), default_socket);
                                    }
                                }
                                if (connection && connection->ConnectMux(y, mux_channel,
                                    mux->Vlan, rx_ack, tx_seq)) {
                                    {
                                        std::lock_guard<std::mutex> lock(multipath_primary_mutex_);
                                        multipath_primary_mux_channel_ = mux_channel;
                                        multipath_primary_mux_attached_.store(true,
                                            std::memory_order_release);
                                    }
                                    const bool attached = mux->do_yield(y,
                                        [self, mux, connection, primary_path_id]() noexcept -> bool {
                                            if (self->disposed_.load(std::memory_order_acquire) ||
                                                !self->mux_coordinator_->IsCurrent(mux)) return false;
                                            vmux::vmux_net::vmux_linklayer_ptr linklayer;
                                            vmux::vmux_net::vmux_native_add_linklayer_after_success_before_callback handling;
                                            auto transport = ppp::app::mux::MakeMuxTransport(
                                                connection, {}, primary_path_id);
                                            if (!mux->add_linklayer(transport, linklayer, handling)) return false;
                                            linklayer->pool_primary_ = true;
                                            return true;
                                        });
                                    if (attached) ++attached_count;
                                    else {
                                        std::lock_guard<std::mutex> lock(multipath_primary_mutex_);
                                        multipath_primary_mux_channel_.reset();
                                        multipath_primary_mux_attached_.store(false,
                                            std::memory_order_release);
                                        mux_channel->Dispose();
                                    }
                                }
                            }
                            // JoinedCarriers includes the primary independently of its mux channel.
                            const int child_limit = token ? 1 : std::max(0,
                                static_cast<int>(mux->get_pool_target()) - static_cast<int>(multipath_paths_.JoinedCarriers()));
                            std::optional<uint16_t> preferred_path;
                            if (token && !mux->get_pool_trial_path().empty()) {
                                for (uint16_t index = 0; index < ppp::configurations::MultipathConfiguration::MaxPaths; ++index) {
                                    ppp::configurations::MultipathConfiguration::Path path;
                                    if (!multipath_paths_.GetPath(index, path)) break;
                                    if (std::string_view(path.id.data(), path.id.size()) == mux->get_pool_trial_path()) {
                                        preferred_path = index;
                                        break;
                                    }
                                }
                            }
                            for (int i = 0; i < child_limit; ++i) {
                                if (disposed_.load(std::memory_order_acquire) ||
                                    !mux_coordinator_->IsCurrent(mux) || mux->is_disposed()) break;
                                if (!token && multipath_paths_.JoinedCarriers() >= mux->get_pool_target()) break;
                                // Every carrier gets its own strand so this path's dial, socket
                                // read/write completions and relay loops never queue behind the
                                // VMUX session strand or another path's carrier. The VMUX strand
                                // itself stays reserved for mux-wide state.
                                ppp::threading::Executors::StrandPtr carrier_strand =
                                    make_shared_object<ppp::threading::Executors::Strand>(context->get_executor());
                                if (NULLPTR == carrier_strand) {
                                    ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::MemoryAllocationFailed);
                                    break;
                                }
                                ppp::app::multipath::PathManager::Attempt path_slot;
                                {
                                    std::lock_guard<std::mutex> lock(multipath_primary_mutex_);
                                    const std::size_t reserve = multipath_primary_transmission_ ? 0 : 1;
                                    if (!multipath_paths_.BeginAttempt(Executors::GetTickCount(), path_slot,
                                            token != 0, mux->get_pool_path_floor() != 0, preferred_path,
                                            reserve, std::nullopt)) break;
                                }

                                multipath_paths_.MarkAuthenticating(path_slot);
                                std::shared_ptr<ppp::app::multipath::PathAttempt> path_attempt;
                                ITransmissionPtr transmission = OpenMultipathCarrier(
                                    context, carrier_strand, path_slot,
                                    ppp::transmissions::TcpTransmissionRole::Child,
                                    false, path_attempt, y);
                                if (!transmission || !path_attempt) {
                                    multipath_paths_.Fail(path_slot, Executors::GetTickCount(),
                                        ppp::app::multipath::PathManager::Failure::Network);
                                    continue;
                                }
                                // The server reads the PPP session ID and primary/child role
                                // after authenticated Join commit, before it can accept MUXON.
                                if (!transmission->HandshakeServer(y, GetId(), false) ||
                                    !IsClientMultipathCarrierAuthenticated(transmission->GetAuthenticatedCarrierMethod(),
                                        transmission->IsAuthenticatedCarrierBindingActive(),
                                        transmission->HasAuthenticatedSessionExporter()) || !path_attempt->IsActive()) {
                                    path_attempt->Complete();
                                    multipath_paths_.Fail(path_slot, Executors::GetTickCount(),
                                        ppp::app::multipath::PathManager::Failure::Authentication);
                                    transmission->Dispose();
                                    continue;
                                }
                                std::shared_ptr<void> lease = path_attempt->TakeLifetime();
                                path_attempt->Complete();

                                std::shared_ptr<boost::asio::ip::tcp::socket> default_socket;
                                auto connection = make_shared_object<VirtualEthernetTcpipConnection>(
                                    mux->AppConfiguration, context, carrier_strand, GetId(), default_socket);
                                if (!connection || !connection->ConnectMux(y, transmission,
                                    mux->Vlan, rx_ack, tx_seq)) {
                                    multipath_paths_.Fail(path_slot, Executors::GetTickCount(),
                                        ppp::app::multipath::PathManager::Failure::Network);
                                    transmission->Dispose();
                                    continue;
                                }
                                const auto carrier = connection->GetTransmission();
                                if (!carrier || !multipath_paths_.MarkJoined(path_slot, lease)) {
                                    multipath_paths_.Fail(path_slot, Executors::GetTickCount(),
                                        ppp::app::multipath::PathManager::Failure::Network);
                                    transmission->Dispose();
                                    continue;
                                }
                                try {
                                    std::lock_guard<std::mutex> lock(multipath_link_attempts_mutex_);
                                    multipath_link_attempts_.emplace(carrier.get(), path_slot);
                                }
                                catch (...) {
                                    multipath_paths_.CarrierLost(path_slot, Executors::GetTickCount());
                                    transmission->Dispose();
                                    continue;
                                }
                                ppp::configurations::MultipathConfiguration::Path attached_path;
                                std::string path_id;
                                if (multipath_paths_.GetPath(path_slot.path_index, attached_path)) {
                                    path_id.assign(attached_path.id.data(), attached_path.id.size());
                                }
                                const bool attached = mux->do_yield(y,
                                    [self, mux, connection, path_id, token]() noexcept -> bool {
                                        if (self->disposed_.load(std::memory_order_acquire) ||
                                            !self->mux_coordinator_->IsCurrent(mux) || mux->is_disposed()) return false;
                                        if (!token && self->multipath_paths_.JoinedCarriers() > mux->get_pool_target()) return false;
                                        vmux::vmux_net::vmux_linklayer_ptr linklayer;
                                        vmux::vmux_net::vmux_native_add_linklayer_after_success_before_callback handling;
                                        auto transport = ppp::app::mux::MakeMuxTransport(
                                            connection, {}, path_id);
                                        return token ? mux->add_pool_trial_linklayer(transport, linklayer, handling, token)
                                                     : mux->add_linklayer(transport, linklayer, handling);
                                    });
                                if (!attached) {
                                    {
                                        std::lock_guard<std::mutex> lock(multipath_link_attempts_mutex_);
                                        multipath_link_attempts_.erase(carrier.get());
                                    }
                                    multipath_paths_.CarrierLost(path_slot, Executors::GetTickCount());
                                    transmission->Dispose();
                                    continue;
                                }
                                ++bok_connections;
                            }
                            if (token) {
                                if (!bok_connections) mux->pool_dial_failed(token);
                                return bok_connections != 0;
                            }
                            if (mux->is_established() || attached_count > 0 || bok_connections > 0) return true;
                            mux->close_exec();
                            return ppp::diagnostics::SetLastError(
                                ppp::diagnostics::ErrorCode::ProtocolMuxFailed);
                        }

                        for (int i = 0; i < max_connections; i++) {
                            if (disposed_.load(std::memory_order_acquire) || !mux_coordinator_->IsCurrent(mux)) {
                                bok_connections = -1;
                                break;
                            }

                            if (mux->is_established()) {
                                return true;
                            }

                            ITransmissionPtr transmission = ConnectTransmission(context, strand, y);
                            if (NULLPTR == transmission) {
                                break;
                            }

                            std::shared_ptr<boost::asio::ip::tcp::socket> default_socket;
                            std::shared_ptr<VirtualEthernetTcpipConnection> connection =
                                make_shared_object<VirtualEthernetTcpipConnection>(
                                    mux->AppConfiguration, context, strand, GetId(), default_socket);
                            if (NULLPTR == connection) {
                                ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::MemoryAllocationFailed);
                                break;
                            }

                            // In this lightweight and simple vmux circuit switch, seq and ack are delivered by the client, and the server and client are opposite.
                            if (!connection->ConnectMux(y, transmission, mux->Vlan, rx_ack, tx_seq)) {
                                if (ppp::diagnostics::ErrorCode::Success == ppp::diagnostics::GetLastErrorCode()) {
                                    ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::ProtocolMuxFailed);
                                }
                                break;
                            }

                            bool bok = mux->do_yield(y,
                                [self, mux, connection]() noexcept -> bool {
                                    if (self->disposed_.load(std::memory_order_acquire) ||
                                        !self->mux_coordinator_->IsCurrent(mux)) return false;
                                    vmux::vmux_net::vmux_linklayer_ptr linklayer;
                                    vmux::vmux_net::vmux_native_add_linklayer_after_success_before_callback handling;
                                    auto transport = ppp::app::mux::MakeMuxTransport(connection);
                                    return mux->add_linklayer(transport, linklayer, handling);
                                });

                            if (!bok) {
                                if (ppp::diagnostics::ErrorCode::Success == ppp::diagnostics::GetLastErrorCode()) {
                                    ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::ProtocolMuxFailed);
                                }
                                break;
                            }

                            bok_connections++;
                        }

                        if (bok_connections >= max_connections) {
                            return true;
                        }

                        mux->close_exec();
                        if (!disposed_.load(std::memory_order_acquire) && ppp::diagnostics::ErrorCode::Success == ppp::diagnostics::GetLastErrorCode()) {
                            ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::ProtocolMuxFailed);
                        }
                        return false;
                    });
                if (!spawned && multipath_enabled) {
                    multipath_child_connecting_.store(false, std::memory_order_release);
                }
                return spawned;
            }

            /** @brief Dials one extra legacy carrier without disturbing the established session. */
            bool VEthernetExchanger::MuxGrowLinklayers(const std::shared_ptr<ppp::threading::BufferswapAllocator>& allocator, const std::shared_ptr<void>& session, uint64_t token) noexcept {
                using ppp::app::protocol::VirtualEthernetTcpipConnection;
                const std::shared_ptr<vmux::vmux_net> mux =
                    std::static_pointer_cast<vmux::vmux_net>(session);

                if (!mux || !token) {
                    return false;
                }

                std::shared_ptr<boost::asio::io_context> context = mux->get_context();
                if (NULLPTR == context) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::RuntimeIoContextMissing);
                }

                auto self = std::static_pointer_cast<VEthernetExchanger>(shared_from_this());
                auto strand = mux->get_strand();

                return YieldContext::Spawn(allocator.get(), *context, strand.get(),
                    [self, mux, token, context, strand](YieldContext& y) noexcept -> bool {
                        if (!self->disposed_.load(std::memory_order_acquire) && self->mux_coordinator_->IsCurrent(mux) &&
                            !mux->is_disposed() && mux->is_established()) {
                            ITransmissionPtr transmission = self->ConnectTransmission(context, strand, y);
                            if (transmission) {
                                std::shared_ptr<boost::asio::ip::tcp::socket> default_socket;
                                auto connection = make_shared_object<VirtualEthernetTcpipConnection>(
                                    mux->AppConfiguration, context, strand, self->GetId(), default_socket);
                                if (connection && connection->ConnectMux(y, transmission, mux->Vlan,
                                    mux->get_rx_ack(), mux->get_tx_seq())) {
                                    const bool attached = mux->do_yield(y, [self, mux, connection, token]() noexcept -> bool {
                                        if (self->disposed_.load(std::memory_order_acquire) ||
                                            !self->mux_coordinator_->IsCurrent(mux) || mux->is_disposed()) return false;
                                        vmux::vmux_net::vmux_linklayer_ptr linklayer;
                                        vmux::vmux_net::vmux_native_add_linklayer_after_success_before_callback handling;
                                        auto transport = ppp::app::mux::MakeMuxTransport(connection);
                                        return mux->add_pool_trial_linklayer(transport, linklayer, handling, token);
                                    });
                                    if (attached) return true;
                                }
                                transmission->Dispose();
                            }
                        }
                        // Both start and resume run on the captured mux strand.
                        mux->pool_dial_failed(token);
                        return false;
                    });
            }

            /** @brief Removes a deadline timer from tracking table and cancels it. */
            bool VEthernetExchanger::ReleaseDeadlineTimer(const boost::asio::steady_timer* deadline_timer) noexcept {
                if (NULLPTR == deadline_timer) {
                    return false;
                }

                DeadlineTimerPtr reference;
                for (;;) {
                    SynchronizedObjectScope scope(syncobj_);
                    Dictionary::TryRemove(deadline_timers_, (void*)deadline_timer, reference);
                    break;
                }

                if (NULLPTR == reference) {
                    return false;
                }

                Socket::Cancel(*reference);
                return true;
            }

            /** @brief Creates and tracks one asynchronous deadline timer. */
            bool VEthernetExchanger::NewDeadlineTimer(const ContextPtr& context, int64_t timeout, const ppp::function<void(bool)>& event) noexcept {
                std::shared_ptr<boost::asio::steady_timer> t = make_shared_object<boost::asio::steady_timer>(*context);
                if (NULLPTR == t) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::RuntimeTimerCreateFailed);
                }

                SynchronizedObjectScope scope(syncobj_);
                if (disposed_.load(std::memory_order_acquire)) {
                    return false;
                }
                else {
                    timeout = std::max<int64_t>(1, timeout);
                }

                auto self = shared_from_this();
                boost::asio::steady_timer* deadline_timer = t.get();

                t->expires_after(Timer::DurationTime(timeout));
                t->async_wait(
                    [self, this, deadline_timer, event](const boost::system::error_code& ec) noexcept {
                        ReleaseDeadlineTimer(deadline_timer);
                        event(ec == boost::system::errc::success);
                    });

                // Copy rather than move: on a failed emplace the node (and a moved-in
                // pointer) is discarded, and t must stay valid for the cancel below.
                auto r = deadline_timers_.emplace(deadline_timer, t);
                if (r.second) {
                    return true;
                }

                Socket::Cancel(*t);
                return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::RuntimeTimerCreateFailed);
            }

            /** @brief Transitions state to established and initializes keepalive schedule. */
            void VEthernetExchanger::ExchangeToEstablishState() noexcept {
                uint64_t now = Executors::GetTickCount();
                keepalive_policy_.OnConnected(
                    now,
                    RandomNext(SEND_ECHO_KEEP_ALIVE_PACKET_MIN_TIMEOUT,
                        SEND_ECHO_KEEP_ALIVE_PACKET_MAX_TIMEOUT));
                {
                    std::lock_guard<std::mutex> scope(runtime_state_mutex_);
                    network_state_.store(NetworkState_Established, std::memory_order_relaxed);
                }
                reconnection_count_ = 0;
                if (switcher_) switcher_->OnExchangerEstablished();
            }

            /** @brief Transitions state to connecting. */
            void VEthernetExchanger::ExchangeToConnectingState() noexcept {
                keepalive_policy_.Reset();
                const uint64_t p2p_generation = ++p2p_offer_generation_;
                p2p_offer_session_.AdvanceGeneration(p2p_generation);
                {
                    std::lock_guard<std::mutex> scope(runtime_state_mutex_);
                    network_state_.store(NetworkState_Connecting, std::memory_order_relaxed);
                    p2p_state_.store(configured_p2p_state_, std::memory_order_relaxed);
                }
                ResetP2PCandidateTransport();
            }

            /** @brief Transitions state to reconnecting and increments retry count. */
            void VEthernetExchanger::ExchangeToReconnectingState() noexcept {
                keepalive_policy_.Reset();
                const uint64_t p2p_generation = ++p2p_offer_generation_;
                p2p_offer_session_.AdvanceGeneration(p2p_generation);
                {
                    std::lock_guard<std::mutex> scope(runtime_state_mutex_);
                    network_state_.store(NetworkState_Reconnecting, std::memory_order_relaxed);
                    p2p_state_.store(configured_p2p_state_, std::memory_order_relaxed);
                }
                ResetP2PCandidateTransport();
                if (reconnection_count_ < std::numeric_limits<int>::max()) {
                    ++reconnection_count_;
                }
#if defined(_IPHONE)
                ResetIosChildTransmissionSlots("reconnecting");
#endif
            }

            VEthernetExchanger::RuntimeStateSnapshot VEthernetExchanger::GetRuntimeState() const noexcept {
                RuntimeStateSnapshot snapshot;
                snapshot.p2p_gate_reason = p2p_gate_reason_.load(std::memory_order_relaxed);
                snapshot.network_state = network_state_.load(std::memory_order_relaxed);
                if (disposed_.load(std::memory_order_acquire)) {
                    snapshot.p2p_state = ppp::p2p::P2PState::Disabled;
                }
                else if (snapshot.network_state != NetworkState_Established) {
                    snapshot.p2p_state = configured_p2p_state_;
                }
                else {
                    snapshot.p2p_state = p2p_state_.load(std::memory_order_relaxed);
                }
                std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                snapshot.peers.reserve(p2p_v2_peers_.size());
                for (const auto& item : p2p_v2_peers_) {
                    const auto& peer = *item.second;
                    const auto channel = peer.channel.Snapshot();
                    ppp::app::runtime::RuntimePeerSnapshot current;
                    current.peer_uuid = PeerUuidText(peer.peer_uuid);
                    const auto configured_priority = p2p_peer_priorities_.find(peer.peer_uuid);
                    current.p2p_priority = ppp::p2p::P2PPeerPriorityName(
                        configured_priority == p2p_peer_priorities_.end()
                            ? p2p_peer_priority_.load(std::memory_order_acquire)
                            : configured_priority->second);
                    current.virtual_ip = peer.virtual_ip;
                    current.state = channel.state;
                    current.effective_path = channel.effective_path ? channel.effective_path : "relay";
                    current.has_current = channel.has_current;
                    current.has_pending = channel.has_pending;
                    current.has_previous = channel.has_previous;
                    current.pending_ready = channel.pending_ready;
                    current.migration_pending = channel.migration_pending;
                    current.generation = channel.generation;
                    current.key_generation = channel.key_generation;
                    current.key_deadline_ms = channel.key_deadline_ms;
                    current.last_receive_ms = channel.last_receive_ms;
                    current.local_candidate = RuntimeEndpointText(peer.local_candidate);
                    current.peer_candidate = RuntimeEndpointText(peer.peer_candidate);
                    snapshot.peers.emplace_back(std::move(current));
                }
                std::sort(snapshot.peers.begin(), snapshot.peers.end(),
                    [](const auto& left, const auto& right) {
                        return left.virtual_ip < right.virtual_ip;
                    });
                return snapshot;
            }

            ppp::app::multipath::RuntimeState VEthernetExchanger::GetMultipathRuntimeState() noexcept {
                using MultipathState = ppp::app::multipath::PathManager::State;
                using MultipathFailure = ppp::app::multipath::PathManager::Failure;
                ppp::app::multipath::RuntimeState state;
                AppConfigurationPtr configuration = GetConfiguration();
                if (!configuration || !configuration->client.multipath.enabled) {
                    state.state = "disabled";
                    return state;
                }

                const auto& multipath = configuration->client.multipath;
                state.enabled = true;
                state.policy.assign(multipath.policy.data(), multipath.policy.size());
                state.paths.reserve(multipath.paths.size());
                const auto control_rank = [](ppp::app::multipath::PathState value) noexcept {
                    switch (value) {
                    case ppp::app::multipath::PathState::Active: return 6;
                    case ppp::app::multipath::PathState::Warming: return 5;
                    case ppp::app::multipath::PathState::Probing: return 4;
                    case ppp::app::multipath::PathState::Degraded: return 3;
                    case ppp::app::multipath::PathState::Backoff: return 2;
                    case ppp::app::multipath::PathState::Disabled: return 1;
                    default: return 0;
                    }
                };
                const auto control_state_rank = [](const std::string& value) noexcept {
                    if (value == "active") return 6;
                    if (value == "warming") return 5;
                    if (value == "probing") return 4;
                    if (value == "degraded") return 3;
                    if (value == "backoff") return 2;
                    if (value == "disabled") return 1;
                    return 0;
                };
                for (const auto& configured_path : multipath.paths) {
                    ppp::app::multipath::RuntimePathState path;
                    path.id.assign(configured_path.id.data(), configured_path.id.size());
                    path.state = "waiting";
                    state.paths.emplace_back(std::move(path));
                }

                for (std::size_t slot_index = 0; slot_index < multipath_paths_.SlotCount(); ++slot_index) {
                    ppp::app::multipath::PathManager::SlotSnapshot slot;
                    if (!multipath_paths_.GetSlot(slot_index, slot) || slot.path_index >= state.paths.size()) {
                        continue;
                    }
                    auto& path = state.paths[slot.path_index];
                    ppp::app::multipath::PathControlSnapshot control_snapshot;
                    if (multipath_paths_.GetPathControlSnapshot(slot_index, control_snapshot) &&
                        control_rank(control_snapshot.state) > control_state_rank(path.control_state)) {
                        path.control_state = ppp::app::multipath::PathStateName(control_snapshot.state);
                    }
                    path.reconnect_attempts = std::max(path.reconnect_attempts, slot.failures);
                    if (slot.state == MultipathState::Joined) {
                        ++path.carriers;
                        path.state = "joined";
                    }
                    elif(slot.state == MultipathState::Authenticating && path.state != "joined") {
                        path.state = "authenticating";
                    }
                    elif(slot.state == MultipathState::Connecting && path.state != "joined" && path.state != "authenticating") {
                        path.state = "connecting";
                    }
                    elif(slot.state == MultipathState::Backoff && path.state == "waiting") {
                        path.state = "backoff";
                    }
                    if (slot.state == MultipathState::Backoff) {
                        switch (slot.failure) {
                        case MultipathFailure::Authentication: path.error_code = "authentication_failed"; break;
                        case MultipathFailure::Configuration: path.error_code = "configuration_invalid"; break;
                        case MultipathFailure::Capacity: path.error_code = "capacity_exceeded"; break;
                        case MultipathFailure::Timeout: path.error_code = "attempt_timeout"; break;
                        case MultipathFailure::Network: path.error_code = "network_unavailable"; break;
                        default: break;
                        }
                    }
                }

                for (const auto& path : state.paths) {
                    if (path.carriers != 0) {
                        ++state.active_paths;
                    }
                }
                const auto mux = mux_coordinator_->Session();
                if (mux && !mux->is_disposed()) {
                    auto mux_stats = mux->get_multipath_runtime_stats();
                    if (mux_stats.session_id != 0) {
                        state.vmux_session_id = mux_stats.session_id;
                        state.reorder_events = mux_stats.reorder_events;
                        state.reorder_buffered_bytes = mux_stats.reorder_buffered_bytes;
                    }
                    state.intent = mux_stats.intent;
                    state.links = std::move(mux_stats.links);
                    for (const auto& mux_path : mux_stats.paths) {
                        auto found = std::find_if(state.paths.begin(), state.paths.end(),
                            [&mux_path](const auto& path) { return path.id == mux_path.path_id; });
                        if (found == state.paths.end()) continue;
                        found->tx_bytes = mux_path.tx_bytes;
                        found->rx_bytes = mux_path.rx_bytes;
                        found->inflight_bytes = mux_path.inflight_bytes;
                        found->retransmit_bytes = mux_path.retransmit_bytes;
                        found->tx_unique_payload_bytes = mux_path.tx_unique_payload_bytes;
                        found->rx_unique_payload_bytes = mux_path.rx_unique_payload_bytes;
                        if (mux_path.has_rtt) found->rtt_ms = mux_path.rtt_ms;
                        if (mux_path.has_telemetry) {
                            found->capacity_rate_bytes_per_second =
                                mux_path.capacity_rate_bytes_per_second;
                            found->queue_delay_ms = mux_path.queue_delay_ms;
                            found->bdp_bytes = mux_path.bdp_bytes;
                            found->confidence = mux_path.confidence;
                            found->at_capacity = mux_path.at_capacity;
                        }
                    }
                    const auto remaining = mux->get_carrier_resume_remaining_ms();
                    if (remaining != 0) {
                        state.remaining_grace_ms = remaining;
                    }
                    if (mux->get_ordering_mode() == vmux::vmux_net::ordering_flow_v2) {
                        state.capabilities.emplace_back("flow_v2");
                    }
                    if (mux->reliability_agreed()) {
                        state.capabilities.emplace_back("reliability");
                    }
                    if (mux->fec_agreed()) {
                        state.capabilities.emplace_back("fec");
                    }
                }
                if (disposed_.load(std::memory_order_acquire)) {
                    state.state = "stopped";
                }
                elif(state.active_paths != 0) {
                    state.state = "active";
                }
                elif(multipath_paths_.ActiveAttempts() != 0) {
                    state.state = "connecting";
                }
                elif(multipath_paths_.IsRunning()) {
                    state.state = "recovering";
                }
                else {
                    state.state = "waiting";
                }
                return state;
            }

            void VEthernetExchanger::SetP2PPeerPriority(ppp::p2p::P2PPeerPriority priority) noexcept {
                p2p_peer_priority_.store(priority, std::memory_order_release);
                std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                for (auto& item : p2p_v2_peers_) {
                    if (item.second) {
                        item.second->probes.SetPriority(priority);
                        item.second->channel.SetRelayOnly(priority == ppp::p2p::P2PPeerPriority::RelayFirst);
                        if (priority != ppp::p2p::P2PPeerPriority::RelayFirst) {
                            const auto generation = item.second->channel.Snapshot().generation;
                            item.second->channel.RequestRenew(generation);
                        }
                    }
                }
            }

            void VEthernetExchanger::SetP2PPeerPriority(
                const ppp::p2p::P2PId& peer_id,
                ppp::p2p::P2PPeerPriority priority) noexcept {
                if (peer_id == ppp::p2p::P2PId{}) return;
                std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                p2p_peer_priorities_[peer_id] = priority;
                for (auto& item : p2p_v2_peers_) {
                    if (item.second && item.second->peer_uuid == peer_id) {
                        item.second->probes.SetPriority(priority);
                        item.second->channel.SetRelayOnly(priority == ppp::p2p::P2PPeerPriority::RelayFirst);
                        if (priority == ppp::p2p::P2PPeerPriority::RelayFirst) {
                            const auto generation = item.second->channel.Snapshot().generation;
                            item.second->probes.Cancel(generation);
                            item.second->deferred_packets.clear();
                            item.second->last_renew_ms = 0;
                        } else {
                            // A priority change after relay-first should cause
                            // the next P2P tick to renew immediately, rather
                            // than waiting for the normal ten-second cadence.
                            item.second->last_renew_ms = 0;
                            const auto generation = item.second->channel.Snapshot().generation;
                            item.second->channel.RequestRenew(generation);
                        }
                    }
                }
            }

            ppp::p2p::P2PPeerPriority VEthernetExchanger::GetP2PPeerPriority(
                const ppp::p2p::P2PId& peer_id) const noexcept {
                std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                const auto found = p2p_peer_priorities_.find(peer_id);
                return found == p2p_peer_priorities_.end()
                    ? p2p_peer_priority_.load(std::memory_order_acquire)
                    : found->second;
            }

            bool VEthernetExchanger::SetP2PPeerPriority(
                const ppp::string& peer_uuid,
                ppp::p2p::P2PPeerPriority priority) noexcept {
                ppp::p2p::P2PId parsed{};
                if (!ParsePeerUuid(peer_uuid, parsed)) return false;
                SetP2PPeerPriority(parsed, priority);
                return true;
            }

            /** @brief Registers all configured FRP mapping ports. */
            bool VEthernetExchanger::RegisterAllMappingPorts() noexcept {
                if (disposed_.load(std::memory_order_acquire)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionDisposed);
                }

                AppConfigurationPtr configuration = GetConfiguration();
                for (ppp::configurations::MappingConfiguration& mapping : configuration->client.mappings) {
                    RegisterMappingPort(mapping);
                }

                return true;
            }

            /** @brief Unregisters and disposes all FRP mapping ports. */
            void VEthernetExchanger::UnregisterAllMappingPorts() noexcept {
                frp_registry_->ReleaseAll();
            }

            /** @brief Rejects unsolicited LAN messages for security hardening. */
            bool VEthernetExchanger::OnLan(const ITransmissionPtr& transmission, uint32_t ip, uint32_t mask, YieldContext& y) noexcept {
                return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid); // Immediate return false and forcefully close the connection due to a suspected malicious attack on the client.
            }

            /** @brief Forwards NAT payload from remote side to local switcher output. */
            bool VEthernetExchanger::OnNat(const ITransmissionPtr& transmission, Byte* packet, int packet_length, YieldContext& y) noexcept {
                return OnNat(transmission, packet, packet_length);
            }

            bool VEthernetExchanger::OnNat(const ITransmissionPtr& transmission, Byte* packet, int packet_length) noexcept {
                if (NULLPTR == switcher_ || NULLPTR == packet || packet_length < 1) {
                    return false;
                }

                std::shared_ptr<ppp::tap::ITap> tap = switcher_->GetTap();
                if (NULLPTR == tap) {
                    return false;
                }

                const Byte version = packet[0] >> 4;
                app::protocol::VirtualEthernetIPv6PathMtuAddress assigned_ipv6;
                bool has_assigned_ipv6 = false;
                if (version == ppp::ipv6::IPv6_VERSION) {
                    const auto information_extensions = switcher_->GetInformationExtensions();
                    if (information_extensions.AssignedIPv6Address.is_v6()) {
                        assigned_ipv6 = app::protocol::VirtualEthernetIPv6PathMtuAddress::Create(
                            information_extensions.AssignedIPv6Address.to_v6());
                        has_assigned_ipv6 = true;
                    }
                }

                AppConfigurationPtr configuration = GetConfiguration();
                if (NULLPTR != configuration && !configuration->client.peer_gateway_forward) {
                    bool destination_matches = false;
                    if (version == ppp::net::native::ip_hdr::IP_VER) {
                        int ip_length = packet_length;
                        ppp::net::native::ip_hdr* ip = ppp::net::native::ip_hdr::Parse(packet, ip_length);
                        destination_matches = NULLPTR != ip && ip->dest == tap->IPAddress;
                    }
                    elif(version == ppp::ipv6::IPv6_VERSION) {
                        boost::asio::ip::address_v6 source;
                        boost::asio::ip::address_v6 destination;
                        destination_matches = has_assigned_ipv6 &&
                            ppp::ipv6::TryParsePacket(packet, packet_length, source, destination) &&
                            app::protocol::VirtualEthernetIPv6PathMtuAddress::Create(destination) == assigned_ipv6;
                    }

                    if (!destination_matches) {
                        ppp::telemetry::Log(Level::kInfo, "client_exchanger", "peer gateway forward rejected");
                        ppp::telemetry::Count("client.peer_gateway_forward.rejected", 1);
                        return false;
                    }
                }

                app::protocol::IcmpPathMtuError error;
                if (app::protocol::TryParseIcmpPathMtuError(packet, packet_length, error) &&
                    error.IsPathMtuUpdate && error.OuterDestination == tap->IPAddress &&
                    error.QuotedSource == tap->IPAddress) {
                    if (app::protocol::GetVirtualEthernetPathMtuCache().Observe(
                            error.QuotedDestination, error.NextHopMtu, Executors::GetTickCount())) {
                        ppp::telemetry::Count("pmtu.cache_update", 1);
                    }
                }

                app::protocol::IcmpIPv6PathMtuError ipv6_error;
                if (has_assigned_ipv6 && app::protocol::TryParseIcmpIPv6PathMtuError(packet, packet_length, ipv6_error) &&
                    ipv6_error.OuterDestination == assigned_ipv6 && ipv6_error.QuotedSource == assigned_ipv6) {
                    if (app::protocol::GetVirtualEthernetIPv6PathMtuCache().Observe(
                            ipv6_error.QuotedDestination, ipv6_error.NextHopMtu, Executors::GetTickCount())) {
                        ppp::telemetry::Count("pmtu.ipv6_cache_update", 1);
                    }
                }

                const bool output = switcher_->Output(packet, packet_length);
                if (output) {
                    ppp::diagnostics::datapath_perf::RecordNatToTun(packet_length);
                }
                return output;
            }

            /** @brief Handles mux negotiation callback and starts vmux linking. */
            bool VEthernetExchanger::OnMux(const ITransmissionPtr& transmission, uint16_t vlan, uint16_t max_connections, bool acceleration, Byte ordering_caps, YieldContext& y) noexcept {
                std::shared_ptr<vmux::vmux_net> mux = mux_coordinator_->Session();
                const auto configuration = GetConfiguration();
                if (configuration && configuration->client.multipath.enabled && NULLPTR == mux) {
                    return ppp::diagnostics::SetLastError(
                        ppp::diagnostics::ErrorCode::ProtocolMuxFailed);
                }
                if (NULLPTR != mux) {
                    bool successed = false;
                    if (vlan != 0 && max_connections > 0 && mux->Vlan == vlan && max_connections == mux->get_max_connections() && !mux->is_disposed()) {
                        bool established = mux->is_established();
                        successed = true;

                        constexpr Byte multipath_required_caps =
                            vmux::vmux_net::ordering_caps_flow_v2 |
                            vmux::vmux_net::ordering_caps_reliability;
                        if (configuration && configuration->client.multipath.enabled &&
                            (ordering_caps & multipath_required_caps) != multipath_required_caps) {
                            mux->close_exec();
                            return ppp::diagnostics::SetLastError(
                                ppp::diagnostics::ErrorCode::ProtocolMuxFailed);
                        }
                        if (!established || (configuration && configuration->client.multipath.enabled)) {
                            auto allocator = configuration->GetBufferAllocator();

                            // Apply the negotiated receiver ordering mode (flow v2) before linking.
                            // The server echoes the agreed capability in its MUX reply; agreed
                            // FLOW_V2 requires this end to also need it — i.e. an active scheduler
                            // configuration that uses per-flow ordering. Fail-safe: any mismatch
                            // or older peer falls back to
                            // compat global ordering.
                            // Capability is always true on this build; usage depends on mode+turbo.
                            if (!established) {
                                const bool agreed_flow_v2 =
                                    (ordering_caps & vmux::vmux_net::ordering_caps_flow_v2) != 0;
                                const bool agreed_reliability =
                                    (ordering_caps & vmux::vmux_net::ordering_caps_reliability) != 0;
                                const bool agreed_fec =
                                    (ordering_caps & vmux::vmux_net::ordering_caps_fec) != 0;
                                mux->apply_agreed_ordering(agreed_flow_v2, agreed_reliability, agreed_fec);
                                mux->apply_write_fin_cap(ordering_caps);
                                if (configuration->client.multipath.enabled &&
                                    (ordering_caps & vmux::vmux_net::ordering_caps_lazy_pool) != 0) {
                                    if (configuration->mux.intent.enabled) {
                                        mux->set_pool_path_floor(static_cast<uint16_t>(
                                            configuration->client.multipath.paths.size()));
                                    }
                                    mux->enable_lazy_pool();
                                }
                            }

                            successed = MuxConnectAllLinklayers(allocator, mux, transmission);
                            if (established && !successed) successed = true;
                        }
                    }

                    if (!successed) {
                        mux->close_exec();
                    }
                }

                return true;
            }

            /** @brief Adapts base information payload to extended envelope handler. */
            void VEthernetExchanger::ResetP2PCandidateTransport(uint64_t expected_generation, uint64_t expected_registration) noexcept {
                std::shared_ptr<ppp::p2p::IP2PDatagramTransport> transport;
                {
                    std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                    const auto generation = p2p_offer_generation_.load();
                    if ((expected_generation && expected_generation != generation) ||
                        (expected_registration && expected_registration != p2p_transport_registration_id_)) return;
                    if (p2p_stun_gatherer_) p2p_stun_gatherer_->Cancel();
                    p2p_stun_gatherer_.reset();
                    ResetP2PV2Peers(generation, true);
                    p2p_next_stun_refresh_ms_ = 0;
                    p2p_v2_selected_ = false;
                    p2p_retry_at_ms_ = 0; p2p_retry_step_ = 0; p2p_recovery_running_ = false;
                    ++p2p_recovery_attempt_;
                    p2p_offer_session_.ResetGeneration(generation);
                    p2p_candidate_history_.clear();
                    p2p_last_heartbeat_tx_ms_ = p2p_suspect_since_ms_ = p2p_migrate_started_ms_ = 0;
                    p2p_heartbeat_misses_ = 0;
                    transport = std::move(p2p_candidate_transport_);
                    p2p_registered_candidates_.clear();
                    p2p_registered_transmission_.reset();
                    p2p_local_candidate_ = {};
                    p2p_peer_candidate_ = {};
                    p2p_direct_data_path_.Reset(
                        p2p_offer_generation_.load(std::memory_order_acquire));
                    p2p_transport_registration_id_ = 0;
                    p2p_registered_virtual_ip_ = 0;
                    p2p_peer_virtual_ip_ = 0;
                }
                if (transport) {
                    transport->Close();
                }
            }

            void VEthernetExchanger::TickP2PStunRefresh(
                const ITransmissionPtr& transmission, uint64_t now) noexcept {
                const auto configuration = GetConfiguration();
                if (!transmission || !configuration || configuration->p2p.stun_servers.empty()) return;
                uint64_t generation = 0;
                uint64_t registration = 0;
                uint32_t virtual_ip = 0;
                {
                    std::lock_guard<std::mutex> lock(p2p_offer_mutex_);
                    if (disposed_.load() || p2p_registered_transmission_.lock() != transmission ||
                        !p2p_candidate_transport_ || !p2p_candidate_transport_->IsReady() ||
                        !p2p_transport_registration_id_ || !p2p_registered_virtual_ip_ ||
                        (p2p_next_stun_refresh_ms_ && now < p2p_next_stun_refresh_ms_) ||
                        (p2p_stun_gatherer_ && p2p_stun_gatherer_->IsRunning())) return;
                    generation = p2p_offer_generation_.load();
                    registration = p2p_transport_registration_id_;
                    virtual_ip = p2p_registered_virtual_ip_;
                    // Reserve before posting so concurrent maintenance ticks cannot queue gathers.
                    p2p_next_stun_refresh_ms_ = now > UINT64_MAX - 15000 ? UINT64_MAX : now + 15000;
                }
                StartP2PStunGatherAsync(transmission, generation, registration,
                    virtual_ip, configuration->p2p.stun_servers);
            }

            void VEthernetExchanger::StartP2PStunGatherAsync(
                const ITransmissionPtr& transmission,
                uint64_t generation,
                uint64_t transport_registration,
                uint32_t local_virtual_ip,
                ppp::vector<ppp::string> stun_servers) noexcept {
                if (!transmission || stun_servers.empty() || !local_virtual_ip) return;
                auto context = transmission->GetContext();
                auto strand = transmission->GetStrand();
                if (!context || !strand) return;
                auto self = shared_from_this();
                Executors::Post(context, strand,
                    [self, this, transmission, generation, transport_registration,
                     local_virtual_ip, stun_servers = std::move(stun_servers)]() noexcept {
                        std::shared_ptr<ppp::p2p::IP2PDatagramTransport> transport;
                        auto gatherer = ppp::p2p::P2PStunGatherer::Create(*transmission->GetStrand());
                        if (!gatherer) return;
                        {
                            std::lock_guard<std::mutex> lock(p2p_offer_mutex_);
                            if (disposed_.load() || generation != p2p_offer_generation_.load() ||
                                p2p_transport_registration_id_ != transport_registration ||
                                p2p_registered_transmission_.lock() != transmission ||
                                p2p_registered_virtual_ip_ != local_virtual_ip ||
                                (p2p_stun_gatherer_ && p2p_stun_gatherer_->IsRunning())) return;
                            transport = p2p_candidate_transport_;
                            if (p2p_stun_gatherer_) p2p_stun_gatherer_->Cancel();
                            p2p_stun_gatherer_ = gatherer;
                            if (!p2p_next_stun_refresh_ms_) {
                                const auto now = P2PRecoveryNow();
                                p2p_next_stun_refresh_ms_ = now > UINT64_MAX - 15000 ? UINT64_MAX : now + 15000;
                            }
                        }
                        std::vector<boost::asio::ip::udp::endpoint> servers;
                        for (const auto& value : stun_servers) {
                            if (servers.size() == ppp::p2p::P2PStunGatherer::MaxServers) break;
                            const auto endpoint = Ipep::ParseEndPoint(value);
                            if ((endpoint.address().is_v4() || endpoint.address().is_v6()) &&
                                !endpoint.address().is_unspecified() && endpoint.port())
                                servers.push_back(endpoint);
                        }
                        std::weak_ptr<ppp::app::protocol::VirtualEthernetLinklayer> weak_self = self;
                        std::weak_ptr<ppp::transmissions::ITransmission> weak_tx = transmission;
                        const auto configuration = GetConfiguration();
                        const auto profile = configuration && configuration->p2p.stun_request_profile == "tailnode"
                            ? ppp::p2p::P2PStunClient::RequestProfile::Tailnode
                            : ppp::p2p::P2PStunClient::RequestProfile::Standard;
                        gatherer->Start(transport, servers, generation, transport_registration,
                            [weak_self, weak_tx, local_virtual_ip](const ppp::p2p::P2PStunClient::StunResult& result,
                                uint64_t completed_generation, uint64_t completed_registration) noexcept {
                                auto owner = std::dynamic_pointer_cast<VEthernetExchanger>(weak_self.lock());
                                auto tx = weak_tx.lock();
                                if (owner && tx && result.success)
                                    owner->ApplyP2PStunMappedCandidate(tx, completed_generation,
                                        completed_registration, local_virtual_ip, result.mapped_endpoint);
                            }, profile);
                    });
            }

            void VEthernetExchanger::ApplyP2PStunMappedCandidate(
                const ITransmissionPtr& transmission,
                uint64_t generation,
                uint64_t transport_registration,
                uint32_t local_virtual_ip,
                const boost::asio::ip::udp::endpoint& mapped) noexcept {
                if (!transmission || disposed_.load(std::memory_order_acquire) ||
                    generation != p2p_offer_generation_.load(std::memory_order_acquire)) {
                    return;
                }

                ppp::app::protocol::P2PEndpointCandidate stun_candidate;
                const std::string stun_endpoint =
                    ppp::app::P2PEndpointToString(mapped);
                stun_candidate.endpoint.assign(
                    stun_endpoint.data(), stun_endpoint.size());
                stun_candidate.source = "stun";
                if (stun_candidate.endpoint.empty()) {
                    return;
                }

                ppp::vector<ppp::app::protocol::P2PEndpointCandidate> candidates;
                ppp::string mode = "direct-preferred";
                uint64_t candidate_revision = 0;
                {
                    std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                    if (disposed_.load(std::memory_order_acquire) ||
                        generation != p2p_offer_generation_.load(std::memory_order_acquire) ||
                        p2p_registered_transmission_.lock() != transmission ||
                        p2p_transport_registration_id_ != transport_registration ||
                        p2p_registered_virtual_ip_ != local_virtual_ip) {
                        return;
                    }
                    candidates = p2p_registered_candidates_;
                    candidates.erase(std::remove_if(candidates.begin(), candidates.end(),
                        [](const auto& item) { return item.source == "stun"; }), candidates.end());
                    bool duplicate_host = false;
                    for (const auto& item : candidates) duplicate_host |= item.endpoint == stun_candidate.endpoint;
                    if (!duplicate_host) candidates.emplace_back(stun_candidate);
                    const bool changed = candidates.size() != p2p_registered_candidates_.size() ||
                        !std::equal(candidates.begin(), candidates.end(), p2p_registered_candidates_.begin(),
                            [](const auto& a, const auto& b) { return a.endpoint == b.endpoint && a.source == b.source; });
                    if (changed) {
                        if (p2p_candidate_revision_ == UINT64_MAX) return;
                        ++p2p_candidate_revision_;
                        p2p_candidate_history_[p2p_candidate_revision_] = candidates;
                        while (p2p_candidate_history_.size() > 4) p2p_candidate_history_.erase(p2p_candidate_history_.begin());
                        p2p_registered_candidates_ = candidates;
                    }
                    auto configuration = GetConfiguration();
                    candidate_revision = p2p_candidate_revision_;
                    if (configuration) {
                        mode = configuration->p2p.mode;
                    }
                }

                InformationEnvelope envelope;
                envelope.Base.Clear();
                envelope.Extensions.P2P.enabled = true;
                envelope.Extensions.P2P.mode = mode;
                envelope.Extensions.P2P.action = "register";
                envelope.Extensions.P2P.supported_versions = {1, 2};
                envelope.Extensions.P2P.candidate_revision = candidate_revision;
                envelope.Extensions.P2P.virtual_ip = local_virtual_ip;
                envelope.Extensions.P2P.candidates = std::move(candidates);
                envelope.ExtendedJson = envelope.Extensions.ToJson();
                {
                    std::lock_guard<std::mutex> lock(p2p_offer_mutex_);
                    if (disposed_.load() || generation != p2p_offer_generation_.load() ||
                        transport_registration != p2p_transport_registration_id_ ||
                        p2p_registered_transmission_.lock() != transmission ||
                        candidate_revision != p2p_candidate_revision_) return;
                }
                if (!transmission->GetContext() || !transmission->GetStrand()) return;
                auto self = shared_from_this();
                const bool spawned = YieldContext::Spawn(transmission->BufferAllocator.get(),
                    *transmission->GetContext(), transmission->GetStrand().get(),
                    [self, this, transmission, envelope, generation, transport_registration,
                     local_virtual_ip, candidate_revision](YieldContext& y) noexcept {
                        {
                            std::lock_guard<std::mutex> lock(p2p_offer_mutex_);
                            if (disposed_.load() || generation != p2p_offer_generation_.load() ||
                                transport_registration != p2p_transport_registration_id_ ||
                                p2p_registered_transmission_.lock() != transmission ||
                                p2p_registered_virtual_ip_ != local_virtual_ip ||
                                candidate_revision != p2p_candidate_revision_) return;
                        }
                        if (DoInformation(transmission, envelope, y)) {
                            ppp::telemetry::Count("p2p.stun.mapped", 1);
                            ppp::telemetry::Count("p2p.stun.async.ok", 1);
                        }
                        else ppp::telemetry::Count("p2p.stun.reregister.fail", 1);
                    });
                if (!spawned) ppp::telemetry::Count("p2p.stun.reregister.fail", 1);
            }

            void VEthernetExchanger::HandleP2PDatagram(
                const ITransmissionPtr& transmission,
                uint64_t generation,
                uint64_t transport_registration,
                ppp::p2p::P2PDatagramReceiveStatus status,
                const boost::asio::ip::udp::endpoint& sender,
                const std::uint8_t* packet,
                int packet_size) noexcept {
                if (!transmission) {
                    return;
                }
                auto context = transmission->GetContext();
                auto strand = transmission->GetStrand();
                if (!context || !strand) {
                    return;
                }
                if (status == ppp::p2p::P2PDatagramReceiveStatus::Error) {
                    RecoverP2PTransport(transmission, generation, transport_registration);
                    ppp::telemetry::Count("p2p.control.transport.error", 1);
                    return;
                }
                if (status != ppp::p2p::P2PDatagramReceiveStatus::Packet ||
                    !packet || packet_size < 2) {
                    return;
                }
                const bool stun_datagram = ppp::p2p::P2PStunClient::IsStunDatagram(packet, packet_size);
                const bool v2 = packet[0] == 2;
                const bool control_datagram = (packet[0] == 1 || v2) &&
                    packet[1] >= 1 && packet[1] <= (v2 ? 7 : 4) && packet[1] != 5 &&
                    (packet_size == 126 || packet_size == 158 || (v2 && packet_size == 190));
                const bool data_datagram = (packet[0] == 1 || v2) && packet[1] == 5 &&
                    packet_size >= static_cast<int>(ppp::p2p::P2PDataPacketHeader::HeaderSize + ppp::p2p::P2PDataPacketHeader::TagSize) &&
                    packet_size <= static_cast<int>(ppp::p2p::P2PDataPacketHeader::HeaderSize + ppp::p2p::P2PDataPacketHeader::TagSize + ppp::p2p::P2PDataPacketHeader::MaxPayloadSize);
                if (stun_datagram && packet_size > ppp::p2p::P2PStunClient::MaxResponseSize) return;
                if (!stun_datagram && !control_datagram && !data_datagram) return;
                bool normal_data = false;
                std::shared_ptr<P2PV2PeerContext> known_peer;
                {
                    std::lock_guard<std::mutex> lock(p2p_offer_mutex_);
                    if (disposed_.load() || generation != p2p_offer_generation_.load() ||
                        transport_registration != p2p_transport_registration_id_ ||
                        p2p_registered_transmission_.lock() != transmission || !p2p_candidate_transport_) return;
                    if (data_datagram && v2 && p2p_v2_selected_) {
                        ppp::p2p::P2POfferHash hash{};
                        std::copy(packet + 4, packet + 36, hash.begin());
                        auto peer = FindP2PV2Peer(hash);
                        normal_data = peer && peer->channel.Snapshot().has_current && sender == peer->peer_candidate;
                    } else {
                        normal_data = data_datagram && sender == p2p_peer_candidate_ &&
                            !p2p_v2_selected_ && p2p_direct_data_path_.State() == ppp::p2p::P2PState::Direct;
                    }
                    if (v2 && !normal_data && packet_size >= 36) {
                        ppp::p2p::P2POfferHash hash{};
                        std::copy(packet + 4, packet + 36, hash.begin());
                        auto peer = FindP2PV2Peer(hash);
                        if (peer) {
                            ppp::p2p::P2PCandidateEndpoint source;
                            if (P2PControlCandidateFromEndpoint(sender, source)) {
                                if (sender == peer->peer_candidate ||
                                    std::find(peer->candidates.begin(), peer->candidates.end(), source) != peer->candidates.end())
                                    known_peer = peer;
                            }
                        }
                    }
                }
                if (!normal_data) {
                    ppp::p2p::P2PId session{};
                    ppp::p2p::Int128ToBytes(GetId(), session.data());
                    const auto now = Executors::GetTickCount();
                    auto& limiter = known_peer ? known_peer->ingress_limiter : p2p_ingress_limiter_;
                    if (!limiter.AllowSource(sender.address(), now) || !limiter.AllowSession(session, now)) return;
                }

                std::vector<std::uint8_t> datagram;
                try {
                    datagram.assign(packet, packet + packet_size);
                }
                catch (...) {
                    return;
                }

                auto self = shared_from_this();
                Executors::Post(context, strand,
                    [self, this, transmission, generation,
                     transport_registration, sender,
                     datagram = std::move(datagram)]() noexcept {
                        if (disposed_.load(std::memory_order_acquire) ||
                            generation != p2p_offer_generation_.load(std::memory_order_acquire)) {
                            return;
                        }

                        std::shared_ptr<ppp::p2p::IP2PDatagramTransport> transport;
                        boost::asio::ip::udp::endpoint local_candidate;
                        {
                            std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                            if (p2p_registered_transmission_.lock() != transmission ||
                                !p2p_candidate_transport_ ||
                                p2p_transport_registration_id_ != transport_registration) {
                                return;
                            }
                            transport = p2p_candidate_transport_;
                            local_candidate = p2p_local_candidate_;
                        }

                        if (ppp::p2p::P2PStunClient::IsStunDatagram(datagram.data(), static_cast<int>(datagram.size()))) {
                            std::shared_ptr<ppp::p2p::P2PStunGatherer> gatherer;
                            { std::lock_guard<std::mutex> lock(p2p_offer_mutex_); gatherer = p2p_stun_gatherer_; }
                            if (gatherer) gatherer->HandleDatagram(sender, datagram.data(), static_cast<int>(datagram.size()), generation, transport_registration);
                            return;
                        }
                        if (datagram[0] == 2) {
                            HandleP2PV2Datagram(transmission, generation, transport_registration, sender, datagram);
                            return;
                        }
                        { std::lock_guard<std::mutex> lock(p2p_offer_mutex_); if (p2p_v2_selected_) return; }
                        if (datagram[1] == 5) {
                            std::vector<std::uint8_t> plaintext;
                            bool from_new_endpoint = false;
                            {
                                std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                                if (disposed_.load(std::memory_order_acquire) ||
                                    generation != p2p_offer_generation_.load(std::memory_order_acquire) ||
                                    p2p_registered_transmission_.lock() != transmission ||
                                    p2p_candidate_transport_ != transport ||
                                    p2p_transport_registration_id_ != transport_registration) {
                                    return;
                                }
                                from_new_endpoint = !p2p_peer_candidate_.address().is_unspecified() &&
                                    sender != p2p_peer_candidate_ &&
                                    (p2p_direct_data_path_.State() == ppp::p2p::P2PState::Direct ||
                                     p2p_direct_data_path_.State() == ppp::p2p::P2PState::Suspect);
                                if (from_new_endpoint) {
                                    // v1 has no non-committing new-source authentication.
                                    // v2 performs the authenticated migration handshake.
                                    return;
                                }
                                if (sender != p2p_peer_candidate_ ||
                                    !p2p_direct_data_path_.Open(
                                        p2p_offer_session_, datagram,
                                        Executors::GetTickCount(), generation, plaintext)) {
                                    return;
                                }
                                p2p_heartbeat_misses_ = 0;
                                p2p_last_heartbeat_tx_ms_ = 0;
                            }
                            if (disposed_.load(std::memory_order_acquire) ||
                                generation != p2p_offer_generation_.load(std::memory_order_acquire)) {
                                return;
                            }
                            if (plaintext.size() == 1 && plaintext[0] == 0) {
                                ppp::telemetry::Count("p2p.heartbeat.rx", 1);
                                return;
                            }
                            if (!ppp::p2p::P2PDirectDataPath::AllowsInboundPacket(
                                    plaintext.data(), static_cast<int>(plaintext.size()),
                                    p2p_registered_virtual_ip_, p2p_peer_virtual_ip_)) {
                                return;
                            }
                            if (!plaintext.empty() && OnNat(transmission,
                                    plaintext.data(), static_cast<int>(plaintext.size()))) {
                                ppp::telemetry::Count("p2p.data.receive", 1);
                            }
                            return;
                        }

                        ppp::p2p::P2PCandidateEndpoint observed_source;
                        ppp::p2p::P2PCandidateEndpoint observed_destination;
                        if (!P2PControlCandidateFromEndpoint(sender, observed_source) ||
                            !P2PControlCandidateFromEndpoint(
                                local_candidate, observed_destination)) {
                            return;
                        }

                        ppp::p2p::P2PControlDatagramResult result;
                        if (!ppp::p2p::HandleAuthenticatedControlDatagram(
                                p2p_offer_session_, datagram,
                                observed_source, observed_destination,
                                Executors::GetTickCount(), generation, result)) {
                            return;
                        }
                        if (result.action == ppp::p2p::P2PControlDatagramAction::Reply) {
                            bool sent = false;
                            {
                                std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                                if (!disposed_.load(std::memory_order_acquire) &&
                                    generation == p2p_offer_generation_.load(std::memory_order_acquire) &&
                                    p2p_registered_transmission_.lock() == transmission &&
                                    p2p_candidate_transport_ == transport &&
                                    p2p_transport_registration_id_ == transport_registration &&
                                    !result.reply.empty()) {
                                    sent = transport->SendTo(
                                        result.reply.data(),
                                        static_cast<int>(result.reply.size()), sender);
                                }
                            }
                            if (!sent) {
                                ppp::telemetry::Count("p2p.control.reply.fail", 1);
                            }
                            return;
                        }
                        if (result.action ==
                                ppp::p2p::P2PControlDatagramAction::AuthenticatedAck &&
                            result.authenticated_ack) {
                            bool activated = false;
                            {
                                std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                                if (!disposed_.load(std::memory_order_acquire) &&
                                    generation == p2p_offer_generation_.load(std::memory_order_acquire) &&
                                    p2p_registered_transmission_.lock() == transmission &&
                                    p2p_candidate_transport_ == transport &&
                                    p2p_transport_registration_id_ == transport_registration &&
                                    sender == p2p_peer_candidate_ &&
                                    p2p_direct_data_path_.StageAuthenticatedAck(
                                        std::move(*result.authenticated_ack), generation)) {
                                    ppp::telemetry::Count("p2p.control.ack.authenticated", 1);
                                    activated = p2p_direct_data_path_.Activate(transport->IsReady(), generation);
                                    if (activated) {
                                        p2p_heartbeat_misses_ = 0;
                                        p2p_last_heartbeat_tx_ms_ = 0;
                                        p2p_suspect_since_ms_ = 0;
                                        p2p_migrate_started_ms_ = 0;
                                        ppp::p2p::P2PSessionCache cache;
                                        cache.session_id = GetId();
                                        cache.peer_endpoint = p2p_peer_candidate_;
                                        cache.cipher = ppp::p2p::P2PCipher::ChaCha20Poly1305;
                                        cache.valid = true;
                                        p2p_zero_rtt_cache_.Store(
                                            p2p_registered_virtual_ip_, cache);
                                        std::lock_guard<std::mutex> state_scope(runtime_state_mutex_);
                                        if (!disposed_.load(std::memory_order_acquire) &&
                                            generation == p2p_offer_generation_.load(std::memory_order_acquire)) {
                                            p2p_state_.store(
                                                ppp::p2p::P2PState::Direct,
                                                std::memory_order_relaxed);
                                        }
                                    }
                                }
                            }
                            if (activated) {
                                ppp::telemetry::Count("p2p.data.direct", 1);
                            }
                            return;
                        }
                        if (result.action ==
                                ppp::p2p::P2PControlDatagramAction::AuthenticatedMigrateAck &&
                            result.authenticated_ack) {
                            bool recovered = false;
                            {
                                std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                                if (!disposed_.load(std::memory_order_acquire) &&
                                    generation == p2p_offer_generation_.load(std::memory_order_acquire) &&
                                    p2p_registered_transmission_.lock() == transmission &&
                                    p2p_candidate_transport_ == transport &&
                                    p2p_transport_registration_id_ == transport_registration &&
                                    p2p_direct_data_path_.AcceptRecoveryAck(
                                        std::move(*result.authenticated_ack), generation)) {
                                    p2p_peer_candidate_ = sender;
                                    p2p_heartbeat_misses_ = 0;
                                    p2p_last_heartbeat_tx_ms_ = 0;
                                    p2p_suspect_since_ms_ = 0;
                                    p2p_migrate_started_ms_ = 0;
                                    ppp::p2p::P2PSessionCache cache;
                                    cache.session_id = GetId();
                                    cache.peer_endpoint = p2p_peer_candidate_;
                                    cache.cipher = ppp::p2p::P2PCipher::ChaCha20Poly1305;
                                    cache.valid = true;
                                    p2p_zero_rtt_cache_.Store(
                                        p2p_registered_virtual_ip_, cache);
                                    recovered = true;
                                    std::lock_guard<std::mutex> state_scope(runtime_state_mutex_);
                                    if (!disposed_.load(std::memory_order_acquire) &&
                                        generation == p2p_offer_generation_.load(std::memory_order_acquire)) {
                                        p2p_state_.store(
                                            ppp::p2p::P2PState::Direct,
                                            std::memory_order_relaxed);
                                    }
                                }
                            }
                            if (recovered) {
                                ppp::telemetry::Count("p2p.migrate.recovered", 1);
                            }
                        }
                    });
            }

            void VEthernetExchanger::HandleP2PRelayOffer(
                const ITransmissionPtr& transmission,
                const ppp::app::protocol::P2PControlMessage& message) noexcept {
                if (message.action == "offer-v2" || message.action == "status") {
                    HandleP2PV2RelayOffer(transmission, message);
                    return;
                }
                {
                    std::lock_guard<std::mutex> lock(p2p_offer_mutex_);
                    if (p2p_v2_selected_) return;
                }
                if (!transmission || !message.enabled || message.action != "offer-v1" ||
                    message.authenticated_offer_v1.empty()) {
                    return;
                }

                auto context = transmission->GetContext();
                auto strand = transmission->GetStrand();
                if (!context || !strand) {
                    return;
                }

                const uint64_t generation = p2p_offer_generation_.load(std::memory_order_acquire);
                auto self = shared_from_this();
                Executors::Post(context, strand,
                    [self, this, transmission, message, generation]() noexcept {
                        if (disposed_.load(std::memory_order_acquire) ||
                            generation != p2p_offer_generation_.load(std::memory_order_acquire)) {
                            return;
                        }

                        ppp::vector<ppp::app::protocol::P2PEndpointCandidate> local_candidates;
                        uint32_t local_virtual_ip = 0;
                        {
                            std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                            if (p2p_registered_transmission_.lock() != transmission) {
                                return;
                            }
                            local_candidates = p2p_registered_candidates_;
                            local_virtual_ip = p2p_registered_virtual_ip_;
                        }
                        if (local_virtual_ip == 0 || message.virtual_ip != local_virtual_ip ||
                            message.peer_virtual_ip == 0) {
                            return;
                        }

                        std::vector<ppp::p2p::P2PCandidateV1> candidates;
                        boost::asio::ip::udp::endpoint peer_candidate;
                        try {
                            candidates.reserve(local_candidates.size() + message.candidates.size());
                            const auto append = [&candidates](const auto& values) noexcept {
                                try {
                                    for (const auto& value : values) {
                                        const auto endpoint = Ipep::ParseEndPoint(value.endpoint);
                                        ppp::p2p::P2PCandidateV1 candidate;
                                        if (!ppp::app::P2PCandidateFromEndpoint(endpoint, candidate)) {
                                            return false;
                                        }
                                        candidates.emplace_back(candidate);
                                    }
                                    return true;
                                }
                                catch (...) {
                                    return false;
                                }
                            };
                            if (!append(local_candidates) || !append(message.candidates) || candidates.empty()) {
                                return;
                            }
                            if (!message.candidates.empty()) {
                                peer_candidate = Ipep::ParseEndPoint(
                                    message.candidates.front().endpoint);
                            }
                        }
                        catch (...) {
                            return;
                        }

                        ppp::p2p::P2PRelayOfferRecipientContext recipient;
                        ppp::p2p::Int128ToBytes(GetId(), recipient.local_session_id.data());
                        std::memcpy(recipient.local_peer_id.data() + 12,
                            &local_virtual_ip, sizeof(local_virtual_ip));
                        if (!ppp::p2p::HashP2PCandidateSet(candidates, recipient.candidate_set_hash)) {
                            return;
                        }

                        const auto exporter = [transmission](const char* label,
                            const std::uint8_t* exporter_context, std::size_t context_length,
                            std::uint8_t* output, std::size_t output_length) noexcept {
                            return transmission->ExportAuthenticatedSessionKey(
                                label, exporter_context, context_length, output, output_length);
                        };
                        std::string encoded;
                        try {
                            encoded.assign(message.authenticated_offer_v1.data(),
                                message.authenticated_offer_v1.size());
                        }
                        catch (...) {
                            return;
                        }
                        const uint64_t now = Executors::GetTickCount();
                        if (!p2p_offer_session_.Accept(
                                encoded, recipient, exporter, now, generation)) {
                            return;
                        }
                        if (disposed_.load(std::memory_order_acquire) ||
                            generation != p2p_offer_generation_.load(std::memory_order_acquire)) {
                            p2p_offer_session_.ResetGeneration(generation);
                            return;
                        }

                        {
                            std::lock_guard<std::mutex> offer_scope(p2p_offer_mutex_);
                            if (disposed_.load(std::memory_order_acquire) ||
                                generation != p2p_offer_generation_.load(std::memory_order_acquire) ||
                                !p2p_offer_session_.IsActiveGeneration(generation)) {
                                p2p_offer_session_.ResetGeneration(generation);
                                return;
                            }
                            p2p_peer_candidate_ = {};
                            p2p_peer_virtual_ip_ = 0;
                            p2p_direct_data_path_.Reset(generation);
                            bool stale = false;
                            {
                                std::lock_guard<std::mutex> state_scope(runtime_state_mutex_);
                                stale = disposed_.load(std::memory_order_acquire) ||
                                    generation != p2p_offer_generation_.load(std::memory_order_acquire);
                                if (!stale) {
                                    p2p_state_.store(ppp::p2p::P2PState::Eligible, std::memory_order_relaxed);
                                }
                            }
                            if (stale) {
                                p2p_offer_session_.ResetGeneration(generation);
                                return;
                            }
                        }
                        ppp::telemetry::Count("p2p.offer_v1.accepted", 1);

                        std::shared_ptr<ppp::p2p::IP2PDatagramTransport> candidate_transport;
                        boost::asio::ip::udp::endpoint local_candidate;
                        {
                            std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                            if (p2p_registered_transmission_.lock() != transmission) {
                                return;
                            }
                            candidate_transport = p2p_candidate_transport_;
                            local_candidate = p2p_local_candidate_;
                        }
                        ppp::p2p::P2PCandidateEndpoint source;
                        ppp::p2p::P2PCandidateEndpoint destination;
                        std::vector<std::uint8_t> probe;
                        const bool sent = candidate_transport &&
                            P2PControlCandidateFromEndpoint(local_candidate, source) &&
                            P2PControlCandidateFromEndpoint(peer_candidate, destination) &&
                            ppp::p2p::CreateAuthenticatedProbeDatagram(
                                p2p_offer_session_, source, destination,
                                Executors::GetTickCount(), generation, probe) &&
                            candidate_transport->SendTo(
                                probe.data(), static_cast<int>(probe.size()), peer_candidate);
                        bool began = false;
                        if (sent) {
                            std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                            if (!disposed_.load(std::memory_order_acquire) &&
                                generation == p2p_offer_generation_.load(std::memory_order_acquire) &&
                                p2p_registered_transmission_.lock() == transmission &&
                                p2p_candidate_transport_ == candidate_transport) {
                                p2p_peer_candidate_ = peer_candidate;
                                p2p_peer_virtual_ip_ = message.peer_virtual_ip;
                                began = p2p_direct_data_path_.Begin(generation);
                            }
                        }
                        if (!began) {
                            p2p_offer_session_.ResetGeneration(generation);
                            {
                                std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                                if (generation ==
                                        p2p_offer_generation_.load(std::memory_order_acquire)) {
                                    p2p_peer_candidate_ = {};
                                    p2p_peer_virtual_ip_ = 0;
                                    p2p_direct_data_path_.Reset(generation);
                                }
                            }
                            {
                                std::lock_guard<std::mutex> state_scope(runtime_state_mutex_);
                                if (!disposed_.load(std::memory_order_acquire) &&
                                    generation == p2p_offer_generation_.load(std::memory_order_acquire)) {
                                    p2p_state_.store(ppp::p2p::P2PState::Relay, std::memory_order_relaxed);
                                }
                            }
                            ppp::telemetry::Count("p2p.control.probe.fail", 1);
                            return;
                        }
                        {
                            std::lock_guard<std::mutex> state_scope(runtime_state_mutex_);
                            if (!disposed_.load(std::memory_order_acquire) &&
                                generation == p2p_offer_generation_.load(std::memory_order_acquire)) {
                                p2p_state_.store(ppp::p2p::P2PState::Probing, std::memory_order_relaxed);
                            }
                        }
                        ppp::telemetry::Count("p2p.control.probe.sent", 1);
                    });
            }

            bool VEthernetExchanger::OnInformation(const ITransmissionPtr& transmission, const VirtualEthernetInformation& information, YieldContext& y) noexcept {
                InformationEnvelope envelope;
                envelope.Base = information;
                return OnInformation(transmission, envelope, y);
            }

            /** @brief Updates cached information and notifies network switcher. */
            bool VEthernetExchanger::OnInformation(const ITransmissionPtr& transmission, const InformationEnvelope& information, YieldContext& y) noexcept {
                std::shared_ptr<boost::asio::io_context> context = GetContext();
                if (NULLPTR == context) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::RuntimeIoContextMissing);
                }

                auto ei = make_shared_object<VirtualEthernetInformation>(information.Base);
                if (NULLPTR == ei) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::MemoryAllocationFailed);
                }

                if (information.Extensions.P2P.HasAny()) {
                    HandleP2PRelayOffer(transmission, information.Extensions.P2P);
                }

                auto self = shared_from_this();
                boost::asio::post(*context,
                    [self, this, context, ei, information]() noexcept {
                        information_ = ei;
                        if (!disposed_.load(std::memory_order_acquire)) {
                            switcher_->OnInformation(ei, information.Extensions);
                        }
                    });
                return true;
            }

            /** @brief Rejects unsolicited push events for security hardening. */
            bool VEthernetExchanger::OnPush(const ITransmissionPtr& transmission, int connection_id, Byte* packet, int packet_length, YieldContext& y) noexcept {
                return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid); // Immediate return false and forcefully close the connection due to a suspected malicious attack on the client.
            }

            /** @brief Rejects unsolicited connect events for security hardening. */
            bool VEthernetExchanger::OnConnect(const ITransmissionPtr& transmission, int connection_id, const boost::asio::ip::tcp::endpoint& destinationEP, YieldContext& y) noexcept {
                return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid); // Immediate return false and forcefully close the connection due to a suspected malicious attack on the client.
            }

            /** @brief Rejects unsolicited connect-ack events for security hardening. */
            bool VEthernetExchanger::OnConnectOK(const ITransmissionPtr& transmission, int connection_id, Byte error_code, YieldContext& y) noexcept {
                return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid); // Immediate return false and forcefully close the connection due to a suspected malicious attack on the client.
            }

            /** @brief Rejects unsolicited disconnect events for security hardening. */
            bool VEthernetExchanger::OnDisconnect(const ITransmissionPtr& transmission, int connection_id, YieldContext& y) noexcept {
                return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid); // Immediate return false and forcefully close the connection due to a suspected malicious attack on the client.
            }

            /** @brief Rejects unsupported static callback variant. */
            bool VEthernetExchanger::OnStatic(const ITransmissionPtr& transmission, YieldContext& y) noexcept {
                return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::ProtocolPacketActionInvalid); // Immediate return false and forcefully close the connection due to a suspected malicious attack on the client.
            }

            /** @brief Applies static session parameters received from server. */
            bool VEthernetExchanger::OnStatic(const ITransmissionPtr& transmission, Int128 fsid, int session_id, int remote_port, YieldContext& y) noexcept {
                if (remote_port < IPEndPoint::MinPort || remote_port > IPEndPoint::MaxPort) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::NetworkPortInvalid);
                }

                if (session_id < 0) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionIdInvalid);
                }

                // If the server does not support static tunneling, clean up the pre-prepared resources.
                if (remote_port == IPEndPoint::MinPort || session_id == 0) {
                    static_echo_.StaticEchoClean();
                }
                else {
                    AppConfigurationPtr configuration = GetConfiguration();
                    static_echo_.ConfigureSession(configuration, GetId(), fsid, session_id, remote_port);
                }

                StaticEchoGatewayServer(STATIC_ECHO_KEEP_ALIVED_ID);
                return true;
            }

            /** @brief Handles ACK echo callback from server. */
            bool VEthernetExchanger::OnEcho(const ITransmissionPtr& transmission, int ack_id, YieldContext& y) noexcept {
                if (ack_id != 0) {
                    switcher_->ERORTE(ack_id);
                }

                return true;
            }

            /** @brief Handles packet echo callback from server. */
            bool VEthernetExchanger::OnEcho(const ITransmissionPtr& transmission, const std::shared_ptr<Byte>& owner, Byte* packet, int packet_length, YieldContext& y) noexcept {
                switcher_->Output(packet, packet_length);
                return true;
            }

            /** @brief Handles UDP callback packet delivered by remote exchanger. */
            bool VEthernetExchanger::OnSendTo(const ITransmissionPtr& transmission, const boost::asio::ip::udp::endpoint& sourceEP, const boost::asio::ip::udp::endpoint& destinationEP, const std::shared_ptr<Byte>& owner, Byte* packet, int packet_length, YieldContext& y) noexcept {
                return datagram_manager_->OnSendTo(transmission, sourceEP, destinationEP, packet, packet_length, y);
            }

            /** @brief Routes inbound UDP payload to matching datagram port or switcher. */
            bool VEthernetExchanger::ReceiveFromDestination(const boost::asio::ip::udp::endpoint& sourceEP, const boost::asio::ip::udp::endpoint& destinationEP, Byte* packet, int packet_length) noexcept {
                return datagram_manager_->ReceiveFromDestination(sourceEP, destinationEP, packet, packet_length);
            }

            /** @brief Sends UDP packet using source-bound datagram relay port. */
            bool VEthernetExchanger::SendTo(const boost::asio::ip::udp::endpoint& sourceEP, const boost::asio::ip::udp::endpoint& destinationEP, const void* packet, int packet_size) noexcept {
                return SendTo(sourceEP, destinationEP, packet, packet_size, routing::RoutingAction::Auto);
            }

            bool VEthernetExchanger::SendTo(const boost::asio::ip::udp::endpoint& sourceEP, const boost::asio::ip::udp::endpoint& destinationEP, const void* packet, int packet_size, routing::RoutingAction action) noexcept {
                if (NULLPTR == packet || packet_size < 1) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::UdpPacketInvalid);
                }

                if (disposed_.load(std::memory_order_acquire)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionDisposed);
                }

                return datagram_manager_->SendTo(sourceEP, destinationEP, packet, packet_size, action);
            }

            bool VEthernetExchanger::SendDnsDatagram(const boost::asio::ip::udp::endpoint& sourceEP, const boost::asio::ip::udp::endpoint& destinationEP, const void* packet, int packet_size) noexcept {
                if (switcher_ && switcher_->HasPolicyV2()) {
                    return SendTo(sourceEP, destinationEP, packet, packet_size, routing::RoutingAction::Proxy);
                }
                return SendTo(sourceEP, destinationEP, packet, packet_size);
            }

            void VEthernetExchanger::ConnectDnsStream(boost::asio::ip::tcp::socket& socket,
                const boost::asio::ip::tcp::endpoint& endpoint,
                const std::function<bool()>& active,
                const ppp::function<void(boost::system::error_code)>& callback) noexcept {
                dns::PolicyTunnelDnsStream::Connect(std::static_pointer_cast<VEthernetExchanger>(shared_from_this()), socket, endpoint, active, callback);
            }

            bool VEthernetExchanger::SendTo(const boost::asio::ip::udp::endpoint& sourceEP,
                const boost::asio::ip::udp::endpoint& destinationEP, const void* packet, int packet_size,
                routing::RoutingAction action, const std::string& original_domain,
                const std::shared_ptr<const policy::PolicySnapshot>& snapshot, bool resolve_domain) noexcept {
                if (disposed_.load(std::memory_order_acquire) || !datagram_manager_) return false;
                return datagram_manager_->SendTo(sourceEP, destinationEP, packet, packet_size, action, original_domain, snapshot, resolve_domain);
            }

            bool VEthernetExchanger::TrySendToPinned(const boost::asio::ip::udp::endpoint& source,
                const boost::asio::ip::udp::endpoint& destination, const void* packet, int packet_size,
                const std::string& domain, bool& accepted, bool original_is_fake) noexcept {
                accepted = false;
                return !disposed_.load(std::memory_order_acquire) && datagram_manager_ &&
                    datagram_manager_->TrySendPinned(source, destination, packet, packet_size, domain, accepted, original_is_fake);
            }

            void VEthernetExchanger::RecordPolicyUdpReject() noexcept {
                if (datagram_manager_) datagram_manager_->RecordPolicyReject();
            }

            /** @brief Registers a local datagram reply handler for a specific source endpoint. */
            bool VEthernetExchanger::RegisterDatagramHandler(const boost::asio::ip::udp::endpoint& sourceEP, const DatagramPacketHandler& handler) noexcept {
                if (!handler) {
                    return false;
                }

                return datagram_manager_->RegisterDatagramHandler(sourceEP, handler);
            }

            /** @brief Removes a local datagram reply handler. */
            bool VEthernetExchanger::ReleaseDatagramHandler(const boost::asio::ip::udp::endpoint& sourceEP) noexcept {
                return datagram_manager_->ReleaseDatagramHandler(sourceEP);
            }

            /** @brief Dispatches a datagram reply to a registered local handler before TAP injection. */
            bool VEthernetExchanger::TryHandleDatagram(const boost::asio::ip::udp::endpoint& sourceEP, const boost::asio::ip::udp::endpoint& destinationEP, void* packet, int packet_size) noexcept {
                return datagram_manager_->TryHandleDatagram(sourceEP, destinationEP, packet, packet_size);
            }

            /** @brief Sends ACK-based keepalive/echo packet through active transport. */
            bool VEthernetExchanger::Echo(int ack_id) noexcept {
                if (disposed_.load(std::memory_order_acquire)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionDisposed);
                }

                ITransmissionPtr transmission = transmission_;
                if (NULLPTR == transmission) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionTransportMissing);
                }

                bool ok = DoEcho(transmission, ack_id, nullof<YieldContext>());
                if (!ok) {
                    transmission->Dispose();
                }

                return ok;
            }

            /** @brief Sends packet-based echo payload through active transport. */
            bool VEthernetExchanger::Echo(const void* packet, int packet_size) noexcept {
                if (NULLPTR == packet || packet_size < 1) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::NetworkPacketMalformed);
                }

                if (disposed_.load(std::memory_order_acquire)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionDisposed);
                }

                ITransmissionPtr transmission = transmission_;
                if (NULLPTR == transmission) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionTransportMissing);
                }

                bool ok = DoEcho(transmission, (Byte*)packet, packet_size, nullof<YieldContext>());
                if (!ok) {
                    transmission->Dispose();
                }

                return ok;
            }

            /** @brief Sends NAT payload packet through active transport. */
            bool VEthernetExchanger::Nat(const void* packet, int packet_size) noexcept {
                if (NULLPTR == packet || packet_size < 1) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::NetworkPacketMalformed);
                }

                if (disposed_.load(std::memory_order_acquire)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionDisposed);
                }

                ITransmissionPtr transmission = transmission_;
                if (NULLPTR == transmission) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionTransportMissing);
                }

                std::shared_ptr<ppp::p2p::IP2PDatagramTransport> failed_p2p_transport;
                const uint64_t generation =
                    p2p_offer_generation_.load(std::memory_order_acquire);
                bool direct_send_failed = false;
                bool tick_v2 = false;
                uint64_t failed_registration = 0;
                {
                    std::lock_guard<std::mutex> scope(p2p_offer_mutex_);
                    std::shared_ptr<P2PV2PeerContext> v2_peer;
                    int parsed_size = packet_size;
                    const auto* ip = ppp::net::native::ip_hdr::Parse(packet, parsed_size);
                    if (ip) {
                        auto found = p2p_v2_peers_.find(ip->dest);
                        if (found != p2p_v2_peers_.end()) v2_peer = found->second;
                    }
                    if (!disposed_.load() && generation == p2p_offer_generation_.load() &&
                        p2p_v2_selected_ && p2p_registered_transmission_.lock() == transmission &&
                        p2p_candidate_transport_ && v2_peer && v2_peer->channel.Snapshot().state == ppp::p2p::P2PState::Direct &&
                        ppp::p2p::P2PDirectDataPath::AllowsOutboundPacket(packet, packet_size,
                            p2p_registered_virtual_ip_, v2_peer->virtual_ip) &&
                        packet_size <= static_cast<int>(ppp::p2p::P2PDataPacketHeader::MaxPayloadSize)) {
                        std::vector<uint8_t> datagram;
                        if (v2_peer->channel.SealData(static_cast<const uint8_t*>(packet), packet_size,
                            Executors::GetTickCount(), generation, datagram)) {
                            if (p2p_candidate_transport_->SendTo(datagram.data(), static_cast<int>(datagram.size()), v2_peer->peer_candidate))
                                return true;
                            direct_send_failed = true;
                            failed_registration = p2p_transport_registration_id_;
                        } else {
                            PublishP2PV2State();
                            tick_v2 = true;
                        }
                    }
                    if (!disposed_.load(std::memory_order_acquire) &&
                        generation == p2p_offer_generation_.load(std::memory_order_acquire) &&
                        !p2p_v2_selected_ &&
                        p2p_registered_transmission_.lock() == transmission &&
                        p2p_candidate_transport_ &&
                        p2p_direct_data_path_.State() == ppp::p2p::P2PState::Direct &&
                        ppp::p2p::P2PDirectDataPath::AllowsOutboundPacket(
                            packet, packet_size, p2p_registered_virtual_ip_,
                            p2p_peer_virtual_ip_)) {
                        if (packet_size <= static_cast<int>(
                                ppp::p2p::P2PDataPacketHeader::MaxPayloadSize) &&
                            p2p_direct_data_path_.Send(
                                p2p_offer_session_, *p2p_candidate_transport_,
                                p2p_peer_candidate_,
                                static_cast<const std::uint8_t*>(packet),
                                static_cast<std::size_t>(packet_size),
                                Executors::GetTickCount(), generation)) {
                            ppp::telemetry::Count("p2p.data.send", 1);
                            return true;
                        }
                        direct_send_failed = true;
                        p2p_direct_data_path_.Fallback(
                            ppp::p2p::P2PFallbackReason::SocketError,
                            true, generation);
                        p2p_offer_session_.ResetGeneration(generation);
                        failed_p2p_transport = std::move(p2p_candidate_transport_);
                        p2p_registered_candidates_.clear();
                        p2p_registered_transmission_.reset();
                        p2p_local_candidate_ = {};
                        p2p_peer_candidate_ = {};
                        p2p_transport_registration_id_ = 0;
                        p2p_registered_virtual_ip_ = 0;
                        p2p_peer_virtual_ip_ = 0;
                    }
                }
                if (tick_v2) TickP2PV2(transmission, Executors::GetTickCount(), generation);
                if (direct_send_failed) {
                    if (failed_registration) RecoverP2PTransport(transmission, generation, failed_registration);
                    {
                        std::lock_guard<std::mutex> state_scope(runtime_state_mutex_);
                        if (!disposed_.load(std::memory_order_acquire) &&
                            generation == p2p_offer_generation_.load(std::memory_order_acquire)) {
                            p2p_state_.store(
                                ppp::p2p::P2PState::Relay,
                                std::memory_order_relaxed);
                        }
                    }
                    if (failed_p2p_transport) failed_p2p_transport->Close();
                    ppp::telemetry::Count("p2p.data.send.fallback", 1);
                }

                bool ok = DoNat(transmission, (Byte*)packet, packet_size, nullof<YieldContext>());
                if (!ok) {
                    transmission->Dispose();
                }

                return ok;
            }

            /** @brief Announces local LAN information to remote exchanger when needed. */
            int VEthernetExchanger::EchoLanToRemoteExchanger(const ITransmissionPtr& transmission, YieldContext& y) noexcept {
                if (disposed_.load(std::memory_order_acquire)) {
                    return ppp::diagnostics::SetLastError<int>(ppp::diagnostics::ErrorCode::SessionDisposed);
                }

                bool vnet = switcher_->IsVNet();
                if (!vnet) {
                    return 0;
                }

                if (NULLPTR == transmission) {
                    return ppp::diagnostics::SetLastError<int>(ppp::diagnostics::ErrorCode::SessionTransportMissing);
                }

                std::shared_ptr<ppp::tap::ITap> tap = switcher_->GetTap();
                if (NULLPTR == tap) {
                    return ppp::diagnostics::SetLastError<int>(ppp::diagnostics::ErrorCode::NetworkInterfaceUnavailable);
                }

                bool ok = DoLan(transmission, tap->IPAddress, tap->SubmaskAddress, y);
                if (ok) {
                    return 1;
                }

                transmission->Dispose();
                return ppp::diagnostics::SetLastError<int>(ppp::diagnostics::ErrorCode::NetworkAddressInvalid);
            }

            /** @brief Creates and registers datagram relay port for source endpoint. */
            VEthernetExchanger::VEthernetDatagramPortPtr VEthernetExchanger::AddNewDatagramPort(const ITransmissionPtr& transmission, const boost::asio::ip::udp::endpoint& sourceEP) noexcept {
                return datagram_manager_->AddNewDatagramPort(transmission, sourceEP);
            }

            /** @brief Allocates a new datagram relay port object. */
            VEthernetExchanger::VEthernetDatagramPortPtr VEthernetExchanger::NewDatagramPort(const ITransmissionPtr& transmission, const boost::asio::ip::udp::endpoint& sourceEP) noexcept {
                if (NULLPTR == transmission) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionTransportMissing, VEthernetExchanger::VEthernetDatagramPortPtr(NULLPTR));
                }

                auto my = shared_from_this();
                std::shared_ptr<VEthernetExchanger> exchanger
                    = std::dynamic_pointer_cast<VEthernetExchanger>(my);

                return make_shared_object<VEthernetDatagramPort>(exchanger, BuildUdpRelayHostPorts(), transmission, sourceEP);
            }

            /** @brief Returns datagram relay port by source endpoint key. */
            VEthernetExchanger::VEthernetDatagramPortPtr VEthernetExchanger::GetDatagramPort(const boost::asio::ip::udp::endpoint& sourceEP) noexcept {
                return datagram_manager_->GetDatagramPort(sourceEP);
            }

            /** @brief Removes and returns datagram relay port by source endpoint key. */
            VEthernetExchanger::VEthernetDatagramPortPtr VEthernetExchanger::ReleaseDatagramPort(const boost::asio::ip::udp::endpoint& sourceEP) noexcept {
                return datagram_manager_->ReleaseDatagramPort(sourceEP);
            }

            /** @brief Removes source only when it still maps to the self-finalizing port. */
            VEthernetExchanger::VEthernetDatagramPortPtr VEthernetExchanger::ReleaseDatagramPortIf(
                const boost::asio::ip::udp::endpoint& sourceEP,
                const VEthernetDatagramPort* expected) noexcept {
                return datagram_manager_->ReleaseDatagramPortIf(sourceEP, expected);
            }

            /** @brief Sends scheduled keepalive echo and handles stale-link timeout. */
            bool VEthernetExchanger::SendEchoKeepAlivePacket(UInt64 now, bool immediately) noexcept {
                if (network_state_ != NetworkState_Established) {
                    return false;
                }

                ITransmissionPtr transmission = transmission_;
                bool defer_for_child_links = false;
#if defined(_IPHONE)
                defer_for_child_links = NULLPTR == mux_coordinator_->Session() &&
                    ios_child_transmission_active_.load(std::memory_order_acquire) > 0;
#endif
                bool mux_receive_recent = false;
                if (now >= keepalive_policy_.LastPacketAt() + SEND_ECHO_KEEP_ALIVE_PACKET_MMX_TIMEOUT) {
                    if (auto carrier = std::dynamic_pointer_cast<ppp::transmissions::MultipathTransmission>(transmission)) {
                        mux_receive_recent = carrier->HasRecentMuxReceive(5000);
                    }
                }
                const ClientKeepAliveAction action = keepalive_policy_.Evaluate(
                    now,
                    immediately,
                    NULLPTR != transmission,
                    defer_for_child_links,
                    SEND_ECHO_KEEP_ALIVE_PACKET_MMX_TIMEOUT,
                    mux_receive_recent);
                if (action == ClientKeepAliveAction::DeferForChildLinks) {
                    ppp::telemetry::Count("client_exchanger.keepalive.defer_children", 1);
                    return false;
                }
                if (action == ClientKeepAliveAction::CloseTransport) {
                    ppp::telemetry::Count("client_exchanger.keepalive.timeout", 1);
                    ppp::telemetry::Log(Level::kInfo, "client_exchanger",
                        "echo keepalive stale disposing transmission silence_ms=%llu threshold_ms=%d",
                        (unsigned long long)(now - keepalive_policy_.LastPacketAt()),
                        SEND_ECHO_KEEP_ALIVE_PACKET_MMX_TIMEOUT);
                    if (auto carrier = std::dynamic_pointer_cast<ppp::transmissions::MultipathTransmission>(transmission)) {
                        carrier->LogReceiveState("client_echo_keepalive");
                    }
                    transmission->Dispose();
#if defined(_IPHONE)
                    ResetIosChildTransmissionSlots("keepalive_stale");
#endif
                    return false;
                }
                if (action != ClientKeepAliveAction::SendEcho) {
                    return false;
                }
                keepalive_policy_.OnEchoSent(
                    now,
                    RandomNext(SEND_ECHO_KEEP_ALIVE_PACKET_MIN_TIMEOUT,
                        SEND_ECHO_KEEP_ALIVE_PACKET_MAX_TIMEOUT));
                return Echo(0);
            }

            /** @brief Processes incoming linklayer packet and refreshes keepalive timer. */
            bool VEthernetExchanger::PacketInput(const ITransmissionPtr& transmission, const std::shared_ptr<Byte>& owner, Byte* p, int packet_length, YieldContext& y) noexcept {
                bool successed = VirtualEthernetLinklayer::PacketInput(transmission, owner, p, packet_length, y);
                if (successed) {
                    if (network_state_ == NetworkState_Established) {
                        keepalive_policy_.OnPacket(Executors::GetTickCount());
                    }
                }

                return successed;
            }

            /** @brief Registers one configured FRP mapping endpoint. */
            bool VEthernetExchanger::RegisterMappingPort(ppp::configurations::MappingConfiguration& mapping) noexcept {
                if (disposed_.load(std::memory_order_acquire)) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionDisposed);
                }

                boost::system::error_code ec;
                boost::asio::ip::address local_ip = StringToAddress(mapping.local_ip.data(), ec);
                if (ec) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::NetworkAddressInvalid);
                }

                boost::asio::ip::address remote_ip = StringToAddress(mapping.remote_ip.data(), ec);
                if (ec) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::NetworkAddressInvalid);
                }

                bool in = remote_ip.is_v4();
                bool protocol_tcp_or_udp = mapping.protocol_tcp_or_udp;

                VirtualEthernetMappingPortPtr mapping_port = GetMappingPort(in, protocol_tcp_or_udp, mapping.remote_port);
                if (NULLPTR != mapping_port) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::MappingEntryConflict);
                }

                mapping_port = NewMappingPort(in, protocol_tcp_or_udp, mapping.remote_port);
                if (NULLPTR == mapping_port) {
                    ppp::diagnostics::ErrorCode code = ppp::diagnostics::GetLastErrorCode();
                    if (ppp::diagnostics::ErrorCode::Success == code) {
                        code = ppp::diagnostics::ErrorCode::MemoryAllocationFailed;
                    }

                    return ppp::diagnostics::SetLastError(code);
                }

                bool ok = mapping_port->OpenFrpClient(local_ip, mapping.local_port);
                if (ok) {
                    ok = frp_registry_->Add(
                        in, protocol_tcp_or_udp, mapping.remote_port, mapping_port);
                }

                if (!ok) {
                    if (ppp::diagnostics::ErrorCode::Success == ppp::diagnostics::GetLastErrorCode()) {
                        ppp::diagnostics::SetLastErrorCode(ppp::diagnostics::ErrorCode::MappingOpenFailed);
                    }
                    mapping_port->Dispose();
                }

                return ok;
            }

            /** @brief Creates one FRP mapping port object bound to this exchanger. */
            VEthernetExchanger::VirtualEthernetMappingPortPtr VEthernetExchanger::NewMappingPort(bool in, bool tcp, int remote_port) noexcept {
                class VIRTUAL_ETHERNET_MAPPING_PORT final : public VirtualEthernetMappingPort {
                public:
                    /** @brief Constructs mapping port implementation bound to exchanger linklayer. */
                    VIRTUAL_ETHERNET_MAPPING_PORT(const std::shared_ptr<VirtualEthernetLinklayer>& linklayer, const ITransmissionPtr& transmission, bool tcp, bool in, int remote_port) noexcept
                        : VirtualEthernetMappingPort(linklayer, transmission, tcp, in, remote_port) {

                    }

                public:
                    /** @brief Defers parent-table removal and then disposes base resources. */
                    virtual void Dispose() noexcept override {
                        // Defer parent-table removal so Dispose() never runs child finalization
                        // while the exchanger lock is held.
                        if (std::shared_ptr<VirtualEthernetLinklayer> linklayer = GetLinklayer(); NULLPTR != linklayer) {
                            if (std::shared_ptr<VEthernetExchanger> exchanger = std::dynamic_pointer_cast<VEthernetExchanger>(linklayer); NULLPTR != exchanger) {
                                auto self = shared_from_this();
                                std::shared_ptr<boost::asio::io_context> context = exchanger->GetContext();
                                auto remove_mapping = [exchanger, self]() noexcept {
                                    exchanger->frp_registry_->Remove(
                                        self->ProtocolIsNetworkV4(),
                                        self->ProtocolIsTcpNetwork(),
                                        self->GetRemotePort(), self);
                                };

                                if (NULLPTR != context) {
                                    boost::asio::post(*context, std::move(remove_mapping));
                                }
                                else {
                                    remove_mapping();
                                }
                            }
                        }

                        VirtualEthernetMappingPort::Dispose();
                    }
                };

                ITransmissionPtr transmission = transmission_;
                if (NULLPTR == transmission) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::SessionTransportMissing, VEthernetExchanger::VirtualEthernetMappingPortPtr(NULLPTR));
                }

                auto self = shared_from_this();
                return make_shared_object<VIRTUAL_ETHERNET_MAPPING_PORT>(self, transmission, tcp, in, remote_port);
            }

            /** @brief Returns FRP mapping port by direction/protocol/port key. */
            VEthernetExchanger::VirtualEthernetMappingPortPtr VEthernetExchanger::GetMappingPort(bool in, bool tcp, int remote_port) noexcept {
                return frp_registry_->Get(in, tcp, remote_port);
            }

            /** @brief Dispatches FRP UDP payload callback to mapped client port. */
            bool VEthernetExchanger::OnFrpSendTo(const ITransmissionPtr& transmission, bool in, int remote_port, const boost::asio::ip::udp::endpoint& sourceEP, const std::shared_ptr<Byte>& owner, Byte* packet, int packet_length, YieldContext& y) noexcept {
#if defined(_ANDROID)
                auto self = shared_from_this();
                Post(
                    [self, this, owner, packet, packet_length, sourceEP, in, remote_port]() noexcept {
                        VirtualEthernetMappingPortPtr mapping_port = GetMappingPort(in, false, remote_port);
                        if (NULLPTR != mapping_port) {
                            mapping_port->Client_OnFrpSendTo(packet, packet_length, sourceEP);
                        }
                    });
#else
                VirtualEthernetMappingPortPtr mapping_port = GetMappingPort(in, false, remote_port);
                if (NULLPTR != mapping_port) {
                    mapping_port->Client_OnFrpSendTo(packet, packet_length, sourceEP);
                }
#endif
                return true;
            }

            /** @brief Dispatches FRP TCP connect callback to mapped client port. */
            bool VEthernetExchanger::OnFrpConnect(const ITransmissionPtr& transmission, int connection_id, bool in, int remote_port, YieldContext& y) noexcept {
#if defined(_ANDROID)
                auto self = shared_from_this();
                Post(
                    [self, this, in, remote_port, connection_id]() noexcept {
                        VirtualEthernetMappingPortPtr mapping_port = GetMappingPort(in, true, remote_port);
                        if (NULLPTR != mapping_port) {
                            mapping_port->Client_OnFrpConnect(connection_id);
                        }
                    });
#else
                VirtualEthernetMappingPortPtr mapping_port = GetMappingPort(in, true, remote_port);
                if (NULLPTR != mapping_port) {
                    mapping_port->Client_OnFrpConnect(connection_id);
                }
#endif
                return true;
            }

            /** @brief Dispatches FRP TCP disconnect callback to mapped client port. */
            bool VEthernetExchanger::OnFrpDisconnect(const ITransmissionPtr& transmission, int connection_id, bool in, int remote_port) noexcept {
                VirtualEthernetMappingPortPtr mapping_port = GetMappingPort(in, true, remote_port);
                if (NULLPTR != mapping_port) {
                    mapping_port->Client_OnFrpDisconnect(connection_id);
                }

                return true;
            }

            /** @brief Dispatches FRP TCP payload callback to mapped client port. */
            bool VEthernetExchanger::OnFrpPush(const ITransmissionPtr& transmission, int connection_id, bool in, int remote_port, const std::shared_ptr<Byte>& owner, const void* packet, int packet_length) noexcept {
                VirtualEthernetMappingPortPtr mapping_port = GetMappingPort(in, true, remote_port);
                if (NULLPTR != mapping_port) {
                    mapping_port->Client_OnFrpPush(connection_id, owner, packet, packet_length);
                }

                return true;
            }

            bool VEthernetExchanger::StaticEchoAllocated() noexcept {
                return static_echo_.StaticEchoAllocated();
            }

            bool VEthernetExchanger::StaticEchoAddRemoteEndPoint(boost::asio::ip::udp::endpoint& remoteEP) noexcept {
                return static_echo_.StaticEchoAddRemoteEndPoint(remoteEP);
            }

            void VEthernetExchanger::StaticEchoClean() noexcept {
                static_echo_.StaticEchoClean();
            }

            bool VEthernetExchanger::StaticEchoSwapAsynchronousSocket() noexcept {
                return static_echo_.StaticEchoSwapAsynchronousSocket();
            }

            bool VEthernetExchanger::StaticEchoGatewayServer(int ack_id) noexcept {
                return static_echo_.StaticEchoGatewayServer(ack_id);
            }

            bool VEthernetExchanger::StaticEchoPacketToRemoteExchanger(const ppp::net::packet::IPFrame* packet) noexcept {
                return static_echo_.StaticEchoPacketToRemoteExchanger(packet);
            }

            bool VEthernetExchanger::StaticEchoPacketToRemoteExchanger(const std::shared_ptr<ppp::net::packet::UdpFrame>& frame) noexcept {
                return static_echo_.StaticEchoPacketToRemoteExchanger(frame);
            }

            bool VEthernetExchanger::StaticEchoPacketToRemoteExchanger(const std::shared_ptr<Byte>& packet, int packet_length) noexcept {
                return static_echo_.StaticEchoPacketToRemoteExchanger(packet, packet_length);
            }

            bool VEthernetExchanger::WaitForMultipathReconnect(uint64_t timeout_ms,
                const ContextPtr& context, YieldContext& y) noexcept {
                auto timer = make_shared_object<boost::asio::steady_timer>(*context);
                auto status = make_shared_object<std::atomic_int>(-1);
                if (!timer || !status) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::RuntimeTimerCreateFailed);
                }

                YieldContext::Anchor anchor;
                {
                    std::lock_guard<std::mutex> lock(multipath_reconnect_mutex_);
                    if (disposed_.load(std::memory_order_acquire)) return false;
                    if (multipath_reconnect_pending_) return true;
                    anchor = y.Arm();
                    if (!anchor) return false;
                    timer->expires_after(Timer::DurationTime(std::max<uint64_t>(1, timeout_ms)));
                    timer->async_wait([status, anchor](const boost::system::error_code& ec) noexcept {
                        ppp::coroutines::asio::R(anchor, *status,
                            !ec || ec == boost::asio::error::operation_aborted);
                    });
                    multipath_reconnect_timer_ = timer;
                }

                const bool resumed = y.Suspend(anchor);
                std::lock_guard<std::mutex> lock(multipath_reconnect_mutex_);
                multipath_reconnect_timer_.reset();
                return resumed && status->load() > 0 && !disposed_.load(std::memory_order_acquire);
            }

            bool VEthernetExchanger::Sleep(int64_t timeout, const ContextPtr& context, YieldContext& y) noexcept {
                using atomic_int = std::atomic<int>;

                std::shared_ptr<atomic_int> status = ppp::make_shared_object<atomic_int>(-1);
                if (NULLPTR == status) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::MemoryAllocationFailed);
                }

                const YieldContext::Anchor anchor = y.Arm();
                if (!anchor) {
                    return ppp::diagnostics::SetLastError(ppp::diagnostics::ErrorCode::RuntimeStateTransitionInvalid);
                }

                auto self = shared_from_this();
                const bool posted = ppp::coroutines::asio::PostIfRunning(context->get_executor(),
                    [self, this, context, timeout, status, anchor]() noexcept {
                        bool ok = NewDeadlineTimer(context, timeout,
                            [status, anchor](bool b) noexcept {
                                ppp::coroutines::asio::R(anchor, *status, b);
                            });

                        if (!ok) {
                            ppp::coroutines::asio::R(anchor, *status, false);
                        }
                    });

                if (!posted) {
                    return false;
                }

                y.Suspend(anchor);
                return status->load() > 0;
            }

        }
    }
}
