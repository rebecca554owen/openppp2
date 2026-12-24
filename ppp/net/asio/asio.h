#pragma once

/**
 * @file asio.h
 * @brief Provides Boost.Asio helper wrappers for endpoint resolution and coroutine-style I/O.
 */

#include <ppp/stdafx.h>
#include <ppp/net/IPEndPoint.h>

namespace ppp {
    namespace net {
        namespace asio {
            namespace internal {
                /**
                 * @brief Selects a preferred endpoint from resolver iterators.
                 * @details Prefers IPv4 endpoints first, then IPv6, and falls back to an any-address endpoint.
                 * @param i Begin iterator.
                 * @param l End iterator.
                 * @param port Requested port value.
                 * @return Selected endpoint or fallback any-address endpoint.
                 */
                template <class TProtocol, class TIterator>
                boost::asio::ip::basic_endpoint<TProtocol>                      GetAddressByHostName(const TIterator& i, const TIterator& l, int port) noexcept {
                    typedef boost::asio::ip::basic_resolver<TProtocol> protocol_resolver;

                    auto tail = i;
                    auto endl = l;
                    for (; tail != endl; ++tail) {
                        boost::asio::ip::basic_endpoint<TProtocol> localEP = *tail;
                        boost::asio::ip::address localIP = localEP.address();
                        if (localIP.is_v4()) {
                            return localEP;
                        }
                    }

                    tail = i;
                    endl = l;
                    for (; tail != endl; ++tail) {
                        boost::asio::ip::basic_endpoint<TProtocol> localEP = *tail;
                        boost::asio::ip::address localIP = localEP.address();
                        if (localIP.is_v6()) {
                            return localEP;
                        }
                    }

                    return ppp::net::IPEndPoint::AnyAddressV4<TProtocol>(ppp::net::IPEndPoint::MinPort);
                }

                /**
                 * @brief Selects a preferred endpoint from resolver result container.
                 * @param results Resolver results object.
                 * @param port Requested port value.
                 * @return Selected endpoint or fallback any-address endpoint.
                 */
                template <class TProtocol, class TResult>
                boost::asio::ip::basic_endpoint<TProtocol>                      GetAddressByHostName(const TResult& results, int port) noexcept {
                    typedef boost::asio::ip::basic_resolver<TProtocol> protocol_resolver;
                    
                    if (results.empty()) {
                        return ppp::net::IPEndPoint::AnyAddressV4<TProtocol>(ppp::net::IPEndPoint::MinPort);
                    }

                    auto i = results.begin();
                    auto l = results.end();
                    return GetAddressByHostName<TProtocol>(i, l, port);
                }

                /**
                 * @brief Resolves a host and selects a preferred endpoint using a supplied resolve callable.
                 * @param resolver Resolver instance.
                 * @param hostname Hostname string.
                 * @param port Target port.
                 * @param resolver_resolve Callable that performs sync or async resolve.
                 * @return Selected endpoint or fallback any-address endpoint on failure.
                 */
                template <class TProtocol, class ResolveCall>
                boost::asio::ip::basic_endpoint<TProtocol>                      GetAddressByHostName(boost::asio::ip::basic_resolver<TProtocol>& resolver, const char* hostname, int port, ResolveCall&& resolver_resolve) noexcept {
                    typedef boost::asio::ip::basic_resolver<TProtocol> protocol_resolver;

                    if (NULLPTR == hostname || *hostname == '\x0') {
                        return ppp::net::IPEndPoint::AnyAddressV4<TProtocol>(ppp::net::IPEndPoint::MinPort);
                    }

                    boost::system::error_code ec;
                    ppp::string service = stl::to_string<ppp::string>(port);
                    typename protocol_resolver::results_type results;
                    try {
                        results = resolver_resolve(resolver, hostname, service.data(), ec);
                        if (ec) {
                            return ppp::net::IPEndPoint::AnyAddressV4<TProtocol>(ppp::net::IPEndPoint::MinPort);
                        }
                    }
                    catch (const std::exception&) {
                        return ppp::net::IPEndPoint::AnyAddressV4<TProtocol>(ppp::net::IPEndPoint::MinPort);
                    }

                    return GetAddressByHostName<TProtocol>(results, port);
                }
            }

            /**
             * @brief Resolves a hostname synchronously and returns the preferred endpoint.
             * @param resolver Resolver instance.
             * @param hostname Hostname string.
             * @param port Target port.
             * @return Selected endpoint or fallback any-address endpoint.
             */
            template <class TProtocol>
            boost::asio::ip::basic_endpoint<TProtocol>                          GetAddressByHostName(boost::asio::ip::basic_resolver<TProtocol>& resolver, const char* hostname, int port) noexcept {
                typedef boost::asio::ip::basic_resolver<TProtocol> protocol_resolver;

                return ppp::net::asio::internal::GetAddressByHostName(resolver, hostname, port,
                    [](protocol_resolver& resolver, const char* hostname, const char* service, boost::system::error_code& ec) noexcept {
                        return resolver.resolve(hostname, service, ec);
                    });
            }

        }
    }
}
