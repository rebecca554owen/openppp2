#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace ppp::app::client::route {

// A lease for mutations of the host network control plane.
//
// An empty lock_scope keeps the historical system-wide lease (one owner for
// the whole host).  Callers that run multiple isolated client instances on
// the same host (for example one ppp process per TUN/profile) may pass a
// stable instance identity such as the client GUID; leases with different
// scopes then get separate lock files and cannot block each other.
class NetworkOwnershipLease final {
public:
    NetworkOwnershipLease() noexcept = default;
    ~NetworkOwnershipLease() noexcept;

    NetworkOwnershipLease(const NetworkOwnershipLease&) = delete;
    NetworkOwnershipLease& operator=(const NetworkOwnershipLease&) = delete;
    NetworkOwnershipLease(NetworkOwnershipLease&& other) noexcept;
    NetworkOwnershipLease& operator=(NetworkOwnershipLease&& other) noexcept;

    static std::optional<NetworkOwnershipLease> Acquire(
        std::string lease_id,
        const std::string& lock_scope = {}) noexcept;

    bool IsHeld() const noexcept;
    const std::string& OwnerId() const noexcept { return lease_id_; }
    const std::string& Token() const noexcept { return token_; }

private:
    friend class NetworkOwnershipLeaseFactory;

    NetworkOwnershipLease(
        std::string lease_id,
        std::string token,
        uintptr_t native_handle) noexcept;
    void Release() noexcept;

    std::string lease_id_;
    std::string token_;
    uintptr_t native_handle_ = 0;
};

} // namespace ppp::app::client::route
