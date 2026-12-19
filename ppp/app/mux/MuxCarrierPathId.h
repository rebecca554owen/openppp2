#pragma once

#include <string_view>

namespace ppp::app::mux {

inline constexpr std::string_view MuxPlainCarrierPrefix = "carrier/";
inline constexpr std::string_view MuxBinaryCarrierPrefix = "carrier/b1/";
inline constexpr std::string_view MuxBinaryReplyCarrierPrefix = "carrier/b1/reply/";
inline constexpr std::size_t MuxCarrierPathLabelLimit = 64;
inline constexpr std::size_t MuxCarrierNonceHexLength = 32;

constexpr bool IsMuxReplyPathLabel(std::string_view label) noexcept {
    if (label.empty() || label.size() > MuxCarrierPathLabelLimit) return false;
    for (char c : label) {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '-')) return false;
    }
    return true;
}

constexpr bool IsMuxCarrierNonce(std::string_view nonce) noexcept {
    if (nonce.size() != MuxCarrierNonceHexLength) return false;
    for (char c : nonce) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

/** Borrow a label from an already accepted carrier ID. This is not admission. */
constexpr std::string_view DecodeMuxCarrierPathLabel(std::string_view carrier_id) noexcept {
    if (carrier_id.rfind(MuxBinaryReplyCarrierPrefix, 0) == 0) {
        const auto rest = carrier_id.substr(MuxBinaryReplyCarrierPrefix.size());
        // Generated authenticated reply IDs have an additional real path
        // segment before their 16-byte nonce. For old/ambiguous forms retain
        // the legacy label rather than inventing an independent route.
        if (rest.size() >= 2 + MuxCarrierNonceHexLength &&
            rest.size() <= MuxCarrierPathLabelLimit + 1 + MuxCarrierNonceHexLength) {
            const auto separator = rest.find('/');
            if (separator != std::string_view::npos &&
                IsMuxReplyPathLabel(rest.substr(0, separator)) &&
                IsMuxCarrierNonce(rest.substr(separator + 1))) {
                return rest.substr(0, separator);
            }
        }
    }

    // Existing plain and binary forms: use the first component exactly as
    // before. Searching at most limit + 1 bytes preserves the 64-byte bound.
    if (carrier_id.rfind(MuxBinaryCarrierPrefix, 0) == 0) {
        carrier_id.remove_prefix(MuxBinaryCarrierPrefix.size());
    } else if (carrier_id.rfind(MuxPlainCarrierPrefix, 0) == 0) {
        carrier_id.remove_prefix(MuxPlainCarrierPrefix.size());
    } else {
        return {};
    }
    const auto separator = carrier_id.substr(0, MuxCarrierPathLabelLimit + 1).find('/');
    if (separator == std::string_view::npos || separator == 0) return {};
    return carrier_id.substr(0, separator);
}

} // namespace ppp::app::mux
