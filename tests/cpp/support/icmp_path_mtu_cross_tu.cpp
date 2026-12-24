// Keep this writer in a separate translation unit from the test reader.
#include <ppp/app/protocol/VirtualEthernetPathMtu.h>

bool ObservePmtuFromOtherTranslationUnit(ppp::UInt32 v4,
    const ppp::app::protocol::VirtualEthernetIPv6PathMtuAddress& v6,
    ppp::UInt64 now) noexcept {
    using namespace ppp::app::protocol;
    const bool observed4 = GetVirtualEthernetPathMtuCache().Observe(v4, 1300, now);
    const bool observed6 = GetVirtualEthernetIPv6PathMtuCache().Observe(v6, 1300, now);
    return observed4 && observed6;
}
