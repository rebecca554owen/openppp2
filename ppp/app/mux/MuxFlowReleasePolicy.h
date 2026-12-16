#pragma once

/**
 * @file MuxFlowReleasePolicy.h
 * @brief When the send-side protection of a mux flow survives its release.
 * @license GPL-3.0
 *
 * The send-side protection of a flow is its retransmit buffer and its
 * send-side FEC group. Both protect the frames this side sends, so they have
 * to live as long as this side may still send.
 *
 * A flow has two independent directions. The peer closes its send direction
 * with a FIN (the FIN is delivered to the application, which may still have
 * a whole response to write), and this side closes its send direction when
 * the socket is gone. Releasing the flow when only ONE direction is done
 * dropped the protection of the frames that were still to be sent: the
 * response frames of a half-closed flow had neither a retransmit buffer nor
 * a parity group.
 *
 * Production call sites:
 *   - vmux_net::maybe_release_flow(): the peer closed its send direction
 *     (peer_closed). Our direction is still open, so the protection stays.
 *   - vmux_net::fail_flow(): the flow failed (failed). Its frames are gone
 *     and can never be retransmitted, so the protection goes with them.
 *
 * The local close (vmux_net::release_connection()) does NOT go through this
 * policy: it keeps the retained frames for a different reason -- their
 * sequence numbers were already spent, so dropping them would leave a hole in
 * the peer's sequence space. The local_closed flag therefore has no
 * production call site yet.
 *
 * Pure functions / ASIO-free value types: unit-testable in isolation.
 */

namespace ppp::app::mux {

/** The state of a flow's two directions at the moment of a release. */
struct MuxFlowSendRelease final {
    bool peer_closed = false;   ///< The peer's FIN was delivered: its send direction is done.
    bool local_closed = false;  ///< Our socket is gone: our send direction is done.
    bool failed = false;        ///< The flow failed: none of its frames can be sent any more.
};

/**
 * @brief Whether the send-side protection of a flow has to survive a release.
 * @details The protection is dropped when the flow is dead (it failed: its
 *          frames are gone) or when both directions are done. It survives a
 *          half close: the peer closed its send direction, ours is still
 *          open, and the frames we still send -- the response -- need the
 *          retransmit buffer and the parity group.
 * @param state The state of the flow's directions.
 * @return true when the protection has to be kept.
 */
inline bool MuxKeepFlowSendProtection(const MuxFlowSendRelease& state) noexcept {
    if (state.failed) {
        return false;
    }
    if (state.peer_closed && state.local_closed) {
        return false;
    }
    return true;
}

} // namespace ppp::app::mux
