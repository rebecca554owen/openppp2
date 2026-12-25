#define BOOST_TEST_MODULE vmux_ack_pending_test
#include <boost/test/included/unit_test.hpp>

#include <cstdint>
#include <vector>

#include <ppp/app/mux/MuxAckTracker.h>

namespace mux = ppp::app::mux;

/**
 * A tracker keeps its delivered set for the lifetime of a sequence space, so
 * a space that once received a frame is never empty again.  An ACK frame
 * carries a bounded number of spaces, so a session with more logical flows
 * than that bound must report only the spaces that gained a sequence since
 * the last ACK -- and send as many frames as needed to cover them all.
 * Otherwise the same subset is reported forever and the remaining flows are
 * never acknowledged: their frames sit in the peer's retransmit buffer until
 * it declares them unrecoverable and resets the flow.
 *
 * Upstream model (MuxAckTracker.h: observation_ / reported_at_):
 * the fork's per-tracker pending-flag API no longer exists here.  "Pending"
 * is session state: vmux_net keeps the pending
 * sequence spaces in ack_pending_cids_ (vmux_net.cpp note_ack_pending()
 * emplaces the space on every accepted frame) and drops the space from that
 * set once the ACK frame actually encodes it (MarkReported() +
 * ack_pending_cids_.erase(cid)).  What the tracker itself exposes is
 * Add(seq, max_ranges) -> bool: with the retained-range cap reached, it
 * reports whether the oldest retained range was observed after the last
 * MarkReported(), i.e. a full pending block that the sender must flush.
 * The cases below pin that contract.
 */

BOOST_AUTO_TEST_CASE(a_fresh_tracker_has_nothing_to_report) {
    mux::MuxAckTracker tracker;
    BOOST_TEST(tracker.empty());
    BOOST_TEST(tracker.size() == 0u);
    BOOST_TEST(tracker.largest() == 0u);
}

BOOST_AUTO_TEST_CASE(a_space_reports_a_received_sequence) {
    mux::MuxAckTracker tracker;
    // Range cap 1: the single slot is at the cap, so Add() reports the block
    // pending (the retained range was observed after reported_at_).
    BOOST_TEST(tracker.Add(7, 1));
    BOOST_TEST(!tracker.empty());
    BOOST_TEST(tracker.size() == 1u);
    BOOST_TEST(tracker.largest() == 7u);
}

BOOST_AUTO_TEST_CASE(reporting_keeps_the_delivered_set) {
    mux::MuxAckTracker tracker;
    tracker.Add(1, 24);
    tracker.Add(2, 24);
    tracker.MarkReported();

    // MarkReported() only advances reported_at_; the delivered set itself is
    // what the acknowledgement reports.
    BOOST_REQUIRE_EQUAL(tracker.size(), 1u);
    BOOST_TEST(tracker.largest() == 2u);
    BOOST_TEST(!tracker.empty());
}

BOOST_AUTO_TEST_CASE(a_space_reports_pending_again_after_it_receives_more) {
    mux::MuxAckTracker tracker;
    BOOST_TEST(tracker.Add(1, 1));   // full block, pending
    tracker.MarkReported();

    // A receipt after the report is newer than reported_at_ again.
    BOOST_TEST(tracker.Add(2, 1));
    BOOST_TEST(tracker.largest() == 2u);
}

BOOST_AUTO_TEST_CASE(a_reack_reports_the_space_pending_again) {
    // Answering a retransmitted frame re-marks the space: the peer is waiting
    // for exactly that answer and must not be reported only once.
    mux::MuxAckTracker tracker;
    BOOST_TEST(tracker.Add(5, 1));
    tracker.MarkReported();

    // The duplicate sequence is already part of the delivered set, so adding
    // it again is idempotent for the set, but the receipt is observed after
    // the report again and the space is reported pending.
    BOOST_TEST(tracker.Add(5, 1));
    BOOST_REQUIRE_EQUAL(tracker.size(), 1u);
    BOOST_TEST(tracker.largest() == 5u);
}

BOOST_AUTO_TEST_CASE(pending_spaces_survive_beyond_the_block_cap) {
    // More spaces than one ACK frame can carry: every one of them must report
    // a pending block, otherwise the flows behind the cap are never
    // acknowledged.
    const std::size_t block_cap = 8;
    std::vector<mux::MuxAckTracker> trackers(block_cap + 4);

    std::size_t pending = 0;
    for (std::size_t i = 0; i < trackers.size(); i++) {
        if (trackers[i].Add(static_cast<std::uint32_t>(i + 1), 1)) {
            pending++;
        }
    }
    BOOST_TEST(pending == trackers.size());
}
