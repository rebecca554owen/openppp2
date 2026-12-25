// vmux_fec_group_bounds_test.cpp -- the FEC group bounds and the FEC group
// lifecycle.
//
// The 2026-12-10 review ("mux 与 fec 修复审阅") derived, from the code paths
// alone, that the FEC was effectively switched off:
//
//   (1) The send-side encoder grew without bound. fec_note_sent() added
//       every frame to the encoder and only set a "flush due" flag when the
//       group reached K; the group was flushed on the maintenance tick, so
//       the group size was decided by the number of frames sent per tick and
//       not by K at all. MuxFecEncoder::Build() refuses a group with more
//       than 255 entries, and the failing flush only returned: the encoder
//       stayed stuck with that group for ever, every frame grew it by
//       another 8 bytes, and every tick allocated a parity buffer for
//       nothing.
//
//   (2) The receive side accepted at most K * 4 entries per group, while
//       the sender could build a group of up to 255 entries. Every parity of
//       such a group was counted as a malformed frame and dropped, so the
//       single-loss recovery never happened as soon as the link had
//       throughput.
//
//   (3) Releasing one flow erased every FEC group that merely MENTIONED
//       that flow, so the other flows in the group silently lost their
//       single-loss recovery.
//
//   (5) The early return of release_flow_reliability_state() skipped the
//       receive-side FEC cleanup whenever keep_frames was set -- and
//       release_connection() sets it -- so a locally released flow left its
//       cached frames and its pending groups behind for ever.
//
//   (6) The receive-side cache evicted the frames in arrival order, so under
//       sustained throughput the frames a pending parity still needed were
//       dropped first: the group was built with more than one frame missing
//       and could never be recovered.
//
//   (4) The recovered frames were delivered while fec_rx_mutex_ was held,
//       which added the fec_rx_mutex_ -> fec_encoder_mutex_ edge (the
//       delivery can send an ACK, and the ACK drains the transmit path into
//       fec_note_sent()).
//
// The codec-level checks below are behavioural; the session-level checks are
// source contracts, like the other mux contract tests: the vmux_net session
// cannot be instantiated in the standalone test suite, but "this function
// must not do X" can be asserted exactly.

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <ppp/app/mux/MuxFecCodec.h>

namespace mux = ppp::app::mux;

namespace {

void Require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::vector<std::uint8_t> MakeFrame(std::uint8_t seed, std::size_t length) {
    std::vector<std::uint8_t> frame(length);
    for (std::size_t i = 0; i < length; ++i) {
        frame[i] = static_cast<std::uint8_t>(seed + i * 31);
    }
    return frame;
}

// ---------------------------------------------------------------------------
// Codec level: the group bounds.
// ---------------------------------------------------------------------------

// The entry count of a group travels in one byte, so 255 is the protocol
// maximum and a bigger group cannot be encoded at all.
void CheckEncoderRefusesMoreThanTheProtocolMaximum() {
    mux::MuxFecEncoder encoder;
    encoder.Reset(0);
    const auto frame = MakeFrame(7, 32);
    for (int i = 0; i < 256; ++i) {
        encoder.Add(1, static_cast<std::uint32_t>(i + 1), frame.data(), (int)frame.size());
    }

    std::vector<std::uint8_t> wire(encoder.MaxPayloadSize());
    Require(encoder.Build(wire.data(), (int)wire.size()) == 0,
        "the encoder built a group of 256 entries; the entry count travels in one byte");

    // 255 entries are legal and have to survive the round trip.
    mux::MuxFecEncoder legal;
    legal.Reset(0);
    for (int i = 0; i < 255; ++i) {
        legal.Add(1, static_cast<std::uint32_t>(i + 1), frame.data(), (int)frame.size());
    }
    std::vector<std::uint8_t> legal_wire(legal.MaxPayloadSize());
    const int legal_len = legal.Build(legal_wire.data(), (int)legal_wire.size());
    Require(legal_len > 0, "the encoder refused a group of 255 entries");

    mux::MuxFecFrameView view;
    Require(mux::ParseMuxFecFrame(legal_wire.data(), legal_len, 255, view),
        "the receiver refused a group of 255 entries");
    Require(view.entries.size() == 255, "the group of 255 entries lost entries");
}

// The receive side used to cap a group at K * 4 entries. A group the peer
// built legally (more than 4K entries) was counted as malformed and dropped,
// so the parity never reached the recovery.
void CheckReceiverAcceptsTheProtocolMaximum() {
    mux::MuxFecEncoder encoder;
    encoder.Reset(0);
    const auto frame = MakeFrame(11, 48);
    for (int i = 0; i < 64; ++i) {
        encoder.Add(9, static_cast<std::uint32_t>(i + 1), frame.data(), (int)frame.size());
    }

    std::vector<std::uint8_t> wire(encoder.MaxPayloadSize());
    const int len = encoder.Build(wire.data(), (int)wire.size());
    Require(len > 0, "the encoder refused a group of 64 entries");

    mux::MuxFecFrameView view;
    Require(mux::ParseMuxFecFrame(wire.data(), len, 255, view),
        "the receiver refused a legal group of 64 entries");

    // The old bound (K * 4 with K = 8) dropped exactly this group.
    Require(!mux::ParseMuxFecFrame(wire.data(), len, 32, view),
        "the old K * 4 bound still accepts a group of 64 entries");
}

// ---------------------------------------------------------------------------
// Codec level: the parity rebuild after a flow was released.
// ---------------------------------------------------------------------------

// The parity of a group covers EVERY entry of the group. When the flow of
// one entry is released, the parity has to be recomputed over the entries
// that are left -- otherwise the recovery of the remaining flows XORs a
// frame that is not part of the group any more and returns garbage.
void CheckRebuiltParityStillRecoversTheRemainingFlow() {
    const auto a1 = MakeFrame(3, 40);
    const auto a2 = MakeFrame(21, 55);
    const auto b1 = MakeFrame(44, 30);

    // The group as it was built: two frames of flow 1 and one frame of flow 2.
    mux::MuxFecEncoder encoder;
    encoder.Reset(0);
    encoder.Add(1, 1, a1.data(), (int)a1.size());
    encoder.Add(1, 2, a2.data(), (int)a2.size());
    encoder.Add(2, 1, b1.data(), (int)b1.size());

    std::vector<std::uint8_t> wire(encoder.MaxPayloadSize());
    const int len = encoder.Build(wire.data(), (int)wire.size());
    Require(len > 0, "the encoder refused the group");

    mux::MuxFecFrameView view;
    Require(mux::ParseMuxFecFrame(wire.data(), len, 255, view), "the group did not parse");
    Require(view.entries.size() == 3, "the group lost entries");

    // Flow 2 is released: its entry leaves the group and the parity is
    // rebuilt over the frames of flow 1.
    std::vector<mux::MuxFecFrameId> ids;
    std::vector<const std::uint8_t*> frames;
    std::vector<int> lengths;
    for (std::size_t i = 0; i < view.entries.size(); ++i) {
        if (view.entries[i].connection_id == 2) {
            continue;
        }
        ids.push_back(view.entries[i]);
        frames.push_back(i == 0 ? a1.data() : a2.data());
        lengths.push_back(i == 0 ? (int)a1.size() : (int)a2.size());
    }
    Require(ids.size() == 2, "the released flow's entry was not removed");

    std::vector<std::uint8_t> parity;
    Require(mux::MuxFecBuildParity(ids, frames, lengths, parity),
        "the parity of the remaining entries could not be rebuilt");

    mux::MuxFecFrameView rebuilt;
    rebuilt.entries = ids;
    rebuilt.parity = parity;

    // The first frame of flow 1 is lost: it must be recovered byte-exact
    // from the rebuilt parity.
    const std::uint8_t* present[2] = { nullptr, a2.data() };
    const int present_lengths[2] = { 0, (int)a2.size() };

    std::vector<std::uint8_t> out((std::size_t)rebuilt.parity.size());
    const int recovered = mux::MuxFecRecover(rebuilt, present, present_lengths, 0,
        out.data(), (int)out.size());
    Require(recovered == (int)a1.size(),
        "the rebuilt parity did not recover the missing frame of the remaining flow");
    Require(std::memcmp(out.data(), a1.data(), a1.size()) == 0,
        "the rebuilt parity recovered a wrong frame");

    // A parity that cannot be rebuilt (a frame of the group never arrived)
    // has to be refused instead of producing a wrong recovery.
    std::vector<const std::uint8_t*> missing_one(2, nullptr);
    std::vector<int> missing_lengths(2, 0);
    std::vector<std::uint8_t> refused;
    Require(!mux::MuxFecBuildParity(ids, missing_one, missing_lengths, refused),
        "a parity was rebuilt although a frame of the group never arrived");
}

// ---------------------------------------------------------------------------
// Codec level: the cache eviction policy.
// ---------------------------------------------------------------------------

// The parity of a group arrives AFTER the frames it covers. A frame that no
// parity has covered yet may still be needed by a parity that is on its way,
// so it must survive the cache eviction; a frame that a pending group holds
// is evictable (the group keeps its own copy of it).
void CheckEvictionProtectsTheFramesAPendingParityNeeds() {
    const uint64_t horizon = 140;

    Require(!mux::MuxFecFrameEvictable(false, 0, horizon),
        "a frame that no parity has covered yet is evictable although its parity may still arrive");
    Require(!mux::MuxFecFrameEvictable(false, horizon - 1, horizon),
        "a frame inside the parity window is evictable");
    Require(mux::MuxFecFrameEvictable(false, horizon, horizon),
        "a frame whose parity can no longer arrive is still protected");
    Require(mux::MuxFecFrameEvictable(true, 0, horizon),
        "a frame that a pending group holds is protected although the group keeps its own copy");
}

// ---------------------------------------------------------------------------
// Source contracts: the session-level behaviour.
// ---------------------------------------------------------------------------

std::string ReadSource(const std::string& relative_path) {
    const std::string path = std::string(OPENPPP2_SOURCE_ROOT) + "/" + relative_path;
    std::ifstream file(path);
    Require(file.good(), "cannot open source file: " + relative_path);
    std::ostringstream buffer;
    buffer << file.rdbuf();
    return buffer.str();
}

// Strips the comments so that a rule mentioned in a comment does not count
// as the rule itself.
std::string StripComments(const std::string& source) {
    std::string out;
    out.reserve(source.size());
    enum State { kCode, kLineComment, kBlockComment, kString } state = kCode;
    for (std::size_t i = 0; i < source.size(); ++i) {
        const char c = source[i];
        const char n = (i + 1 < source.size()) ? source[i + 1] : '\0';
        if (state == kCode) {
            if (c == '/' && n == '/') { state = kLineComment; ++i; continue; }
            if (c == '/' && n == '*') { state = kBlockComment; ++i; continue; }
            if (c == '"') { state = kString; out.push_back(c); continue; }
            out.push_back(c);
            continue;
        }
        if (state == kLineComment) {
            if (c == '\n') { state = kCode; out.push_back(c); }
            continue;
        }
        if (state == kBlockComment) {
            if (c == '*' && n == '/') { state = kCode; ++i; }
            continue;
        }
        if (c == '\\') { out.push_back(c); if (n) { out.push_back(n); ++i; } continue; }
        if (c == '"') { state = kCode; }
        out.push_back(c);
    }
    return out;
}

// The body of the member function whose definition starts with
// "<owner>::<name>(" in the given source.
std::string FunctionBody(const std::string& source, const std::string& qualified_name) {
    const std::size_t def = source.find(qualified_name + "(");
    if (def == std::string::npos) {
        throw std::runtime_error("definition not found: " + qualified_name);
    }
    const std::size_t brace = source.find('{', def);
    if (brace == std::string::npos) {
        throw std::runtime_error("no body for: " + qualified_name);
    }
    int depth = 0;
    for (std::size_t i = brace; i < source.size(); ++i) {
        if (source[i] == '{') {
            ++depth;
        }
        else if (source[i] == '}') {
            --depth;
            if (depth == 0) {
                return source.substr(brace, i - brace + 1);
            }
        }
    }
    throw std::runtime_error("unterminated body for: " + qualified_name);
}

// The offset just past the '}' that closes the block containing `pos`.
std::size_t EndOfEnclosingBlock(const std::string& body, std::size_t pos) {
    int depth = 0;
    for (std::size_t i = pos; i < body.size(); ++i) {
        if (body[i] == '{') {
            ++depth;
        }
        else if (body[i] == '}') {
            --depth;
            if (depth < 0) {
                return i + 1;
            }
        }
    }
    return body.size();
}

// Reads a "static constexpr int PPP_MUX_FEC_XXX = <value>;" constant.
long long ReadConstant(const std::string& source, const std::string& name) {
    const std::size_t at = source.find(name);
    if (at == std::string::npos) {
        throw std::runtime_error("constant not found: " + name);
    }
    const std::size_t eq = source.find('=', at);
    const std::size_t semi = source.find(';', eq);
    if (eq == std::string::npos || semi == std::string::npos) {
        throw std::runtime_error("constant has no value: " + name);
    }
    std::string value = source.substr(eq + 1, semi - eq - 1);
    const std::size_t comment = value.find("//");
    if (comment != std::string::npos) {
        value = value.substr(0, comment);
    }
    const std::size_t shift = value.find("<<");
    if (shift != std::string::npos) {
        const long long left = std::atoll(value.substr(0, shift).c_str());
        const long long right = std::atoll(value.substr(shift + 2).c_str());
        return left << right;
    }
    return std::atoll(value.c_str());
}

// The quota of the tracked send groups has to count the connections that
// have frames in flight. A group that holds no frame any more must not keep
// a slot of the table: PPP_MUX_FEC_MAX_GROUPS (64) is far below the number
// of connections a session may hold (PPP_MUX_FLOW_MAX_CONTEXTS), so a table
// that only grows switches the FEC off for every connection that comes
// after the 64th one.
void CheckTheGroupQuotaCountsTheLiveGroupsOnly() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));

    const std::string seal = FunctionBody(source, "vmux_net::fec_seal_tx_group");
    Require(seal.find("fec_tx_groups_.erase(") != std::string::npos,
        "a sealed group keeps its slot in the group table: the quota is then spent by the "
        "connections that merely passed through, and the FEC is off for the rest of the session");

    const std::string note_sent = FunctionBody(source, "vmux_net::fec_note_sent");
    Require(note_sent.find("fec_tx_groups_.erase(") != std::string::npos,
        "the quota of the tracked groups never reclaims the empty groups: the 65th connection of "
        "a session gets no FEC at all");
    Require(note_sent.find("fec_encoder_.count() == 0") != std::string::npos,
        "the quota of the tracked groups is not checked against the groups that hold frames");
}

// The queue of the sealed parity payloads has to hold every parity of one
// tick: the groups of all the tracked connections can be sealed within the
// same tick, and a parity that is dropped there costs its whole group the
// single-loss recovery.
void CheckPendingQueueHoldsEveryGroupOfATick() {
    const std::string stdafx = ReadSource("ppp/stdafx.h");
    const long long max_groups = ReadConstant(stdafx, "PPP_MUX_FEC_MAX_GROUPS");
    const long long max_pending = ReadConstant(stdafx, "PPP_MUX_FEC_MAX_PENDING");
    Require(max_pending >= max_groups,
        "the queue of the sealed parity payloads is smaller than the number of the tracked "
        "groups: the groups that are sealed within the same tick drop each other's parity");
    Require(ReadConstant(stdafx, "PPP_MUX_FEC_PENDING_BYTES") > 0,
        "the queue of the sealed parity payloads has no byte budget");

    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::string seal = FunctionBody(source, "vmux_net::fec_seal_tx_group");
    Require(seal.find("PPP_MUX_FEC_PENDING_BYTES") != std::string::npos,
        "the queue of the sealed parity payloads is not bounded by its byte budget");
    const std::string flush = FunctionBody(source, "vmux_net::fec_flush_group");
    Require(flush.find("fec_pending_payloads_") != std::string::npos,
        "the maintenance tick does not drain the queue of the sealed parity payloads");
}

// A group of a single frame must not be sealed: its parity would be a
// verbatim copy of that frame (100% bandwidth overhead for a group that
// protects nothing the retransmission does not already cover).
void CheckSingleFrameGroupsAreNotSealed() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::string body = FunctionBody(source, "vmux_net::fec_seal_tx_group");

    Require(body.find("PPP_MUX_FEC_MIN_GROUP") != std::string::npos,
        "fec_seal_tx_group() seals a group of a single frame: the parity would be a verbatim "
        "copy of the frame (100% bandwidth overhead)");
}

// The group size of the receive side is bounded by the protocol, not by the
// local K: the peer may use a different group size.
void CheckReceiverUsesTheProtocolBound() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::string body = FunctionBody(source, "vmux_net::packet_input_fec");

    Require(body.find("PPP_MUX_FEC_MAX_GROUP") != std::string::npos,
        "packet_input_fec() does not bound the group size by the protocol maximum");
    Require(body.find("fec_group_k_ * 4") == std::string::npos,
        "packet_input_fec() still derives the group bound from the local K: a group the peer "
        "built legally is counted as malformed and dropped");
}

// The sender seals a group when it reaches K frames: a group that keeps
// growing cannot be encoded (the entry count travels in one byte) and used
// to wedge the encoder for ever.
void CheckSenderSealsTheGroupAtK() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));

    const std::string note_sent = FunctionBody(source, "vmux_net::fec_note_sent");
    Require(note_sent.find("fec_seal_tx_group(") != std::string::npos,
        "fec_note_sent() never seals a full group: the group size is decided by the tick "
        "window instead of K, and a group of more than 255 entries can never be encoded");
    Require(note_sent.find("fec_group_k_") != std::string::npos,
        "fec_note_sent() does not compare the group size against K");

    const std::string seal = FunctionBody(source, "vmux_net::fec_seal_tx_group");
    Require(seal.find("fec_encoder_.Reset(") != std::string::npos,
        "fec_seal_tx_group() does not reset the encoder");
    Require(seal.find("mux.fec.encode.failed") != std::string::npos,
        "fec_seal_tx_group() does not count a group that cannot be encoded: the encoder used "
        "to stay stuck with it for ever");
}

// A parity that cannot be sent has to be counted: the coverage is lost and
// the frames fall back to the ACK-driven retransmission.
void CheckSendFailureIsCounted() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::string body = FunctionBody(source, "vmux_net::fec_flush_group");

    Require(body.find("mux.fec.send.failed") != std::string::npos,
        "fec_flush_group() does not count a parity that could not be sent");
    Require(body.find("mux.fec.send") != std::string::npos,
        "fec_flush_group() does not count the parities it sent");
}

// The recovered frames have to leave the receive lock before they are
// delivered: the delivery re-enters the receive path and can send an ACK,
// which drains the transmit path into fec_note_sent() and takes the encoder
// lock.
void CheckDeliveryRunsOutsideTheReceiveLock() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));

    const char* const callers[] = {
        "vmux_net::fec_note_received",
        "vmux_net::packet_input_fec",
    };
    for (const char* caller : callers) {
        const std::string body = FunctionBody(source, caller);
        const std::size_t lock = body.find("fec_rx_mutex_");
        const std::size_t deliver = body.find("deliver_recovered_frames(");
        Require(lock != std::string::npos, std::string(caller).append(" never takes fec_rx_mutex_").c_str());
        Require(deliver != std::string::npos, std::string(caller).append(" never delivers the recovered frames").c_str());
        Require(deliver > EndOfEnclosingBlock(body, lock),
            std::string(caller).append(
                " delivers the recovered frames while fec_rx_mutex_ is held: the delivery can "
                "send an ACK, and the ACK drains the transmit path into fec_note_sent(), which "
                "takes fec_encoder_mutex_ (the fec_rx_mutex_ -> fec_encoder_mutex_ edge)").c_str());
    }
}

// Releasing a flow must not skip the receive-side FEC cleanup, and it must
// not destroy the groups of the OTHER flows.
void CheckReleaseKeepsTheOtherFlowsGroups() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::string body = FunctionBody(source, "vmux_net::release_flow_reliability_state");

    Require(body.find("!fec_on_ || keep_frames") == std::string::npos,
        "release_flow_reliability_state() still skips the FEC cleanup when keep_frames is set: "
        "keep_frames protects the retransmit buffer, not the FEC receive state, and "
        "release_connection() sets it");
    Require(body.find("fec_rebuild_group_parity(") != std::string::npos,
        "release_flow_reliability_state() does not rebuild the parity of the groups it touched: "
        "the old parity covered the released flow's entries");
    Require(body.find("group.view.entries.erase(") != std::string::npos,
        "release_flow_reliability_state() does not remove the released flow's entries from the "
        "groups: erasing the whole group dropped the parity of the other flows");
}

// A recovered frame that lost the race against the original frame has to be
// counted as stale: both the window refusal and the delivery of the original
// frame return true, so the counter stayed at zero.
void CheckStaleRecoveryIsCounted() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::string body = FunctionBody(source, "vmux_net::deliver_recovered_frames");

    Require(body.find("fec_frame_is_stale(") != std::string::npos,
        "deliver_recovered_frames() does not check the delivery frontier: a recovered frame that "
        "lost the race against the original frame was never counted");
    Require(body.find("mux.fec.recover_stale") != std::string::npos,
        "deliver_recovered_frames() does not count the stale recoveries");
}

// The parity arrives on a carrier: the recovered frames enter the reorder
// buffer of that carrier, so the carrier backpressure has to know about it.
void CheckFecDispatchCarriesTheLinklayer() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::string body = FunctionBody(source, "vmux_net::packet_input");

    Require(body.find("packet_input_fec(linklayer") != std::string::npos,
        "the cmd_fec dispatch does not carry the linklayer the parity arrived on");
    Require(body.find("packet_input_fec(NULLPTR") == std::string::npos,
        "the cmd_fec dispatch still passes an empty linklayer");
}

// The configuration must not accept a group size the protocol cannot carry.
void CheckConfigurationClampsTheGroupSize() {
    const std::string source = StripComments(ReadSource("ppp/configurations/AppConfiguration.cpp"));

    Require(source.find("PPP_MUX_FEC_MAX_GROUP") != std::string::npos,
        "the configuration does not clamp mux.fec.group: a group of more than 255 entries can "
        "never be encoded");
}

} // namespace

int main() {
    struct Check {
        const char* label;
        void (*run)();
    };

    const Check checks[] = {
        { "codec: the encoder refuses more than the protocol maximum", CheckEncoderRefusesMoreThanTheProtocolMaximum },
        { "codec: the receiver accepts the protocol maximum", CheckReceiverAcceptsTheProtocolMaximum },
        { "codec: the rebuilt parity still recovers the remaining flow", CheckRebuiltParityStillRecoversTheRemainingFlow },
        { "codec: the eviction protects the frames a pending parity needs", CheckEvictionProtectsTheFramesAPendingParityNeeds },
        { "session: the receiver bounds the group by the protocol", CheckReceiverUsesTheProtocolBound },
        { "session: the sender seals the group at K", CheckSenderSealsTheGroupAtK },
        { "session: a single-frame group is not sealed", CheckSingleFrameGroupsAreNotSealed },
        { "session: a parity that cannot be sent is counted", CheckSendFailureIsCounted },
        { "session: the delivery runs outside the receive lock", CheckDeliveryRunsOutsideTheReceiveLock },
        { "session: releasing a flow keeps the groups of the other flows", CheckReleaseKeepsTheOtherFlowsGroups },
        { "session: a stale recovery is counted", CheckStaleRecoveryIsCounted },
        { "session: the cmd_fec dispatch carries the linklayer", CheckFecDispatchCarriesTheLinklayer },
        { "configuration: mux.fec.group is clamped", CheckConfigurationClampsTheGroupSize },
        { "session: the group quota counts the live groups only", CheckTheGroupQuotaCountsTheLiveGroupsOnly },
        { "session: the pending queue holds every group of a tick", CheckPendingQueueHoldsEveryGroupOfATick },
    };

    int failed = 0;
    for (const Check& check : checks) {
        try {
            check.run();
            std::cout << "  ok   " << check.label << std::endl;
        }
        catch (const std::exception& error) {
            ++failed;
            std::cerr << "  FAIL " << check.label << ": " << error.what() << std::endl;
        }
    }

    if (failed > 0) {
        std::cerr << "vmux_fec_group_bounds_test failed: " << failed << " of "
            << (sizeof(checks) / sizeof(checks[0])) << " checks" << std::endl;
        return 1;
    }

    std::cout << "vmux_fec_group_bounds_test: all invariants hold" << std::endl;
    return 0;
}
