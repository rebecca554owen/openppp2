// vmux_flow_half_close_protection_test.cpp -- the send-side protection of
// a half-closed flow.
//
// The peer closes its send direction with a FIN. The FIN is delivered to the
// application, which may still have a whole response to write -- the mux
// socket is alive and its write side is open (vmux_skt::status_.fin_ is set
// when THIS side closes, not when the peer's FIN arrives).
//
// The release path of the peer half close (maybe_release_flow() ->
// release_flow_reliability_state()) dropped the send-side protection of the
// flow right there: rtx_.EraseCid() removed the frames of the flow from the
// retransmit buffer and fec_release_tx_group() removed its send-side FEC
// group. Every response frame sent afterwards had therefore neither a
// retransmit buffer nor a parity group, and the frames the peer never
// received were dropped silently instead of being retransmitted.
//
// The fix keeps the protection while one direction of the flow is still open.
//
// What is covered where:
//   - the DECISION (MuxKeepFlowSendProtection): runtime, the real production
//     function.
//   - the EFFECT on the production data structures (the retransmit buffer
//     and the FEC codec): runtime, the real production classes.
//   - the WIRING in vmux_net (which release path asks the policy, and what it
//     hands to release_flow_reliability_state()): a source contract, like the
//     other mux contract tests. The vmux_net session cannot be instantiated
//     in this standalone test suite, so the wiring itself cannot be a
//     runtime case here -- that limit is the reason the source contract
//     below is written strictly (the policy result has to be visible in the
//     call, not merely implied).

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <ppp/app/mux/MuxFecCodec.h>
#include <ppp/app/mux/MuxFlowReleasePolicy.h>
#include <ppp/app/mux/MuxRetransmitBuffer.h>

namespace mux = ppp::app::mux;

namespace {

void Require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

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

// The block of the "if (...) { ... }" statement that starts at `pos`.
std::string BlockAt(const std::string& body, std::size_t pos) {
    const std::size_t brace = body.find('{', pos);
    if (brace == std::string::npos) {
        return std::string();
    }
    int depth = 0;
    for (std::size_t i = brace; i < body.size(); ++i) {
        if (body[i] == '{') {
            ++depth;
        }
        else if (body[i] == '}') {
            --depth;
            if (depth == 0) {
                return body.substr(brace, i - brace + 1);
            }
        }
    }
    return std::string();
}

// The argument list of the first call of `name(` in the given text.
std::string CallArguments(const std::string& text, const std::string& name) {
    const std::size_t at = text.find(name + "(");
    if (at == std::string::npos) {
        return std::string();
    }
    std::size_t open = at + name.size();
    int depth = 0;
    for (std::size_t i = open; i < text.size(); ++i) {
        if (text[i] == '(') {
            ++depth;
        }
        else if (text[i] == ')') {
            --depth;
            if (depth == 0) {
                return text.substr(open + 1, i - open - 1);
            }
        }
    }
    return std::string();
}

// The initializers of the first aggregate of `type` in the given text.
std::vector<std::string> AggregateFields(const std::string& text, const std::string& type) {
    std::vector<std::string> fields;
    const std::size_t at = text.find(type);
    if (at == std::string::npos) {
        return fields;
    }
    const std::size_t open = text.find('{', at);
    if (open == std::string::npos) {
        return fields;
    }
    int depth = 0;
    std::size_t close = std::string::npos;
    for (std::size_t i = open; i < text.size(); ++i) {
        if (text[i] == '{') {
            ++depth;
        }
        else if (text[i] == '}') {
            --depth;
            if (depth == 0) { close = i; break; }
        }
    }
    if (close == std::string::npos) {
        return fields;
    }
    const std::string inner = text.substr(open + 1, close - open - 1);
    int level = 0;
    std::string field;
    for (const char c : inner) {
        if (c == '(' || c == '{' || c == '[') { ++level; }
        if (c == ')' || c == '}' || c == ']') { --level; }
        if (c == ',' && level == 0) {
            fields.push_back(field);
            field.clear();
            continue;
        }
        field.push_back(c);
    }
    fields.push_back(field);
    for (std::string& field : fields) {
        const std::size_t begin = field.find_first_not_of(" \t\r\n");
        const std::size_t end = field.find_last_not_of(" \t\r\n");
        field = (begin == std::string::npos) ? std::string() : field.substr(begin, end - begin + 1);
    }
    return fields;
}

// ---------------------------------------------------------------------------
// The decision: the policy that decides whether the protection survives.
// ---------------------------------------------------------------------------

void CheckTheHalfCloseKeepsTheSendProtection() {
    // The peer closed its send direction, ours is still open: the response
    // frames need the retransmit buffer and the parity group.
    Require(mux::MuxKeepFlowSendProtection(mux::MuxFlowSendRelease{ true, false, false }),
        "the send-side protection does not survive the half close: the response frames of "
        "half-closed flow had neither a retransmit buffer nor a parity group");

    // Both directions are done: the flow is gone, the protection goes with it.
    Require(!mux::MuxKeepFlowSendProtection(mux::MuxFlowSendRelease{ true, true, false }),
        "the send-side protection survives a flow that is closed in both directions");

    // A failed flow is dead: its frames are gone.
    Require(!mux::MuxKeepFlowSendProtection(mux::MuxFlowSendRelease{ false, false, true }),
        "the send-side protection survives a failed flow");

    // Our side closed: the frames that are still in flight keep their
    // retransmit buffer (they may still be lost in transit).
    Require(mux::MuxKeepFlowSendProtection(mux::MuxFlowSendRelease{ false, true, false }),
        "the send-side protection does not survive the local close: the frames that are still "
        "in flight would never be retransmitted");
}

// ---------------------------------------------------------------------------
// The effect on the retransmit buffer: the frames of a half-closed flow
// stay retransmittable, the frames of a failed flow go away.
// ---------------------------------------------------------------------------

void CheckTheHalfCloseKeepsTheRetransmittedFrames() {
    mux::MuxRetransmitBuffer rtx;
    const auto frame = std::make_shared<std::uint8_t>(0xAB);
    Require(rtx.Track(7, 1, frame, 64, 1000, 1 << 20), "the frame of the flow was not tracked");
    Require(rtx.Track(7, 2, frame, 64, 1010, 1 << 20), "the frame of the flow was not tracked");

    // The release of a half-closed flow: the policy decides.
    const mux::MuxFlowSendRelease half{ true, false, false };
    const bool keep = mux::MuxKeepFlowSendProtection(half);
    Require(keep,
        "the send-side protection does not survive the half close: the response frames of "
        "a half-closed flow had neither a retransmit buffer nor a parity group");

    // The production release erases the frames of the flow only when the
    // policy says so (release_flow_reliability_state(): rtx_.EraseCid() under
    // !keep_frames). Apply that effect to the production buffer.
    if (!keep) {
        rtx.EraseCid(7);
    }

    const std::uint64_t key = mux::MuxRetransmitBuffer::Key(7, 1);
    Require(rtx.Contains(key),
        "the frames of the half-closed flow are gone from the retransmit buffer: the response "
        "frames the peer never received are dropped instead of being retransmitted");
    Require(rtx.CidBytes(7) == 128,
        "the retransmit window of the half-closed flow lost its bytes: the send window of the "
        "flow is released while the flow may still send");

    // And the frames are still retransmittable: the snapshot returns them.
    mux::MuxRtxSnapshot snapshot;
    Require(rtx.Snapshot(key, snapshot),
        "the frame of the half-closed flow cannot be read back for a retransmission");
    Require(snapshot.length == 64,
        "the frame of the half-closed flow was truncated on the way to the retransmit buffer");

    // The peer acknowledges them: the entry goes away with the ACK.
    std::vector<mux::MuxAckRange> ranges = { { 1, 2 } };
    std::vector<std::uint64_t> fast;
    rtx.Ack(7, 2, ranges, 1100, 3, 0, fast);
    Require(!rtx.Contains(key),
        "the acknowledged frame of the half-closed flow stays in the retransmit buffer for "
        "ever: the send window of the session is held hostage");
    Require(rtx.CidBytes(7) == 0,
        "the acknowledged frames of the half-closed flow still hold their retransmit bytes");
}

void CheckTheFailedFlowDropsTheRetransmittedFrames() {
    mux::MuxRetransmitBuffer rtx;
    const auto frame = std::make_shared<std::uint8_t>(0xCD);
    Require(rtx.Track(9, 1, frame, 64, 1000, 1 << 20), "the frame of the flow was not tracked");

    // A failed flow: its frames are gone and can never be retransmitted.
    const mux::MuxFlowSendRelease dead{ false, false, true };
    const bool keep = mux::MuxKeepFlowSendProtection(dead);
    Require(!keep, "the send-side protection survives a failed flow");
    if (!keep) {
        rtx.EraseCid(9);
    }

    Require(!rtx.Contains(mux::MuxRetransmitBuffer::Key(9, 1)),
        "the frames of the failed flow stay in the retransmit buffer: a dead flow keeps "
        "burning the retransmit budget of the session");
    Require(rtx.CidBytes(9) == 0,
        "the failed flow keeps its retransmit bytes: the send window of the session is "
        "held hostage by a dead flow");
}

// ---------------------------------------------------------------------------
// The effect on the FEC codec: the group of a half-closed flow still covers
// its frames, so the peer can recover a lost one.
// ---------------------------------------------------------------------------

void CheckTheHalfCloseKeepsTheParityCoveringTheFlow() {
    const std::size_t length = 48;
    std::vector<std::uint8_t> first(length);
    std::vector<std::uint8_t> second(length);
    for (std::size_t i = 0; i < length; ++i) {
        first[i] = static_cast<std::uint8_t>(i * 7 + 1);
        second[i] = static_cast<std::uint8_t>(i * 11 + 3);
    }

    // The send-side group of the flow: one group per connection.
    mux::MuxFecEncoder encoder;
    encoder.Reset(0);
    encoder.Add(7, 1, first.data(), (int)first.size());
    encoder.Add(7, 2, second.data(), (int)second.size());

    // The half close keeps the protection, so the group of the flow stays.
    Require(mux::MuxKeepFlowSendProtection(mux::MuxFlowSendRelease{ true, false, false }),
        "the send-side protection does not survive the half close: the parity group of the "
        "flow is gone before the response is sent");

    std::vector<std::uint8_t> wire(encoder.MaxPayloadSize());
    const int built = encoder.Build(wire.data(), (int)wire.size());
    Require(built > 0, "the send-side group of the flow cannot be encoded any more");

    mux::MuxFecFrameView view;
    Require(mux::ParseMuxFecFrame(wire.data(), built, 255, view),
        "the parity of the flow is not parsable");
    Require(view.entries.size() == 2,
        "the parity of the flow does not cover the two frames of the flow");

    // The first frame is lost: the parity recovers it byte for byte.
    const std::uint8_t* present[2] = { nullptr, second.data() };
    const int present_lengths[2] = { 0, (int)second.size() };
    std::vector<std::uint8_t> recovered(view.parity.size());
    const int recovered_length = mux::MuxFecRecover(view, present, present_lengths, 0,
        recovered.data(), (int)recovered.size());
    Require(recovered_length == (int)first.size(),
        "the parity of the half-closed flow does not recover a lost frame of the flow: the "
        "single-loss recovery of the response is gone");
    Require(std::memcmp(recovered.data(), first.data(), first.size()) == 0,
        "the parity of the half-closed flow recovers a wrong frame");
}

// ---------------------------------------------------------------------------
// The wiring: the release paths ask the policy, and the policy result is
// what reaches release_flow_reliability_state().
// ---------------------------------------------------------------------------

// maybe_release_flow() runs when the peer's FIN was delivered: its send
// direction is done, ours is not. The release must not drop the send-side
// protection.
//
// The assertion is on the ARGUMENTS of the call, not on the presence of a
// particular spelling: a release that hands the policy result over keeps the
// protection, and every other shape (a literal false, a bare call that
// falls back to the default argument) drops it.
void CheckTheHalfCloseReleaseKeepsTheProtection() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::string body = FunctionBody(source, "vmux_net::maybe_release_flow");

    Require(body.find("MuxKeepFlowSendProtection(") != std::string::npos,
        "maybe_release_flow() does not consult the send-protection policy: the half close "
        "dropped the retransmit buffer and the send-side FEC group of the flow");

    const std::string arguments = CallArguments(body, "release_flow_reliability_state");
    Require(!arguments.empty(),
        "maybe_release_flow() does not release the reliability state of the flow");
    Require(arguments.find("MuxKeepFlowSendProtection(") != std::string::npos,
        "maybe_release_flow() releases the flow without the policy result: the response frames "
        "of a half-closed flow had neither a retransmit buffer nor a parity group");

    // The state it asks about: the peer closed its direction, ours is open.
    const std::vector<std::string> fields = AggregateFields(body, "MuxFlowSendRelease");
    Require(fields.size() == 3,
        "maybe_release_flow() does not build a send-protection state for the policy");
    Require(fields[0] == "true",
        "maybe_release_flow() does not report the peer half close to the policy");
    Require(fields[1] == "false" && fields[2] == "false",
        "maybe_release_flow() reports a closed or failed flow to the policy: the release path "
        "of the peer half close is not the half close any more");
}

// fail_flow() releases a DEAD flow: its frames are gone and can never be
// retransmitted, so the protection goes with them. The policy has to say so
// -- a release that keeps the protection would hold the retransmit budget of
// the session for a flow that will never answer again.
void CheckTheFailedFlowReleasesTheProtection() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::string body = FunctionBody(source, "vmux_net::fail_flow");

    Require(body.find("MuxKeepFlowSendProtection(") != std::string::npos,
        "fail_flow() does not consult the send-protection policy: the release of a dead flow "
        "and the release of a half-closed flow cannot be told apart");

    const std::string arguments = CallArguments(body, "release_flow_reliability_state");
    Require(!arguments.empty(),
        "fail_flow() does not release the reliability state of the flow");
    Require(arguments.find("MuxKeepFlowSendProtection(") != std::string::npos,
        "fail_flow() releases the flow without the policy result: the frames of a dead flow "
        "keep the retransmit budget of the session");

    const std::vector<std::string> fields = AggregateFields(body, "MuxFlowSendRelease");
    Require(fields.size() == 3,
        "fail_flow() does not build a send-protection state for the policy");
    Require(fields[2] == "true",
        "fail_flow() does not report the failure to the policy: the protection of a dead flow "
        "is kept and the session keeps burning its retransmit budget");
}

// release_flow_reliability_state() drops the send-side FEC group only when
// the flow is dead. The receive-side cleanup (the frame cache and the group
// list) has to run in every case, or a released flow leaks its FEC state.
void CheckTheSendSideGroupFollowsTheProtection() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::string body = FunctionBody(source, "vmux_net::release_flow_reliability_state");

    // The guard that protects the send-side FEC group: the one whose
    // block holds the release of the group.
    std::string block;
    for (std::size_t at = body.find("if (!keep_frames)");
         at != std::string::npos;
         at = body.find("if (!keep_frames)", at + 1)) {
        const std::string candidate = BlockAt(body, at);
        if (candidate.find("fec_release_tx_group(") != std::string::npos) {
            block = candidate;
            break;
        }
    }
    Require(!block.empty(),
        "release_flow_reliability_state() drops the send-side FEC group unconditionally: the "
        "group of a half-closed flow is gone before the response is sent");

    // The receive-side cleanup must stay OUTSIDE that guard.
    Require(block.find("fec_frame_cache_order_") == std::string::npos,
        "the receive-side FEC cleanup is behind the keep_frames guard: a released flow would "
        "keep its cached frames and its pending groups for ever");
    Require(body.find("fec_frame_cache_order_") != std::string::npos,
        "release_flow_reliability_state() no longer cleans the receive-side FEC cache");
    Require(body.find("fec_groups_") != std::string::npos,
        "release_flow_reliability_state() no longer cleans the pending FEC groups");
}

} // namespace

int main() {
    struct Check {
        const char* label;
        void (*run)();
    };

    const Check checks[] = {
        { "policy: the half close keeps the send protection", CheckTheHalfCloseKeepsTheSendProtection },
        { "buffer: the half close keeps the retransmitted frames", CheckTheHalfCloseKeepsTheRetransmittedFrames },
        { "buffer: the failed flow drops the retransmitted frames", CheckTheFailedFlowDropsTheRetransmittedFrames },
        { "codec: the half close keeps the parity covering the flow", CheckTheHalfCloseKeepsTheParityCoveringTheFlow },
        { "session: the half close release keeps the protection", CheckTheHalfCloseReleaseKeepsTheProtection },
        { "session: the failed flow releases the protection", CheckTheFailedFlowReleasesTheProtection },
        { "session: the send-side group follows the protection", CheckTheSendSideGroupFollowsTheProtection },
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
        std::cerr << "vmux_flow_half_close_protection_test failed: " << failed << " of "
            << (sizeof(checks) / sizeof(checks[0])) << " checks" << std::endl;
        return 1;
    }

    std::cout << "vmux_flow_half_close_protection_test: all invariants hold" << std::endl;
    return 0;
}
