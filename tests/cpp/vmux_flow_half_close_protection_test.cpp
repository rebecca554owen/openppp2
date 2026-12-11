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
// The policy is a pure function (MuxKeepFlowSendProtection), so it is
// unit-tested here; the wiring is a source contract, like the other mux
// contract tests.

#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

#include <ppp/app/mux/MuxFlowReleasePolicy.h>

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

// ---------------------------------------------------------------------------
// The policy: the send-side protection of a half-closed flow.
// ---------------------------------------------------------------------------

void CheckTheHalfCloseKeepsTheSendProtection() {
    // The peer closed its send direction, ours is still open: the response
    // frames need the retransmit buffer and the parity group.
    Require(mux::MuxKeepFlowSendProtection(mux::MuxFlowSendRelease{ true, false, false }),
        "the send-side protection does not survive the half close: the response frames of a "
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
// The wiring: the release path of the peer half close.
// ---------------------------------------------------------------------------

// maybe_release_flow() runs when the peer's FIN was delivered: its send
// direction is done, ours is not. The release must not drop the send-side
// protection.
void CheckTheHalfCloseReleaseKeepsTheProtection() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::string body = FunctionBody(source, "vmux_net::maybe_release_flow");

    Require(body.find("MuxKeepFlowSendProtection(") != std::string::npos,
        "maybe_release_flow() does not consult the send-protection policy: the half close "
        "dropped the retransmit buffer and the send-side FEC group of the flow");
    Require(body.find("release_flow_reliability_state(connection_id);") == std::string::npos,
        "maybe_release_flow() releases the flow with keep_frames=false: the response frames of "
        "a half-closed flow had neither a retransmit buffer nor a parity group");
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
        { "session: the half close release keeps the protection", CheckTheHalfCloseReleaseKeepsTheProtection },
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
