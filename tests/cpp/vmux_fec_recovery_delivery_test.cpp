// vmux_fec_recovery_delivery_test.cpp -- the FEC group traversal must not
// deliver the recovered frames itself.
//
// Production evidence (v2.2.5, NAS client, Linux ASan build):
//
//   ==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x50c0001afd40
//   READ of size 8 thread T14
//       #0 std::list<vmux::vmux_net::fec_rx_group, ...>::erase(...)
//       #1 vmux::vmux_net::fec_try_recover_groups(...) vmux_net.cpp:3478
//       #2 vmux::vmux_net::packet_input_fec(...)         vmux_net.cpp:3529
//
//   freed by thread T14 here:
//       #6 std::list<fec_rx_group>::erase(...)
//       #7 vmux::vmux_net::release_flow_reliability_state(...) vmux_net.cpp:3279
//       #8 vmux::vmux_net::maybe_release_flow(...)            vmux_net.cpp:1875
//       #9 vmux::vmux_net::packet_input_flow(...)             vmux_net.cpp:2208
//      #10 vmux::vmux_net::fec_try_recover_groups(...)        vmux_net.cpp:3458
//
// The same thread, so this is not a data race: it is a re-entrancy bug. The
// traversal was holding an iterator into fec_groups_ when it delivered a
// recovered frame; the delivery re-entered packet_input -> packet_input_fec
// -> fec_try_recover_groups -> packet_input_flow -> maybe_release_flow ->
// release_flow_reliability_state, which erased the very group the outer
// traversal was pointing at. The outer loop then called erase() on the
// dangling iterator.
//
// The fix: fec_try_recover_groups only collects the recovered frames, and the
// caller delivers them after the traversal has finished.
//
// The check is a source contract: the rule is "a traversal of the FEC group
// list must not deliver anything", which can be asserted exactly.

#include <ppp/stdafx.h>

#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

namespace {

void Require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::string ReadSource(const std::string& relative_path) {
    const std::string path = std::string(OPENPPP2_SOURCE_ROOT) + "/" + relative_path;
    std::ifstream file(path);
    if (!file.good()) {
        throw std::runtime_error("cannot open source file: " + relative_path);
    }
    std::ostringstream buffer;
    buffer << file.rdbuf();
    return buffer.str();
}

// Strips the comments so that a delivery mentioned in a comment does not
// count as a delivery.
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

// Returns the body of the member function whose definition starts with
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

// The FEC group traversal must not deliver: delivering re-enters the
// traversal and can erase the group the traversal points at.
void CheckTraversalDoesNotDeliver() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::string body = FunctionBody(source, "vmux_net::fec_try_recover_groups");

    if (body.find("packet_input_flow(") != std::string::npos) {
        throw std::runtime_error(
            "vmux_net::fec_try_recover_groups delivers inside the FEC group "
            "traversal; the delivery re-enters this path and can erase the "
            "group the traversal is holding an iterator for");
    }
    if (body.find("packet_input_unorder(") != std::string::npos) {
        throw std::runtime_error(
            "vmux_net::fec_try_recover_groups delivers inside the FEC group "
            "traversal; the delivery re-enters this path and can erase the "
            "group the traversal is holding an iterator for");
    }
    if (body.find("fec_groups_.erase(") == std::string::npos) {
        throw std::runtime_error(
            "vmux_net::fec_try_recover_groups no longer erases the FEC group "
            "list; the audit is looking at the wrong code");
    }
}

// The delivery has to exist and be used by both callers of the traversal.
void CheckDeliveryIsSeparateAndUsed() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));

    const std::string delivery = FunctionBody(source, "vmux_net::deliver_recovered_frames");
    if (delivery.find("packet_input_flow(") == std::string::npos ||
        delivery.find("packet_input_unorder(") == std::string::npos) {
        throw std::runtime_error(
            "vmux_net::deliver_recovered_frames does not deliver the recovered "
            "frames");
    }

    const char* const callers[] = {
        "vmux_net::fec_note_received",
        "vmux_net::packet_input_fec",
    };
    for (const char* caller : callers) {
        const std::string body = FunctionBody(source, caller);
        if (body.find("fec_try_recover_groups(") == std::string::npos) {
            throw std::runtime_error(std::string(caller) + " no longer runs the FEC recovery");
        }
        if (body.find("deliver_recovered_frames(") == std::string::npos) {
            throw std::runtime_error(std::string(caller) +
                " does not deliver the recovered frames; the delivery must run "
                "after the FEC group traversal has finished");
        }
        if (body.find("deliver_recovered_frames(") < body.find("fec_try_recover_groups(")) {
            throw std::runtime_error(std::string(caller) +
                " delivers the recovered frames before running the FEC group "
                "traversal");
        }
    }
}

// The release path erases the FEC group list; it must not run while a
// traversal of that list is in flight.
void CheckReleasePathErasesUnderTheLock() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::string body = FunctionBody(source, "vmux_net::release_flow_reliability_state");
    const std::size_t lock = body.find("fec_rx_mutex_");
    const std::size_t erase = body.find("fec_groups_.erase(");
    if (lock == std::string::npos || erase == std::string::npos) {
        throw std::runtime_error(
            "vmux_net::release_flow_reliability_state no longer erases the FEC "
            "group list under fec_rx_mutex_");
    }
    if (lock > erase) {
        throw std::runtime_error(
            "vmux_net::release_flow_reliability_state erases the FEC group list "
            "before taking fec_rx_mutex_");
    }
}

} // namespace

int main() {
    try {
        CheckTraversalDoesNotDeliver();
        CheckDeliveryIsSeparateAndUsed();
        CheckReleasePathErasesUnderTheLock();
        std::cout << "vmux FEC recovery delivery checks passed" << std::endl;
        return 0;
    }
    catch (const std::exception& error) {
        std::cerr << "vmux_fec_recovery_delivery_test failed: " << error.what() << std::endl;
        return 1;
    }
}
