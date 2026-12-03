// vmux_fec_state_lock_test.cpp -- every access to the shared FEC receive
// state must hold the FEC receive mutex.
//
// Field evidence (v2.2.3 / v2.2.4 in production): the server died inside
// the FEC frame cache's own hash-table lookup:
//
//   #0  std::_Hashtable<..., vmux::vmux_net::fec_cached_frame, ...>::find()
//   #1  vmux::vmux_net::fec_note_received(...)
//
// and, in the same session, inside the path that releases a failed flow's
// frames:
//
//   #0  vmux::vmux_net::fail_exhausted_frames(...)
//   #1  vmux::vmux_net::reliability_tick()
//
// The session strand (reliability_tick -> fail_flow ->
// release_flow_reliability_state) walked and erased the FEC frame cache and
// the FEC group table WITHOUT fec_rx_mutex_, while a carrier strand mutated
// the very same containers under it. Two domains mutating one hash table
// concurrently corrupts it, and the next lookup faults.
//
// The check is a source contract rather than a timing test: a data race
// cannot be provoked reliably in a unit test, but "this function touches the
// shared FEC state, so it must hold the lock" can be asserted exactly.

#include <ppp/stdafx.h>

#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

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

// The containers that the carrier strands and the session strand share.
const char* const kSharedContainers[] = {
    "fec_frame_cache_",
    "fec_frame_cache_order_",
    "fec_frame_cache_bytes_",
    "fec_groups_",
};

// Functions that hold the lock themselves. A helper called from a locked
// caller inherits the lock, so it is listed here as well.
const char* const kLockedByCaller[] = {
    "fec_try_recover_groups",   // called from fec_note_received and packet_input_fec
};

struct FunctionBlock {
    std::string name;
    std::size_t begin;
    std::size_t end;
};

// Comments must not count: a lock mentioned in a comment is not a lock.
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
        // kString
        if (c == '\\') { out.push_back(c); if (n) { out.push_back(n); ++i; } continue; }
        if (c == '"') { state = kCode; }
        out.push_back(c);
    }
    return out;
}

std::vector<FunctionBlock> SplitFunctions(const std::string& source) {
    std::vector<FunctionBlock> blocks;
    std::size_t cursor = 0;
    while (cursor < source.size()) {
        const std::size_t open = source.find("vmux_net::", cursor);
        if (open == std::string::npos) {
            break;
        }
        const std::size_t paren = source.find('(', open);
        if (paren == std::string::npos) {
            break;
        }
        // The name sits between "vmux_net::" and the opening parenthesis.
        const std::size_t name_begin = open + 9;
        std::string name = source.substr(name_begin, paren - name_begin);
        // The signature may carry a leading "::" (out-of-namespace definition).
        while (!name.empty() && name.front() == ':') {
            name.erase(name.begin());
        }
        const std::size_t brace = source.find('{', paren);
        if (brace == std::string::npos) {
            break;
        }
        int depth = 0;
        std::size_t i = brace;
        for (; i < source.size(); ++i) {
            if (source[i] == '{') {
                ++depth;
            }
            else if (source[i] == '}') {
                --depth;
                if (depth == 0) {
                    ++i;
                    break;
                }
            }
        }
        blocks.push_back(FunctionBlock{ name, brace, i });
        cursor = i;
    }
    return blocks;
}

bool TouchesSharedState(const std::string& body) {
    for (const char* container : kSharedContainers) {
        if (body.find(container) != std::string::npos) {
            return true;
        }
    }
    return false;
}

// A real lock statement on the FEC mutex, not a mention of it in a comment
// and not some other lock in the same function.
bool TakesFecLock(const std::string& body) {
    std::size_t at = 0;
    while ((at = body.find("lock_guard", at)) != std::string::npos) {
        const std::size_t mutex = body.find("fec_rx_mutex_", at);
        if (mutex != std::string::npos && mutex - at < 160) {
            return true;
        }
        at += 10;
    }
    return false;
}

bool IsLockedByCaller(const std::string& name) {
    for (const char* helper : kLockedByCaller) {
        if (name == helper) {
            return true;
        }
    }
    return false;
}

void CheckFecStateIsLocked() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::vector<FunctionBlock> blocks = SplitFunctions(source);
    Require(!blocks.empty(), "no vmux_net function was parsed");

    std::size_t checked = 0;
    for (const FunctionBlock& block : blocks) {
        const std::string body = source.substr(block.begin, block.end - block.begin);
        if (!TouchesSharedState(body)) {
            continue;
        }
        ++checked;
        if (TakesFecLock(body) || IsLockedByCaller(block.name)) {
            continue;
        }
        throw std::runtime_error(
            "vmux_net::" + block.name +
            " touches the shared FEC receive state without holding fec_rx_mutex_");
    }
    Require(checked >= 3,
            "the FEC state audit found fewer access sites than expected; the parser likely broke");
}

// The release path is the one the production crash went through: it must lock
// before it walks the cache.
void CheckReleasePathLocksBeforeWalking() {
    const std::string source = StripComments(ReadSource("ppp/app/mux/vmux_net.cpp"));
    const std::size_t fn = source.find("vmux_net::release_flow_reliability_state");
    Require(fn != std::string::npos, "release_flow_reliability_state() is missing");
    const std::size_t body = source.find('{', fn);
    const std::size_t lock = source.find("lock_guard", body);
    const std::size_t cache = source.find("fec_frame_cache_order_", body);
    Require(lock != std::string::npos, "release_flow_reliability_state() never takes fec_rx_mutex_");
    Require(cache != std::string::npos, "release_flow_reliability_state() no longer walks the FEC cache");
    Require(lock < cache,
            "release_flow_reliability_state() walks the FEC cache before taking fec_rx_mutex_");
}

} // namespace

int main() {
    try {
        CheckFecStateIsLocked();
        CheckReleasePathLocksBeforeWalking();
        std::cout << "vmux FEC state lock checks passed" << std::endl;
        return 0;
    }
    catch (const std::exception& error) {
        std::cerr << "vmux_fec_state_lock_test failed: " << error.what() << std::endl;
        return 1;
    }
}
