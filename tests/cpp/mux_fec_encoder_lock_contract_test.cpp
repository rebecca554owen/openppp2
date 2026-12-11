// mux_fec_encoder_lock_contract_test.cpp -- the FEC encoder lock must not
// span a call that re-enters it.
//
// Background (measured in production on 2026-11-28, v2.3.2 / v2.3.3):
//   The first FEC fix added a mutex around the send-side encoder because
//   fec_note_sent() runs on the carrier executor while fec_flush_group()
//   runs on the strand maintenance tick -- the encoder is NOT strand-affine,
//   contrary to the comment that used to claim it was.
//
//   The lock was then placed around the WHOLE of fec_flush_group(), and
//   fec_flush_group() ends with post_internal(). post_internal() drains the
//   transmit path synchronously:
//
//       post_internal -> process_tx_all_packets -> tx_send_on
//                     -> underlyin_sent -> fec_note_sent
//                     -> lock_guard(fec_encoder_mutex_)
//
//   Same thread, same non-recursive std::mutex -> self-deadlock. The session
//   stops draining: no parity is emitted, no frame leaves, and the process
//   hangs instead of crashing. The fix has to keep the lock around the
//   encoder snapshot only, and let post_internal() run with the lock released.
//
// This file is the SOURCE CONTRACT assertion (same approach as
// mux_flow_refusal_contract_test.cpp): the behavioural side of the FEC path
// lives in tests/cpp/vmux_qa001_fec_race_test.cpp, but that test simulates
// the receiver-side state machine and therefore never reaches the encoder
// lock. These assertions pin the lock discipline so a later refactor cannot
// quietly reintroduce the hang.
//
// ---------------------------------------------------------------------------
// What this file pins
// ---------------------------------------------------------------------------
//   (1) fec_flush_group() must not call post_internal() while
//       fec_encoder_mutex_ is held.
//   (2) fec_encoder_.Reset() must run inside the same critical section as
//       fec_encoder_.Build(): a frame added between them would be wiped
//       without ever having been covered by parity.
//   (3) Every fec_encoder_ access and every fec_flush_due_ assignment must
//       sit inside an fec_encoder_mutex_ critical section.
//   (4) The FEC recovery path must not tear the session down: a recovered
//       frame that loses the race against the original frame is harmless
//       (the original already carried the payload) and is only counted.

#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void Require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::string ReadSource(const std::string& relative_path) {
    const std::string path = std::string(OPENPPP2_SOURCE_ROOT) + "/" + relative_path;
    std::ifstream file(path);
    Require(file.good(), "cannot open source file for contract check");
    std::ostringstream buffer;
    buffer << file.rdbuf();
    return buffer.str();
}

// Strip the // line comments and the string/char literals so that a brace or
// a keyword inside them cannot confuse the structural analysis.
std::string StripCommentsAndLiterals(const std::string& text) {
    std::string out;
    out.reserve(text.size());
    size_t i = 0;
    while (i < text.size()) {
        const size_t eol = text.find('\n', i);
        const size_t end = (eol == std::string::npos) ? text.size() : eol;
        std::string line = text.substr(i, end - i);
        const size_t comment = line.find("//");
        if (comment != std::string::npos) {
            line = line.substr(0, comment);
        }
        out.append(line);
        out.push_back('\n');
        if (eol == std::string::npos) {
            break;
        }
        i = eol + 1;
    }

    // Remove the string and character literals of the comment-free text.
    std::string stripped;
    stripped.reserve(out.size());
    bool in_literal = false;
    char quote = 0;
    for (size_t j = 0; j < out.size(); ++j) {
        const char c = out[j];
        if (in_literal) {
            if (c == '\\') {
                ++j;
                continue;
            }
            if (c == quote) {
                in_literal = false;
            }
            continue;
        }
        if (c == '"' || c == '\'') {
            in_literal = true;
            quote = c;
            continue;
        }
        stripped.push_back(c);
    }
    return stripped;
}

// The body of a function: from the first '{' after the signature, balanced.
std::string FunctionBody(const std::string& text, const std::string& signature) {
    const size_t start = text.find(signature);
    if (start == std::string::npos) {
        return std::string();
    }
    const size_t open = text.find('{', start);
    if (open == std::string::npos) {
        return std::string();
    }
    int depth = 0;
    for (size_t i = open; i < text.size(); ++i) {
        if (text[i] == '{') {
            ++depth;
        }
        else if (text[i] == '}') {
            --depth;
            if (depth == 0) {
                return text.substr(open, i - open + 1);
            }
        }
    }
    return std::string();
}

// The offset just past the '}' that closes the block containing `pos`.
size_t EndOfEnclosingBlock(const std::string& body, size_t pos) {
    int depth = 0;
    for (size_t i = pos; i < body.size(); ++i) {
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

struct Range {
    size_t begin;
    size_t end;
};

// The ranges covered by an fec_encoder_mutex_ lock_guard in this body.
// The guard variable name differs per function (scope / enc_scope), so the
// statement is matched by its type and by the mutex it protects.
std::vector<Range> EncoderLockRanges(const std::string& body) {
    static const std::string kGuard = "lock_guard<std::mutex>";
    std::vector<Range> ranges;
    size_t at = body.find(kGuard);
    while (at != std::string::npos) {
        const size_t statement_end = body.find(';', at);
        const size_t limit = (statement_end == std::string::npos) ? body.size() : statement_end;
        const std::string statement = body.substr(at, limit - at);
        if (statement.find("fec_encoder_mutex_") != std::string::npos) {
            ranges.push_back(Range{ at, EndOfEnclosingBlock(body, at) });
        }
        at = body.find(kGuard, at + 1);
    }
    return ranges;
}

bool IsInside(const std::vector<Range>& ranges, size_t pos) {
    for (const Range& range : ranges) {
        if (pos >= range.begin && pos < range.end) {
            return true;
        }
    }
    return false;
}

// Every occurrence of `needle` in `body`, as offsets.
std::vector<size_t> AllOffsets(const std::string& body, const std::string& needle) {
    std::vector<size_t> offsets;
    size_t at = body.find(needle);
    while (at != std::string::npos) {
        offsets.push_back(at);
        at = body.find(needle, at + 1);
    }
    return offsets;
}

// The body of a function, with comments and literals removed.
std::string CleanBody(const std::string& text, const std::string& signature) {
    return StripCommentsAndLiterals(FunctionBody(text, signature));
}

const char* kVmuxNet = "ppp/app/mux/vmux_net.cpp";

} // namespace

int main() {
    try {
        const std::string raw = ReadSource(kVmuxNet);
        const std::string text = StripCommentsAndLiterals(raw);

        // (1) fec_flush_group() must not hold the encoder lock across
        //     post_internal(): that call re-enters the same mutex through
        //     tx_send_on -> underlyin_sent -> fec_note_sent.
        const std::string flush = CleanBody(raw, "void vmux_net::fec_flush_group() noexcept {");
        Require(!flush.empty(), "fec_flush_group() not found in vmux_net.cpp");
        {
            const std::vector<Range> locks = EncoderLockRanges(flush);
            Require(!locks.empty(), "fec_flush_group() must take fec_encoder_mutex_");

            const std::vector<size_t> posts = AllOffsets(flush, "post_internal(");
            Require(!posts.empty(), "fec_flush_group() must emit the parity through post_internal()");
            for (size_t pos : posts) {
                Require(!IsInside(locks, pos),
                    "fec_flush_group() calls post_internal() while fec_encoder_mutex_ is held: "
                    "post_internal -> process_tx_all_packets -> tx_send_on -> underlyin_sent -> "
                    "fec_note_sent re-enters the same non-recursive mutex and self-deadlocks");
            }
        }

        // (2) Build and Reset must share one critical section, otherwise a
        //     frame added between them is dropped without parity coverage.
        //     The build and the reset of one group live in fec_seal_tx_group()
        //     now: a group is sealed when it reaches K frames, and the flush
        //     seals the groups that aged out. The seal runs with the encoder
        //     lock HELD BY ITS CALLER (the mutex is not recursive), so the
        //     seal itself must not take the lock again, and every call site
        //     must sit inside the caller's encoder-lock range.
        {
            const std::string seal = CleanBody(raw, "bool vmux_net::fec_seal_tx_group(");
            Require(!seal.empty(), "fec_seal_tx_group() not found in vmux_net.cpp");
            Require(seal.find("fec_encoder_.Build(") != std::string::npos,
                "fec_seal_tx_group() must build the parity");
            Require(seal.find("fec_encoder_.Reset(") != std::string::npos,
                "fec_seal_tx_group() must reset the encoder");
            Require(seal.find("lock_guard") == std::string::npos,
                "fec_seal_tx_group() must not take fec_encoder_mutex_ itself: it runs with the "
                "lock held by its caller and the mutex is not recursive");

            const char* const callers[] = {
                "void vmux_net::fec_note_sent(",
                "void vmux_net::fec_flush_group() noexcept {",
            };
            for (const char* caller : callers) {
                const std::string body = CleanBody(raw, caller);
                Require(!body.empty(), std::string(caller).append(" not found in vmux_net.cpp").c_str());
                const std::vector<Range> locks = EncoderLockRanges(body);
                const std::vector<size_t> calls = AllOffsets(body, "fec_seal_tx_group(");
                Require(!calls.empty(), std::string(caller).append(" never seals a group").c_str());
                for (size_t pos : calls) {
                    Require(IsInside(locks, pos),
                        std::string(caller).append(
                            " seals a group outside fec_encoder_mutex_: the parity is built and "
                            "the group is reset in ONE critical section").c_str());
                }
            }
        }

        // (3) Every encoder access and every flush-due flag write must be
        //     inside an encoder-lock range of its own function.
        {
            struct FunctionCheck {
                const char* signature;
                const char* label;
            };
            const FunctionCheck checks[] = {
                { "void vmux_net::finalize() noexcept {", "finalize()" },
                { "void vmux_net::reliability_tick() noexcept {", "reliability_tick()" },
                { "void vmux_net::fec_note_sent(", "fec_note_sent()" },
                { "void vmux_net::fec_flush_group() noexcept {", "fec_flush_group()" },
            };

            for (const FunctionCheck& check : checks) {
                const std::string body = CleanBody(raw, check.signature);
                Require(!body.empty(), std::string(check.label).append(" not found in vmux_net.cpp").c_str());
                const std::vector<Range> locks = EncoderLockRanges(body);

                for (size_t pos : AllOffsets(body, "fec_encoder_.")) {
                    Require(IsInside(locks, pos),
                        std::string(check.label).append(" touches fec_encoder_ outside fec_encoder_mutex_").c_str());
                }
                for (size_t pos : AllOffsets(body, "fec_flush_due_ =")) {
                    Require(IsInside(locks, pos),
                        std::string(check.label).append(" writes fec_flush_due_ outside fec_encoder_mutex_").c_str());
                }
            }

            // The seal (fec_seal_tx_group) runs with the encoder lock held by
            // its caller; the callers are audited above, and the seal itself
            // must not take the lock a second time.
        }

        // (4) A recovered frame that loses the race against the original
        //     frame must not tear the session down.
        {
            const std::string recover =
                CleanBody(raw, "vmux_net::fec_try_recover_groups(");
            Require(!recover.empty(), "fec_try_recover_groups() not found in vmux_net.cpp");
            Require(recover.find("close_exec(") == std::string::npos,
                "fec_try_recover_groups() must not call close_exec(): a recovered frame that "
                "loses the race against the original frame is harmless -- the original already "
                "carried the payload -- and rebuilding the session is an over-reaction");
        }

        // (5) The debug print left behind by the first FEC fix must be gone.
        Require(raw.find("[FEC-DBG]") == std::string::npos,
            "the [FEC-DBG] debug print is still in vmux_net.cpp");

        std::cout << "mux_fec_encoder_lock_contract_test: all invariants hold" << std::endl;
        return 0;
    }
    catch (const std::exception& ex) {
        std::cerr << "mux_fec_encoder_lock_contract_test: " << ex.what() << std::endl;
        return 1;
    }
}
