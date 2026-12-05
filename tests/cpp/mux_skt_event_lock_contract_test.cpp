// mux_skt_event_lock_contract_test.cpp -- the three vmux_skt callback slots
// must be accessed under one lock, and the handler must be invoked outside it.
//
// Background (measured on the client with the v2.2.7 AddressSanitizer build):
//   vmux_skt::active() reads the active_event slot on the mux strand while
//   the client strand installs it, and vmux_skt::finalize() moves the slot
//   out on the mux strand while the client strand replaces it. A std::function
//   copy or assign that runs concurrently with a move tears the object: the
//   torn handler keeps a non-empty manager but an empty invoker, so the
//   truthiness test still passes and the call jumps to address 0. The client
//   dies with SIGSEGV (exit status 139).
//
//   The fix guards the three slots with one mutex. The copy, the assign and
//   the take all run under the lock; the handler itself is always called
//   after the lock is released, because the handler re-enters the client
//   connection and that path takes the same lock again.
//
// This file is the SOURCE CONTRACT assertion (the same approach as
// mux_fec_encoder_lock_contract_test.cpp): the crash needs a live client, a
// live peer and a stress load, so it cannot be reproduced in a unit test.
// The assertions below pin the lock discipline so that a later refactor
// cannot quietly reintroduce the tear.
//
// ---------------------------------------------------------------------------
// What this file pins
// ---------------------------------------------------------------------------
//   (1) The three callback slots live in the private section of vmux_skt, and
//       no source file outside vmux_skt.{h,cpp} mentions them.
//   (2) Every copy, assign and take of a slot runs inside an event_mutex_
//       critical section.
//   (3) Every handler invocation runs outside an event_mutex_ critical
//       section.
//   (4) active() reads the slot through copy_active_event() and tests the
//       copy with `if (h)`.
//   (5) The client installs the handlers through set_active_event() and
//       set_disposed_event().
//
// The test also mutates the source in memory and requires the checker to
// reject the mutation: removing the lock has to fail, and calling the handler
// under the lock has to fail.

#include <filesystem>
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
    Require(file.good(), "cannot open source file for contract check: " + relative_path);
    std::ostringstream buffer;
    buffer << file.rdbuf();
    return buffer.str();
}

// Strip the line comments, the block comments and the string/char literals so
// that a keyword or a brace inside them cannot confuse the structural
// analysis.
std::string StripCommentsAndLiterals(const std::string& text) {
    std::string out;
    out.reserve(text.size());

    const size_t n = text.size();
    size_t i = 0;
    while (i < n) {
        const char c = text[i];

        if (c == '/' && i + 1 < n && text[i + 1] == '/') {
            while (i < n && text[i] != '\n') {
                ++i;
            }
            continue;
        }

        if (c == '/' && i + 1 < n && text[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(text[i] == '*' && text[i + 1] == '/')) {
                ++i;
            }
            i = (i + 1 < n) ? i + 2 : n;
            out.push_back(' ');
            continue;
        }

        if (c == '"') {
            ++i;
            while (i < n) {
                if (text[i] == '\\') {
                    i += 2;
                    continue;
                }
                if (text[i] == '"') {
                    ++i;
                    break;
                }
                if (text[i] == '\n') {
                    break;
                }
                ++i;
            }
            out.push_back('"');
            continue;
        }

        if (c == '\'') {
            // A character literal: one escape sequence or one plain character
            // between the quotes. A quote that does not close within a few
            // characters is not a literal at all.
            size_t j = i + 1;
            if (j < n && text[j] == '\\') {
                j += 2;
            }
            else {
                j += 1;
            }
            if (j < n && text[j] == '\'') {
                i = j + 1;
                out.push_back('\'');
                continue;
            }
        }

        out.push_back(c);
        ++i;
    }

    return out;
}

bool IsIdentifierChar(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_';
}

// Every offset of `token` used as a standalone identifier.
std::vector<size_t> TokenOffsets(const std::string& text, const std::string& token) {
    std::vector<size_t> offsets;
    size_t at = 0;
    while ((at = text.find(token, at)) != std::string::npos) {
        const bool left_ok = (at == 0) || !IsIdentifierChar(text[at - 1]);
        const size_t after = at + token.size();
        const bool right_ok = (after >= text.size()) || !IsIdentifierChar(text[after]);
        if (left_ok && right_ok) {
            offsets.push_back(at);
        }
        at += 1;
    }
    return offsets;
}

struct Range {
    size_t begin;
    size_t end;
};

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

// The ranges covered by an event_mutex_ lock guard in this body. The guard is
// spelled either with the vmux alias or with std::lock_guard, and the mutex
// it protects is named by the statement.
std::vector<Range> EventLockRanges(const std::string& body) {
    static const char* kGuards[] = {
        "SynchronizationObjectScope",
        "lock_guard<std::mutex>",
    };

    std::vector<Range> ranges;
    for (const char* guard : kGuards) {
        size_t at = body.find(guard);
        while (at != std::string::npos) {
            const size_t statement_end = body.find(';', at);
            const size_t limit = (statement_end == std::string::npos) ? body.size() : statement_end;
            const std::string statement = body.substr(at, limit - at);
            if (statement.find("event_mutex_") != std::string::npos) {
                ranges.push_back(Range{ at, EndOfEnclosingBlock(body, at) });
            }
            at = body.find(guard, at + 1);
        }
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

// The offsets of the handler invocations: a call whose first argument is the
// socket itself, i.e. `handler(this, ...)`.
std::vector<size_t> HandlerCallOffsets(const std::string& body) {
    std::vector<size_t> calls;
    for (size_t i = 0; i + 1 < body.size(); ++i) {
        if (body[i] != '(') {
            continue;
        }
        size_t k = i;
        while (k > 0 && IsIdentifierChar(body[k - 1])) {
            --k;
        }
        if (k == i) {
            // Not a call: the parenthesis is not preceded by a name.
            continue;
        }
        if (body.compare(i + 1, 4, "this") == 0) {
            calls.push_back(k);
        }
    }
    return calls;
}

struct FunctionRegion {
    std::string name;
    std::string body;
};

// The bodies of the vmux_skt member functions defined in one translation
// unit. The region starts at the name that follows the scope operator, so a
// qualified return type does not hide the function name.
std::vector<FunctionRegion> ExtractVmuxSktFunctions(const std::string& text) {
    static const std::string kScope = "vmux_skt::";

    std::vector<FunctionRegion> functions;
    size_t at = 0;
    while ((at = text.find(kScope, at)) != std::string::npos) {
        const size_t scope_begin = at + kScope.size();
        const size_t paren = text.find('(', scope_begin);
        if (paren == std::string::npos) {
            break;
        }

        std::string segment = text.substr(scope_begin, paren - scope_begin);
        const size_t last_scope = segment.rfind("::");
        if (last_scope != std::string::npos) {
            segment = segment.substr(last_scope + 2);
        }
        const size_t name_begin = segment.find_first_not_of(" \t\r\n");
        const size_t name_end = segment.find_last_not_of(" \t\r\n");
        const std::string name = (name_begin == std::string::npos)
            ? std::string()
            : segment.substr(name_begin, name_end - name_begin + 1);

        // Match the parameter list.
        int depth = 0;
        size_t i = paren;
        for (; i < text.size(); ++i) {
            if (text[i] == '(') {
                ++depth;
            }
            else if (text[i] == ')') {
                --depth;
                if (depth == 0) {
                    break;
                }
            }
        }
        if (i >= text.size()) {
            break;
        }

        const size_t open = text.find('{', i);
        if (open == std::string::npos) {
            at = i + 1;
            continue;
        }

        int braces = 0;
        size_t j = open;
        for (; j < text.size(); ++j) {
            if (text[j] == '{') {
                ++braces;
            }
            else if (text[j] == '}') {
                --braces;
                if (braces == 0) {
                    break;
                }
            }
        }
        if (j >= text.size()) {
            break;
        }

        functions.push_back(FunctionRegion{ name, text.substr(open, j - open + 1) });
        at = j + 1;
    }
    return functions;
}

// The access specifier that governs the declaration at `pos`: the nearest
// "public:" or "private:" marker in front of it.
std::string GoverningAccess(const std::string& text, size_t pos) {
    const size_t public_at = text.rfind("public:", pos);
    const size_t private_at = text.rfind("private:", pos);
    if (public_at == std::string::npos && private_at == std::string::npos) {
        return std::string();
    }
    if (public_at == std::string::npos) {
        return "private";
    }
    if (private_at == std::string::npos) {
        return "public";
    }
    return (private_at > public_at) ? "private" : "public";
}

const char* kVmuxSktHeader = "ppp/app/mux/vmux_skt.h";
const char* kVmuxSktSource = "ppp/app/mux/vmux_skt.cpp";
const char* kVmuxNetSource = "ppp/app/mux/vmux_net.cpp";
const char* kClientForwarding = "ppp/app/client/VEthernetNetworkTcpipForwarding.inl";

const char* kSlots[] = {
    "active_event_",
    "disposed_event_",
    "connect_ac_",
};

const char* kSlotRoots[] = {
    "ppp",
    "tests/cpp",
    "windows",
    "linux",
    "darwin",
};

const char* kSlotExtensions[] = {
    ".h",
    ".hpp",
    ".cpp",
    ".cc",
    ".inl",
};

std::string JoinErrors(const std::vector<std::string>& errors) {
    std::string out;
    for (const std::string& error : errors) {
        out.append("  - ");
        out.append(error);
        out.append("\n");
    }
    return out;
}

// The contract checker. It returns the list of violations; an empty list means
// the source honours the contract.
std::vector<std::string> CheckContract(
    const std::string& header,
    const std::string& source,
    const std::string& net_source,
    const std::string& client_forwarding) {

    std::vector<std::string> errors;

    const std::string header_text = StripCommentsAndLiterals(header);
    const std::string source_text = StripCommentsAndLiterals(source);

    // (1) The slots are private and the old public members are gone.
    for (const char* slot : kSlots) {
        const std::vector<size_t> offsets = TokenOffsets(header_text, slot);
        if (offsets.empty()) {
            errors.push_back(std::string("vmux_skt.h does not declare the callback slot ") + slot);
            continue;
        }
        for (size_t offset : offsets) {
            const std::string access = GoverningAccess(header_text, offset);
            if (access != "private") {
                errors.push_back(
                    std::string("vmux_skt.h declares the callback slot ") + slot +
                    " outside the private section: a slot that is written on the client strand "
                    "and read on the mux strand may only be touched through the locked accessors");
            }
        }
    }

    for (const char* stale : { "active_event", "disposed_event", "clear_event" }) {
        const std::vector<size_t> offsets = TokenOffsets(header_text, stale);
        if (!offsets.empty()) {
            errors.push_back(
                std::string("vmux_skt.h still exposes ") + stale +
                ": the callback slots are private and are installed through "
                "set_active_event()/set_disposed_event()");
        }
    }

    for (const char* setter : { "set_active_event", "set_disposed_event" }) {
        const std::vector<size_t> offsets = TokenOffsets(header_text, setter);
        if (offsets.empty()) {
            errors.push_back(
                std::string("vmux_skt.h does not declare ") + setter +
                "(): the owner of the socket has to install the handler through the locked setter");
            continue;
        }
        for (size_t offset : offsets) {
            const std::string access = GoverningAccess(header_text, offset);
            if (access != "public") {
                errors.push_back(
                    std::string("vmux_skt.h declares ") + setter +
                    "() outside the public section");
            }
        }
    }

    // (2) Every copy, assign and take of a slot runs under the lock.
    // (3) Every handler invocation runs outside the lock.
    const std::vector<FunctionRegion> functions = ExtractVmuxSktFunctions(source_text);
    Require(!functions.empty(), "no vmux_skt member function found in vmux_skt.cpp");

    for (const FunctionRegion& function : functions) {
        const std::vector<Range> locks = EventLockRanges(function.body);

        for (const char* slot : kSlots) {
            for (size_t offset : TokenOffsets(function.body, slot)) {
                if (!IsInside(locks, offset)) {
                    errors.push_back(
                        std::string("vmux_skt::") + function.name + "() touches " + slot +
                        " outside the event_mutex_ critical section: the slot is written on the "
                        "client strand and read on the mux strand, so an unsynchronised copy or "
                        "assign tears the std::function and the torn handler jumps into a null "
                        "invoker");
                }
            }
        }

        for (size_t offset : HandlerCallOffsets(function.body)) {
            if (IsInside(locks, offset)) {
                errors.push_back(
                    std::string("vmux_skt::") + function.name +
                    "() invokes the handler callback while event_mutex_ is held: the handler "
                    "re-enters the client connection, which takes the same lock again and "
                    "self-deadlocks on the non-recursive mutex");
            }
        }
    }

    // (4) active() reads the slot through the locked copy.
    {
        const FunctionRegion* active = nullptr;
        for (const FunctionRegion& function : functions) {
            if (function.name == "active" &&
                function.body.find("copy_active_event()") != std::string::npos) {
                active = &function;
                break;
            }
        }
        Require(active != nullptr,
            "vmux_skt::active() does not read the activity callback through copy_active_event()");

        if (active->body.find("if (h)") == std::string::npos) {
            errors.push_back(
                "vmux_skt::active() does not test the copied handler with `if (h)`: a torn "
                "std::function keeps a non-empty manager but an empty invoker, so the test has "
                "to be the truthiness of the copied handler itself");
        }
        if (active->body.find("NULLPTR != h") != std::string::npos) {
            errors.push_back(
                "vmux_skt::active() compares the copied handler against NULLPTR: the copied "
                "handler has to be tested with `if (h)`");
        }
    }

    // (5) The client installs the handlers through the locked setters.
    {
        const std::string client_text = StripCommentsAndLiterals(client_forwarding);
        for (const char* setter : { "set_active_event", "set_disposed_event" }) {
            if (client_text.find(setter) == std::string::npos) {
                errors.push_back(
                    std::string("VEthernetNetworkTcpipForwarding.inl does not install the handler "
                    "through ") + setter + "()");
            }
        }
        for (const char* direct : { "->active_event", "->disposed_event" }) {
            if (client_text.find(direct) != std::string::npos) {
                errors.push_back(
                    std::string("VEthernetNetworkTcpipForwarding.inl still writes ") + direct +
                    " directly: the slot is written on the client strand and read on the mux "
                    "strand, so it may only be installed through the locked setter");
            }
        }
    }

    // The mux side takes the one-shot connect callback through the accessor.
    {
        const std::string net_text = StripCommentsAndLiterals(net_source);
        if (net_text.find("take_connect_event()") == std::string::npos) {
            errors.push_back(
                "vmux_net.cpp does not take the one-shot connect callback through "
                "take_connect_event()");
        }
        if (net_text.find("clear_event") != std::string::npos) {
            errors.push_back(
                "vmux_net.cpp still calls clear_event(): the one-shot connect callback is taken "
                "under the event lock through take_connect_event()");
        }
    }

    return errors;
}

// Drop every event_mutex_ guard from the source. The result is the source
// that the fix replaced: the slots are read and written without a lock.
std::string RemoveEventGuards(const std::string& raw) {
    std::string out;
    size_t pos = 0;
    while (pos < raw.size()) {
        const size_t eol = raw.find('\n', pos);
        const size_t end = (eol == std::string::npos) ? raw.size() : eol + 1;
        const std::string line = raw.substr(pos, end - pos);
        const bool is_guard =
            line.find("SynchronizationObjectScope") != std::string::npos &&
            line.find("event_mutex_") != std::string::npos;
        if (!is_guard) {
            out.append(line);
        }
        pos = end;
    }
    return out;
}

// Take the handler invocation in finalize() under the lock. The result is the
// source that would deadlock on the non-recursive mutex.
std::string MoveHandlerUnderLock(const std::string& raw) {
    static const char* kCall = "            event(this, false);";
    static const char* kLockedCall =
        "            SynchronizationObjectScope __SCOPE__(event_mutex_);\r\n"
        "            event(this, false);";

    const size_t at = raw.find(kCall);
    Require(at != std::string::npos,
        "cannot build the callback-under-lock mutation: the finalize() handler call was not found");

    std::string out = raw;
    out.replace(at, std::string(kCall).size(), kLockedCall);
    return out;
}

bool HasErrorContaining(const std::vector<std::string>& errors, const std::string& needle) {
    for (const std::string& error : errors) {
        if (error.find(needle) != std::string::npos) {
            return true;
        }
    }
    return false;
}

} // namespace

int main() {
    try {
        const std::string header = ReadSource(kVmuxSktHeader);
        const std::string source = ReadSource(kVmuxSktSource);
        const std::string net_source = ReadSource(kVmuxNetSource);
        const std::string client_forwarding = ReadSource(kClientForwarding);

        // The contract itself.
        const std::vector<std::string> errors =
            CheckContract(header, source, net_source, client_forwarding);
        Require(errors.empty(),
            "the vmux_skt callback slots do not honour the event lock contract:\n" + JoinErrors(errors));

        // No source file outside vmux_skt.{h,cpp} may touch the slots.
        {
            namespace fs = std::filesystem;

            const fs::path root(OPENPPP2_SOURCE_ROOT);
            const std::vector<std::string> allowed = {
                "ppp/app/mux/vmux_skt.h",
                "ppp/app/mux/vmux_skt.cpp",
                "tests/cpp/mux_skt_event_lock_contract_test.cpp",
            };

            std::vector<std::string> leaks;
            for (const char* relative_root : kSlotRoots) {
                const fs::path directory = root / relative_root;
                if (!fs::exists(directory)) {
                    continue;
                }

                const fs::recursive_directory_iterator iterator(
                    directory, fs::directory_options::skip_permission_denied);
                for (const fs::directory_entry& entry : iterator) {
                    if (!entry.is_regular_file()) {
                        continue;
                    }

                    const std::string extension = entry.path().extension().string();
                    bool wanted = false;
                    for (const char* candidate : kSlotExtensions) {
                        if (extension == candidate) {
                            wanted = true;
                            break;
                        }
                    }
                    if (!wanted) {
                        continue;
                    }

                    const std::string relative = entry.path().lexically_relative(root).generic_string();
                    bool allowed_here = false;
                    for (const std::string& permit : allowed) {
                        if (relative == permit) {
                            allowed_here = true;
                            break;
                        }
                    }
                    if (allowed_here) {
                        continue;
                    }

                    std::ifstream file(entry.path());
                    if (!file.good()) {
                        continue;
                    }
                    std::ostringstream buffer;
                    buffer << file.rdbuf();
                    const std::string text = buffer.str();

                    for (const char* slot : kSlots) {
                        if (!TokenOffsets(text, slot).empty()) {
                            leaks.push_back(relative + " mentions the callback slot " + slot);
                        }
                    }
                }
            }

            Require(leaks.empty(),
                "a source file outside vmux_skt.{h,cpp} touches a vmux_skt callback slot:\n" +
                JoinErrors(leaks));
        }

        // Reverse validation: removing the lock has to break the contract.
        {
            const std::vector<std::string> mutated_errors =
                CheckContract(header, RemoveEventGuards(source), net_source, client_forwarding);
            Require(!mutated_errors.empty(),
                "the contract check does not detect a missing event lock: the three callback slots "
                "are written on the client strand and read on the mux strand, so the lock is "
                "what keeps the std::function from being torn");
            Require(HasErrorContaining(mutated_errors, "outside the event_mutex_ critical section"),
                "the contract check rejects a missing event lock without naming the reason:\n" +
                JoinErrors(mutated_errors));
        }

        // Reverse validation: calling the handler under the lock has to break
        // the contract.
        {
            const std::vector<std::string> mutated_errors =
                CheckContract(header, MoveHandlerUnderLock(source), net_source, client_forwarding);
            Require(!mutated_errors.empty(),
                "the contract check does not detect a handler call under the event lock: the "
                "handler re-enters the client connection, which takes the same lock again");
            Require(HasErrorContaining(mutated_errors, "invokes the handler callback while event_mutex_ is held"),
                "the contract check rejects a handler call under the event lock without naming "
                "the reason:\n" + JoinErrors(mutated_errors));
        }

        std::cout << "mux_skt_event_lock_contract_test: all invariants hold" << std::endl;
        return 0;
    }
    catch (const std::exception& ex) {
        std::cerr << "mux_skt_event_lock_contract_test: " << ex.what() << std::endl;
        return 1;
    }
}
