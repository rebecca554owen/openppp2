#pragma once
#ifdef _WIN32
#include <winsock2.h>
#include <json/json.h>
#include <algorithm>
#include <cstddef>
#include <chrono>
#include <cstdlib>
#include <mutex>
#include <string>
#include <vector>

namespace ppp { namespace app { namespace runtime {
class ProxyFlowStats final {
    using Clock = std::chrono::steady_clock;
    struct Entry {
        const void* owner;
        SOCKET socket;
        unsigned short client, listener;
        Json::Value data;
    };
    std::mutex lock_;
    std::vector<Entry> entries_;
    unsigned long long sequence_ = 0;

    static unsigned short Port(SOCKET socket, bool peer) {
        sockaddr_in endpoint{};
        int len = sizeof(endpoint);
        auto address = reinterpret_cast<sockaddr*>(&endpoint);
        int rc = peer ? getpeername(socket, address, &len) : getsockname(socket, address, &len);
        return rc == 0 && endpoint.sin_family == AF_INET ? ntohs(endpoint.sin_port) : 0;
    }
    static void Sample(Entry& e) {
        if (!e.owner || Port(e.socket, true) != e.client || Port(e.socket, false) != e.listener) return;
        // TCP_INFO_v0 ABI. Older SDK targets hide the type. Unsupported
        // Windows versions return an error and the counters stay absent.
        struct Info {
            ULONG state, mss;
            ULONG64 age;
            BOOLEAN timestamps;
            ULONG rtt, minimum, inflight, cwnd, snd, rcv, buffer;
            ULONG64 sent, received;
            ULONG reordered, retrans, fast, dup, timeout;
            UCHAR syn;
        } info{};
        static_assert(offsetof(Info, sent) == 48, "TCP_INFO_v0 layout");
        DWORD version = 0, size = 0;
        if (WSAIoctl(e.socket, _WSAIORW(IOC_VENDOR,39), &version, sizeof(version),
            &info, sizeof(info), &size, nullptr, nullptr) == 0 && size >= 64) {
            // The accepted proxy socket sends downloads to the local app.
            e.data["rx_bytes"] = Json::UInt64(info.sent);
            e.data["tx_bytes"] = Json::UInt64(info.received);
        }
    }
public:
    static ProxyFlowStats* Instance() {
        static ProxyFlowStats stats;
        static const bool enabled = [] {
            auto v = std::getenv("OPENPPP2_PROXY_FLOW_STATS");
            return v && v[0] == '1' && v[1] == 0;
        }();
        return enabled ? &stats : nullptr;
    }
    void Add(const void* owner, SOCKET socket, const std::string& host, int port,
             const char* route, Clock::time_point start) {
        if (host.empty() || host.size() > 253 ||
            host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:_-") != std::string::npos) return;
        Entry e{owner, socket, Port(socket,true), Port(socket,false), Json::Value(Json::objectValue)};
        if (!e.client || !e.listener) return;
        e.data["client_port"] = e.client;
        e.data["listener_port"] = e.listener;
        e.data["host"] = host.c_str();
        e.data["port"] = port;
        e.data["route"] = route;
        e.data["connect_ms"] = Json::UInt64(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-start).count());
        e.data["closed"] = std::string(route) == "reject";
        if (e.data["closed"].asBool()) e.owner = nullptr;
        std::lock_guard<std::mutex> guard(lock_);
        if (entries_.size() >= 128) {
            auto it = std::find_if(entries_.begin(), entries_.end(), [](const Entry& v){return !v.owner;});
            if (it == entries_.end()) return;
            entries_.erase(it);
        }
        e.data["id"] = Json::UInt64(++sequence_);
        entries_.push_back(std::move(e));
    }
    void Close(const void* owner) {
        std::lock_guard<std::mutex> guard(lock_);
        for (auto& e : entries_) if (e.owner == owner) {
            Sample(e);
            e.owner = nullptr;
            e.data["closed"] = true;
        }
    }
    Json::Value Snapshot() {
        Json::Value rows(Json::arrayValue);
        std::lock_guard<std::mutex> guard(lock_);
        for (auto it=entries_.begin(); it!=entries_.end();) {
            Sample(*it);
            rows.append(it->data);
            if (!it->owner) it=entries_.erase(it);
            else ++it;
        }
        return rows;
    }
};
}}}
#endif
