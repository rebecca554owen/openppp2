#pragma once

/**
 * @file vmux_skt.h
 * @brief vmux socket endpoint abstraction for one multiplexed connection.
 * @license GPL-3.0
 */

#include "vmux.h"
#include "vmux_net.h"

namespace vmux {
    /**
     * @brief Represents a logical stream carried by a vmux session.
     * @details A vmux socket bridges local TCP I/O and vmux framed packets.
     */
    class vmux_skt final : public std::enable_shared_from_this<vmux_skt> {
        friend class                                    vmux_net;
        friend struct                                   vmux_net_test_access;

        /** @brief Shared packet buffer pointer type. */
        typedef std::shared_ptr<Byte>                   buffer_array_ptr;
        /** @brief Intrusive list type for packet buffers. */
        typedef vmux::list<buffer_array_ptr>            buffer_array_list;

        /**
         * @brief Buffered payload item queued for local socket writes.
         */
        struct packet {
            std::shared_ptr<Byte>                       buffer;
            int                                         buffer_size = 0;
        };
        /** @brief FIFO queue of pending payload packets. */
        typedef vmux::list<packet>                      packet_queue;

    public:
        /** @brief Callback signature for connect-like state changes. */
        typedef ppp::function<void(vmux_skt*, bool)>    ConnectAsynchronousCallback;
        /** @brief Callback signature for connection liveness updates. */
        typedef ConnectAsynchronousCallback             ActiveEventHandler;
        /** @brief Callback signature for async send completion. */
        typedef ConnectAsynchronousCallback             SendAsynchronousCallback;
        /** @brief Callback signature fired when the socket is disposed. */
        typedef ppp::function<void(vmux_skt*)>          DisposedEventHandler;

    public:
        /** @brief Install the activity callback; safe to call from any strand. */
        void                                            set_active_event(const ActiveEventHandler& handler) noexcept;
        /** @brief Install the disposal callback; safe to call from any strand. */
        void                                            set_disposed_event(const DisposedEventHandler& handler) noexcept;

    public:
        /**
         * @brief Construct a vmux socket bound to a parent multiplexer.
         * @param mux Parent multiplexer instance.
         * @param connection_id Non-zero logical connection identifier.
         */
        vmux_skt(const std::shared_ptr<vmux_net>& mux, uint32_t connection_id) noexcept;
        /** @brief Destroy the socket and release owned resources. */
        ~vmux_skt() noexcept;

    public:
        /** @brief Asynchronously close and finalize this logical connection. */
        void                                            close() noexcept;
        /** @brief Query whether this object has been disposed. */
        bool                                            is_disposed() noexcept { return status_.disposed_; }
        /** @brief Returns cumulative bytes forwarded to the local socket (downlink). */
        uint64_t                                        get_rx_bytes() const noexcept { return rx_bytes_.load(std::memory_order_relaxed); }
        /** @brief Returns cumulative bytes forwarded from the local socket (uplink). */
        uint64_t                                        get_tx_bytes() const noexcept { return tx_bytes_.load(std::memory_order_relaxed); }

        /** @brief Query whether the local and remote ends are established. */
        bool                                            is_connected() noexcept { return !status_.disposed_ && status_.connected_; }
        /** @brief Start reading from local socket and forwarding to peer. */
        bool                                            run() noexcept;
        /**
         * @brief Send data to peer and suspend coroutine until completion.
         * @param packet Payload buffer.
         * @param packet_length Payload size.
         * @param y Coroutine yield context.
         * @return true on success.
         */
        bool                                            send_to_peer_yield(const void* packet, int packet_length, ppp::coroutines::YieldContext& y) noexcept;

    private:
        /** @brief Final shutdown routine; idempotent and noexcept-safe. */
        void                                            finalize() noexcept;

        /** @brief Accept remote connect request using host and port. */
        bool                                            accept(const template_string& host, int port) noexcept;
        /** @brief Accept remote connect request from combined host:port text. */
        bool                                            accept(const template_string& host_and_port) noexcept;

        /** @brief Resolve, validate, and connect local TCP socket. */
        bool                                            do_accept(const template_string& host, int remote_port, ppp::coroutines::YieldContext& y) noexcept;

        /** @brief Initiate vmux-level connect handshake. */
        bool                                            connect(const ContextPtr& context, const StrandPtr& strand, const template_string& host, int port, const ConnectAsynchronousCallback& ac) noexcept;
        /** @brief Complete connect transition after SYN-ACK processing. */
        bool                                            connect_ok(bool successed) noexcept;

        /** @brief Queue peer payload for writing; alias its frame buffer when owned. */
        bool                                            input(const std::shared_ptr<Byte>& owner, Byte* payload, int payload_size) noexcept;
        bool                                            receive_fin(bool write_only) noexcept;
        bool                                            send_write_fin() noexcept;
        bool                                            drain_peer_fin() noexcept;
        void                                            maybe_finish_stream() noexcept;
        /** @brief Send local payload to peer; synchronously rejects calls outside the mux strand. */
        bool                                            send_to_peer(const void* packet, int packet_length, const SendAsynchronousCallback& ac) noexcept;
        
        /** @brief Update activity timestamp using provided tick value. */
        void                                            active(uint64_t now) noexcept;
        /** @brief Update activity timestamp using current tick count. */
        void                                            active() noexcept {
            uint64_t now = mux_->now_tick();
            active(now);
        }

        /** @brief Invoke pending connect callback once. */
        void                                            on_connected(bool ok) noexcept;

        /** @brief Track receive-side congestion and notify acceleration state. */
        bool                                            rx_congestions(int64_t value) noexcept;

        /** @brief Enable or disable transmit acceleration mode. */
        bool                                            tx_acceleration(bool acceleration) noexcept;
        /** @brief Apply a peer XON/XOFF; a versioned frame older than the last applied one is ignored. */
        bool                                            tx_acceleration(bool acceleration, bool has_version, uint32_t version) noexcept;
        /** @brief Send XON/XOFF stamped with the next flow-control version. */
        bool                                            post_flow_control(Byte state) noexcept;

        /** @brief Forward data from local TCP socket to vmux peer. */
        bool                                            forward_to_rx_socket() noexcept;
        /** @brief Forward data from vmux queue to local TCP socket. */
        bool                                            forward_to_tx_socket(const std::shared_ptr<Byte>& payload, int payload_size, packet_queue::iterator* packet_tail) noexcept;

    private:
        /**
         * @brief Compact socket state flags and async transfer guards.
         *
         * Bit-fields are packed into a single byte to minimize memory footprint.
         * The two atomic integers prevent concurrent re-entry into the send and
         * forward coroutine paths respectively.
         */
        struct vmux_status {
            struct {
                bool                                    disposed_        : 1; ///< Set when the socket has been finalized.
                bool                                    connected_       : 1; ///< Set when the remote peer acknowledged the connection.
                bool                                    fin_             : 1; ///< Suppress terminal FIN on finalize (peer closed, handshake failed, or graceful end).
                bool                                    tx_acceleration_ : 1; ///< Transmit acceleration mode is active.
                bool                                    rx_acceleration_ : 1; ///< Receive acceleration mode is active.
                bool                                    connecton_       : 3; ///< Reserved / connection-phase sub-state.
            };
            std::atomic<int>                            sending_    = false; ///< Non-zero while an async send to peer is in flight.
            std::atomic<int>                            forwarding_ = false; ///< Non-zero while local-socket forwarding is in progress.
        }                                               status_;

        // Strand-owned. FIN is ordered with PUSH in each direction independently.
        bool                                            ingress_started_ = false; ///< First local TCP read installs the VMUX receive-buffer default once.
        bool                                            local_eof_ = false;
        bool                                            local_fin_sent_ = false;
        bool                                            peer_eof_ = false;
        bool                                            shutdown_started_ = false;
        bool                                            shutdown_done_ = false;

#if defined(_WIN32)
        std::shared_ptr<ppp::net::QoSS>                 qoss_;              ///< Windows QoS socket service handle.
#endif

        std::shared_ptr<vmux_net>                       mux_;               ///< Parent multiplexer owning this logical socket.

        uint64_t                                        last_          = 0; ///< Monotonic tick of last activity (used for idle detection).
        uint32_t                                        connection_id_ = 0; ///< Immutable logical connection identifier within the mux session.

        packet_queue                                    rx_queue_;          ///< Inbound payload queue pending delivery to local socket.
        int64_t                                         rx_queue_bytes_ = 0; ///< Bytes currently held in rx_queue_ (hard-cap accounting).
        int64_t                                         rx_congestions_ = 0; ///< In-flight and queued local socket write bytes for XON/XOFF.
        uint32_t                                        fc_tx_version_ = 0;      ///< Version stamped on the next XON/XOFF this socket sends.
        uint32_t                                        fc_rx_version_ = 0;      ///< Version of the last peer XON/XOFF applied.
        bool                                            fc_rx_versioned_ = false; ///< True once a versioned peer XON/XOFF was applied.

        std::shared_ptr<boost::asio::ip::tcp::socket>   tx_socket_;         ///< Local TCP socket to which inbound data is forwarded.
        std::shared_ptr<Byte>                           tx_buffer_;         ///< Persistent receive buffer for the local socket read loop.
        
        ContextPtr                                      tx_context_;        ///< ASIO execution context for the local socket operations.
        StrandPtr                                       tx_strand_;         ///< Optional strand serializing local socket callbacks.

        ConnectAsynchronousCallback                     connect_ac_;        ///< One-shot callback fired when the connect result is known.

        /**
         * @brief The three callback slots below are written from the strand that
         *        owns the client connection and read from the mux strand. A
         *        std::function copy or assign that runs concurrently with a read
         *        tears the object, and the torn callback then jumps into a null
         *        invoker -- that is the client crash seen in v2.2.7. Every copy,
         *        assign and take of these slots runs under event_mutex_, and the
         *        handler itself is always invoked outside the lock because it
         *        re-enters the client connection.
         */
        ActiveEventHandler                              active_event_;     ///< Activity callback installed by the owner of this socket.
        DisposedEventHandler                            disposed_event_;   ///< Disposal callback installed by the owner of this socket.
        SynchronizationObject                           event_mutex_;      ///< Mutex guarding the three callback slots against cross-strand access.

        /** @brief Copy the activity callback under the event lock. */
        ActiveEventHandler                              copy_active_event() noexcept;
        /** @brief Move the activity callback out of its slot and clear the slot. */
        ActiveEventHandler                              take_active_event() noexcept;
        /** @brief Move the disposal callback out of its slot and clear the slot. */
        DisposedEventHandler                            take_disposed_event() noexcept;
        /** @brief Move the one-shot connect callback out of its slot and clear the slot. */
        ConnectAsynchronousCallback                     take_connect_event() noexcept;

        /**
         * @brief Weak self-reference used to safely re-acquire the socket from
         *        callbacks that may fire while the object is being destroyed.
         * @note  `finalize()` can invoke the connect callback from inside the
         *        destructor. `shared_from_this()` on a dying object throws
         *        `bad_weak_ptr` (std::terminate); locking this weak reference
         *        instead yields an empty pointer without throwing.
         */
        std::atomic<uint64_t>                           rx_bytes_{0};       ///< Cumulative bytes delivered to local socket.
        std::atomic<uint64_t>                           tx_bytes_{0};       ///< Cumulative bytes read from local socket.
        std::weak_ptr<vmux_skt>                         self_weak_;
    };
}
