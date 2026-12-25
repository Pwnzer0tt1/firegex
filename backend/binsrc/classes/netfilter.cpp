#ifndef NETFILTER_CLASS_CPP
#define NETFILTER_CLASS_CPP

#include "nfqueue.cpp"
#include "../utils.cpp"
#include <tins/tcp_ip/stream_follower.h>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>
#include <stdexcept>
#include <limits>

namespace Firegex {
namespace NfQueue {

using Tins::TCPIP::Stream;
using Tins::TCPIP::StreamFollower;

/*  One thread filtering the connections hashed to it.

    Everything about being on this layer is here — following a TCP stream, and what
    becomes of a connection once it is refused — and what is left to a filter is to judge:
    `filter_tcp` and `filter_udp` look at data and may `refuse`, and a packet nobody has
    decided about by the time they return is accepted. */
class Worker {
public:
    virtual ~Worker() = default;

    std::thread thr;
    BlockingQueue<PktRequest*> queue;

    void run_thread_loop() {
        thr = std::thread([this]() { this->loop(); });
    }

protected:
    // The packet being filtered.
    PktRequest* pkt = nullptr;

    virtual void before_loop() {}
    virtual void filter_tcp(Stream& stream, const std::string& data) = 0;
    virtual void filter_udp(const std::string& data) = 0;
    // The connection is over, or refused: nothing will be asked about it again.
    virtual void forget(const stream_id& sid) = 0;

    // Stop asking about a connection, which goes on unfiltered.
    static void ignore(Stream& stream) {
        stream.ignore_client_data();
        stream.ignore_server_data();
    }

    // Refuse the packet and the connection it belongs to, `silently` or by closing it.
    void refuse(Stream& stream, bool silently = false) {
        refused.insert_or_assign(pkt->sid, Refusal{silently, pkt->is_input});
        ignore(stream);
        forget(pkt->sid);
        if (silently) pkt->drop();
        else pkt->reject();
    }

private:
    struct Refusal {
        bool silently;
        // Which way the refused data was going.
        bool from_client;
    };

    StreamFollower follower;

    /*  The connections already refused, until they are over. What was refused is sent
        *again* — nobody acknowledged it — and the follower says nothing about bytes it has
        already read, so the retransmission was accepted: a request a filter had dropped
        reached the service a fifth of a second later, and an answer reached any client
        that ignores a reset. */
    std::map<stream_id, Refusal> refused;

    /*  One more packet of a refused connection. The end the refused data was going to was
        reset with it and has forgotten the connection, so what follows from the same side
        goes on without its payload: answered with a reset, that is how the sender learns,
        which it otherwise did not until it gave up. The other direction is reset at once. */
    void refuse_again(const Refusal& refusal) {
        if (refusal.silently) pkt->drop();
        else if (refusal.from_client == pkt->is_input) pkt->strip();
        else pkt->reject();
    }

    /*  Skip what the kernel let past without asking, as it does with fail-open on and the
        queue full. A receiver acknowledges only what it has all of, so one acknowledging
        bytes the follower is still waiting for has had them from somewhere else — and the
        follower would wait for ever, putting aside unread everything that came after. What
        was sent before the acknowledgement came back has gone past too. */
    template <typename IP>
    void skip_what_went_past(const IP& ip) {
        if (!pkt->tcp->get_flag(Tins::TCP::ACK)) return;
        try {
            Stream& stream = follower.find_stream(
                ip.src_addr(), pkt->tcp->sport(), ip.dst_addr(), pkt->tcp->dport());
            // The stream is found from either end; the flow acknowledged is the one
            // headed for whoever is acknowledging.
            auto& flow = stream.client_flow().packet_belongs(ip)
                ? stream.server_flow() : stream.client_flow();
            const uint32_t ack = pkt->tcp->ack_seq();
            // Skipping to a sequence number forgets what was put aside from there on, which
            // is exactly what comes next.
            auto next = flow.buffered_payload().extract(ack);
            flow.advance_sequence(ack);
            if (next) flow.buffered_payload().insert(std::move(next));
        } catch (const Tins::stream_not_found&) {}
    }

    void on_new_stream(Stream& stream) {
        stream.auto_cleanup_payloads(true);
        if (stream.is_partial_stream()) {
            stream.enable_recovery_mode(10 * 1024);
        }
        stream.client_data_callback([this](Stream& s) { on_data(s, s.client_payload()); });
        stream.server_data_callback([this](Stream& s) { on_data(s, s.server_payload()); });
        stream.stream_closed_callback([this](Stream& s) { on_stream_over(s); });
    }

    void on_data(Stream& stream, const Stream::payload_type& data) {
        filter_tcp(stream, std::string(data.begin(), data.end()));
    }

    void on_stream_over(Stream& stream) {
        const stream_id sid = stream_id::make_identifier(stream);
        refused.erase(sid);
        forget(sid);
    }

    void handle_packet() {
        if (pkt->udp) {
            filter_udp(pkt->data());
        } else if (!pkt->tcp) {
            throw std::invalid_argument("Only TCP and UDP are supported");
        } else if (pkt->is_ipv6) {
            skip_what_went_past(*pkt->ipv6);
            follower.process_packet(*pkt->ipv6);
        } else {
            skip_what_went_past(*pkt->ipv4);
            follower.process_packet(*pkt->ipv4);
        }
        if (pkt->get_action() != FilterAction::NOACTION) return;
        const auto refusal = refused.find(pkt->sid);
        if (refusal == refused.end()) pkt->accept();
        else refuse_again(refusal->second);
    }

    void loop() {
        before_loop();
        // Streams whose start this process did not see are followed from the packet it
        // does see. They are otherwise not followed at all, and a packet of one was simply
        // accepted: every connection open before the service started, or before its chain
        // was rebuilt — which adding a filter does — and every one quiet for longer than
        // the follower keeps a stream, carried whatever it said afterwards. A persistent
        // connection was a way past any filter added after it opened. Recovery mode is
        // switched on for them in `on_new_stream`.
        follower.follow_partial_streams(true);
        follower.new_stream_callback([this](Stream& s) { on_new_stream(s); });
        follower.stream_termination_callback(
            [this](Stream& s, StreamFollower::TerminationReason) { on_stream_over(s); });
        for(;;) {
            const std::unique_ptr<PktRequest> next(queue.take());
            pkt = next.get();
            try {
                handle_packet();
            } catch (const std::exception& e) {
                std::cerr << "[error] Exception handling packet: " << e.what() << std::endl;
            } catch (...) {
                std::cerr << "[error] Unknown exception handling packet" << std::endl;
            }
            if (pkt->get_action() == FilterAction::NOACTION) {
                try {
                    pkt->accept();
                } catch (...) {}
            }
        }
    }
};

// A queue of the kernel's, its packets shared out between `n_threads` workers by
// connection, so that each connection is always the same one's.
template <typename W>
class MultiThreadQueue {
    static_assert(std::is_base_of_v<Worker, W>);

private:
    std::vector<W> workers;
    std::unique_ptr<NfQueue> nfq;

public:
    static constexpr uint16_t QUEUE_BASE_NUM = 1000;

    explicit MultiThreadQueue(size_t n_threads) : workers(n_threads) {
        if(n_threads == 0) throw std::invalid_argument("At least 1 thread required");

        for(uint16_t qnum = QUEUE_BASE_NUM; ; qnum++) {
            try {
                nfq = std::make_unique<NfQueue>(qnum, [this](PktRequest* pkt) {
                    workers[hash_stream_id(pkt->sid) % workers.size()].queue.put(pkt);
                });
                break;
            }
            catch(const std::invalid_argument&) {
                if(qnum == std::numeric_limits<uint16_t>::max())
                    throw std::runtime_error("No available queue numbers");
            }
        }
    }

    void start() {
        for(auto& worker : workers) {
            worker.run_thread_loop();
        }
        /*  One unexpected message must not end the interception. Whatever
            `handle_next_packet` throws — a netlink read that failed, a packet
            libtins refuses — the nftables rules stay installed either way, so
            leaving this loop means a service that still claims to be filtering
            and is not. */
        for (;;){
            try {
                nfq->handle_next_packet();
            } catch (const std::exception& e) {
                std::cerr << "[error] [MultiThreadQueue.start] " << e.what() << std::endl;
            } catch (...) {
                std::cerr << "[error] [MultiThreadQueue.start] unknown error while handling a packet" << std::endl;
            }
        }
    }

    uint16_t queue_num() const { return nfq->queue_num; }
};

/*  Start filtering, say which queue to steer traffic at, and hand this thread to
    `config_updater`, which returns only if the process is to end. */
template <typename W>
void run_queue(MultiThreadQueue<W>& queue, const std::function<void()>& config_updater) {
    std::thread qthr([&](){
        /*  An exception escaping a std::thread is std::terminate(): exit
            explicitly instead, so the backend sees a failed process it can
            react to rather than an abort. */
        try{
            queue.start();
        }catch(const std::exception& e){
            std::cerr << "[fatal] [main] Queue loop stopped: " << e.what() << std::endl;
        }catch(...){
            std::cerr << "[fatal] [main] Queue loop stopped with an unknown error" << std::endl;
        }
        exit(EXIT_FAILURE);
    });
    config_updater();
    qthr.join();
}

// How many threads the operator gave this service.
inline size_t thread_count() {
    const char* asked = getenv("NTHREADS");
    return asked != nullptr && atoi(asked) > 0 ? atoi(asked) : 1;
}

}} // namespace Firegex::NfQueue
#endif // NETFILTER_CLASS_CPP
