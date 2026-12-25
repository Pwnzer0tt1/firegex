#ifndef NETFILTER_CLASS_CPP
#define NETFILTER_CLASS_CPP

#include "connection.cpp"
#include "nfqueue.cpp"
#include "../utils.cpp"
#include <algorithm>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>
#include <stdexcept>
#include <limits>

namespace Firegex {
namespace NfQueue {

/*  One thread filtering the connections hashed to it.

    Everything about being on this layer is here — following a TCP connection, and what
    becomes of it once it is refused — and what is left to a filter is to judge: `filter_tcp`
    and `filter_udp` look at data and may `refuse`, and a packet nobody has decided about by
    the time they return is accepted. */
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
    // `joined_late`: the connection had already started when it was first seen.
    virtual void filter_tcp(std::string_view data, bool joined_late) = 0;
    virtual void filter_udp(const std::string& data) = 0;
    // The connection is over, or refused: nothing will be asked about it again.
    virtual void forget(const stream_id& sid) = 0;

    // Refuse the packet and the connection it belongs to, `silently` or by closing it.
    void refuse(bool silently = false) {
        end(Refusal{silently, pkt->is_input});
        if (silently) return pkt->drop();
        // A reset counts only at the very next byte expected.
        pkt->tcp->seq(unread_from);
        connection->reset = pkt->is_input && connection->requests.waits_for(unread_from);
        pkt->reject();
    }

private:
    std::map<stream_id, Connection> connections;
    // The one `pkt` belongs to, and where in it what the filter was given begins.
    Connection* connection = nullptr;
    uint32_t unread_from = 0;
    int64_t last_sweep = 0;

    /*  What was refused is sent *again* — nobody acknowledged it — so the refusal is kept
        for as long as the connection is. */
    void end(const Refusal& refusal) {
        connection->refusal = refusal;
        connection->requests.clear();
        connection->answers.clear();
        forget(pkt->sid);
    }

    /*  One more packet of a refused connection. The end the refused data was going to was
        reset with it and has forgotten the connection, so what follows from the same side
        goes on without its payload: answered with a reset, that is how the sender learns,
        which it otherwise did not until it gave up. The other direction is reset at once. */
    void refuse_again(const Refusal& refusal) {
        if (refusal.silently) pkt->drop();
        else if (refusal.from_client == pkt->is_input) pkt->strip();
        else pkt->reject();
    }

    void drop_connection() {
        connections.erase(pkt->sid);
        forget(pkt->sid);
    }

    /*  A connection is where the service's SYN-ACK says it is. The client's SYN proves
        nothing: the service may never see it, and one the filter believed put it in a
        connection that did not exist while the real one went by. */
    void handle_syn() {
        const Tins::TCP& tcp = *pkt->tcp;
        if (pkt->is_input) {
            // Data in a SYN (TCP Fast Open) is sent again if it is not acknowledged.
            if (tcp.inner_pdu()) pkt->strip();
            return;
        }
        if (!tcp.get_flag(Tins::TCP::ACK)) return drop_connection();
        const uint32_t ack = tcp.ack_seq(), seq = tcp.seq() + 1;
        Connection& opened = connections[pkt->sid];
        if (!opened.opened_by(ack, seq)) {
            forget(pkt->sid);
            const auto* scale = tcp.search_option(Tins::TCP::WSCALE);
            opened = Connection(ack, seq, tcp.window(), scale ? std::min<uint8_t>(scale->to<uint8_t>(), 14) : 0);
        }
        opened.last_seen = steady_seconds();
    }

    void handle_reset() {
        if (!pkt->is_input) return drop_connection();
        const uint32_t seq = pkt->tcp->seq();
        const auto found = connections.find(pkt->sid);
        if (found == connections.end() || !found->second.requests.ends_at(seq)) return;
        // The service may not take it for one, and would not say. The client has hung up
        // either way: what comes after is not delivered.
        connection = &found->second;
        connection->last_seen = steady_seconds();
        connection->reset = connection->requests.waits_for(seq) && !connection->requests.in_flight();
        if (!connection->refusal) end(Refusal{false, true});
        pkt->reject();
    }

    void handle_tcp() {
        const Tins::TCP& tcp = *pkt->tcp;
        if (tcp.get_flag(Tins::TCP::RST)) return handle_reset();
        if (tcp.get_flag(Tins::TCP::SYN)) return handle_syn();
        // Whoever gets anything else that acknowledges nothing throws it away in silence.
        if (!tcp.get_flag(Tins::TCP::ACK)) return pkt->drop();

        std::string data = pkt->data();
        auto found = connections.find(pkt->sid);
        if (found == connections.end()) {
            if (data.empty()) return;
            // Open before the service was protected, or before its chain was rebuilt — which
            // adding a filter does — or quiet for longer than one is remembered.
            found = connections.try_emplace(pkt->sid).first;
        }
        connection = &found->second;
        connection->last_seen = steady_seconds();
        if (!pkt->is_input) connection->reset = false;
        if (!pkt->is_input || !connection->joined_late) connection->established = true;
        if (connection->refusal) return refuse_again(*connection->refusal);

        const uint32_t seq = tcp.seq();
        const bool last = tcp.get_flag(Tins::TCP::FIN);
        Flow& flow = pkt->is_input ? connection->requests : connection->answers;
        if (pkt->is_input) {
            pkt->in_band();
            connection->answers.acknowledged(tcp.ack_seq(), Flow::ANY_WINDOW, false);
        } else {
            connection->requests.acknowledged(tcp.ack_seq(), connection->window(tcp.window()), true);
        }
        std::string unread;
        if (!flow.read(seq, std::move(data), last, unread, unread_from)) {
            pkt->tcp->seq(flow.behind(seq));
            return pkt->strip();
        }
        if (!unread.empty()) filter_tcp(unread, connection->joined_late);
        if (connection->over()) forget(pkt->sid);
    }

    void sweep() {
        const int64_t now = steady_seconds();
        if (now - last_sweep < 10) return;
        last_sweep = now;
        std::erase_if(connections, [&](const auto& entry) {
            if (!entry.second.expired(now)) return false;
            forget(entry.first);
            return true;
        });
    }

    void handle_packet() {
        if (pkt->udp) filter_udp(pkt->data());
        else if (pkt->tcp) handle_tcp();
        else throw std::invalid_argument("Only TCP and UDP are supported");
    }

    void loop() {
        before_loop();
        for(;;) {
            const std::unique_ptr<PktRequest> next(queue.take());
            pkt = next.get();
            try {
                sweep();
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
