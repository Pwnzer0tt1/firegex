#ifndef CONNECTION_CLASS_CPP
#define CONNECTION_CLASS_CPP

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <string>

namespace Firegex {
namespace NfQueue {

/*  What of a TCP connection a filter has read, and so what may be delivered.

    Nothing is terminated on this layer: the packets a filter reads are the ones the service
    gets, and a client writing its own can send some that the two take differently — one the
    service throws away (a wrong checksum, an old timestamp, a short TTL) and the filter
    read, the same bytes twice with something else in them, a reset that resets nothing.
    Telling which the service will take means being its TCP stack. This does not try. It
    keeps to one rule instead: **a byte is delivered only if it is the one the filter read in
    that place**, or is being put aside to be read there. Fooling the filter about what was
    sent then leaves the client unable to send it.

    Where a connection is, and that it is over, is taken from the service, whose packets are
    its kernel's own. The client is believed only when it says it has nothing more to say. */

// A sequence number that does not wrap.
typedef int64_t position;
constexpr position FIRST_LAP = position(1) << 32;

inline position near(position reference, uint32_t seq) {
    return reference + static_cast<int32_t>(seq - static_cast<uint32_t>(reference));
}

// Bytes of a connection held here. What they take up is counted for all the connections of
// one queue thread, with what it costs to hold a piece at all: one can be a single byte.
struct Piece {
    static constexpr size_t COST = 128;
    static inline thread_local size_t held = 0;
    const std::string bytes;

    explicit Piece(std::string&& data) : bytes(std::move(data)) { held += COST + bytes.size(); }
    ~Piece() { held -= COST + bytes.size(); }
    Piece(const Piece&) = delete;
    Piece& operator=(const Piece&) = delete;
};

// One direction of a connection.
class Flow {
    /*  Everything delivered and not acknowledged: read already, up to `next`, or put aside
        until what is missing before it arrives. Never overlapping. */
    std::map<position, Piece> kept;
    // The first byte the filter has not read, and the last one seen.
    position next = 0, top = 0;
    // What the other end has said it has, and where the room it has made for more ends.
    static constexpr position UNSAID = std::numeric_limits<position>::min();
    position acked = UNSAID;
    position room = 0;
    // Where the sender said it ends.
    std::optional<position> fin;
    // Whether `next` is a place in this connection yet, and whether the other end has
    // confirmed it is the right one.
    bool placed = false, confirmed = false;

    typedef std::map<position, Piece>::iterator piece;

    static position end_of(const piece& p) { return p->first + position(p->second.bytes.size()); }

    // The first piece holding anything from `at` on.
    piece from(position at) {
        piece found = kept.upper_bound(at);
        if (found != kept.begin() && end_of(std::prev(found)) > at) --found;
        return found;
    }

    void place(uint32_t seq, position window) {
        next = top = FIRST_LAP + seq;
        room = next + window;
        placed = true;
    }

    // What the other end has, of what was read.
    position delivered() const { return std::min(acked, next); }

    void let_go() {
        while (!kept.empty() && end_of(kept.begin()) <= delivered()) kept.erase(kept.begin());
    }

    bool agrees(position begin, const std::string& data) {
        const position end = begin + position(data.size());
        for (piece p = from(begin); p != kept.end() && p->first < end; ++p) {
            const position start = std::max(begin, p->first), stop = std::min(end, end_of(p));
            if (memcmp(&data[start - begin], &p->second.bytes[start - p->first], stop - start) != 0) return false;
        }
        return true;
    }

    // Keep what of `data` is not kept already.
    void keep(position begin, std::string&& data) {
        const position end = begin + position(data.size());
        piece p = from(begin);
        if (p == kept.end() || p->first >= end) {
            kept.emplace_hint(p, begin, std::move(data));
            return;
        }
        for (position at = begin; at < end; ++p) {
            const position stop = p == kept.end() ? end : std::min(end, p->first);
            if (at < stop) kept.emplace_hint(p, at, data.substr(at - begin, stop - at));
            if (p == kept.end()) break;
            at = std::max(at, end_of(p));
        }
    }

public:
    // Room for a sender when nobody has said how much there is: the most a kernel gives a
    // connection unless it is told otherwise.
    static constexpr position ANY_WINDOW = 32 << 20;
    // What a queue thread holds for all its connections, past which each direction of one is
    // left a share, and always the packet the other end is waiting for.
    static constexpr size_t MOST_HELD = 128 << 20;
    static constexpr position FAIR_SHARE = 64 << 10;
    static constexpr size_t FAIR_PIECES = 64;

    // The other end has the last byte there will be.
    bool finished = false;

    Flow() = default;

    // As the handshake puts it.
    Flow(uint32_t seq, position window) {
        place(seq, window);
        acked = next;
    }

    /*  The other end has everything up to `ack`, and room for `window` more. An
        `honest` one may have what was not seen here: with fail-open on and the queue full,
        the kernel lets packets by without asking. From one that may not be, only what was
        seen counts: anybody can write an acknowledgement of the future, and not only on
        their own connection. */
    void acknowledged(uint32_t ack, position window, bool honest) {
        if (!placed) {
            if (!honest) return;
            place(ack, window);
        }
        const position have = near(next, ack);
        // The end of a stream takes a number of its own.
        finished = fin && have == *fin + 1;
        if ((confirmed && have < acked) || (!honest && have > top + 1)) return;
        room = confirmed ? std::max(room, have + window) : have + window;
        confirmed = true;
        acked = have;
        let_go();
    }

    /*  Whether a packet at `seq` may be delivered. If so `unread` is what it lets the filter
        read, from `start` on: more than it carries, when it fills a gap. */
    bool read(uint32_t seq, std::string&& data, bool last, std::string& unread, uint32_t& start) {
        if (!placed) place(seq, ANY_WINDOW);
        const position begin = near(next, seq), end = begin + position(data.size());
        if (last && end >= next) fin = end;
        if (data.empty()) return true;
        top = std::max(top, end);
        // More than what was said to be the end: it was not.
        if (fin && end > *fin) {
            fin.reset();
            finished = false;
        }

        const position known = kept.empty() ? next : std::min(next, kept.begin()->first);
        if (begin < known) {
            // Either the other end has it, and nothing here can say this is the same, or it
            // has yet to say whether it has.
            if (begin < delivered() || !confirmed) return false;
            // It has not: this connection was met past here. Back to it, and read again
            // from there what was read without it.
            next = begin;
        }
        // Until where the connection is has been confirmed, a gap may not be one to the
        // other end.
        if (begin > next && !confirmed) return false;
        // A probe of a full window is a byte past it.
        if (end > room + 0xffff) return false;
        if (Piece::held > MOST_HELD && begin > acked
            && (kept.size() >= FAIR_PIECES || end - std::max(known, acked) > FAIR_SHARE)) return false;
        if (!agrees(begin, data)) return false;

        keep(begin, std::move(data));
        for (piece p = from(next); p != kept.end(); ++p) {
            if (p->first > next) {
                // Something is missing before this one: to be waited for, unless the other
                // end has it, and it went by unseen.
                if (p->first > acked) break;
                next = p->first;
            }
            if (unread.empty()) start = static_cast<uint32_t>(next);
            unread.append(p->second.bytes, next - p->first);
            next = end_of(p);
        }
        let_go();
        return true;
    }

    /*  Where a packet that is not delivered goes on from, without what it carried: before
        anything the other end is waiting for, which it answers with how far it has got and
        how much room it has. A sender that is only behind goes on from there, and so does
        this — what let its packets by with the queue full let those answers by too. */
    uint32_t behind(uint32_t seq) const {
        return static_cast<uint32_t>((acked == UNSAID ? std::min(next, near(next, seq)) : delivered()) - 1);
    }

    // Whether a reset at `seq` is the sender's own, and not somebody's guess.
    bool ends_at(uint32_t seq) const {
        const position at = near(next, seq);
        return placed && at <= next && at >= (confirmed ? delivered() : next);
    }

    // Whether the other end is at `seq` by its own account: a reset there cannot miss.
    bool waits_for(uint32_t seq) const {
        return acked != UNSAID && static_cast<uint32_t>(acked) == seq;
    }

    bool in_flight() const { return acked < next; }

    // Everything up to where the sender said it ends was read.
    bool ended() const { return fin && next >= *fin; }

    void clear() { kept.clear(); }
};

// What becomes of the rest of a connection.
struct Refusal {
    bool silently;
    // Which way the refused data was going.
    bool from_client;
};

struct Connection {
    // How long one is remembered with nothing arriving. Forgetting one that is still open
    // means reading what comes next with nothing of what came before.
    static constexpr int64_t IDLE_SECONDS = 60 * 60;
    // And one that is over, or may never have been: as long as a SYN cookie is good for.
    static constexpr int64_t LINGER_SECONDS = 2 * 60;

    Flow requests, answers;
    std::optional<Refusal> refusal;
    // Met after it had started.
    bool joined_late = true;
    // Both ends are known to be there: anybody can send one packet of a connection.
    bool established = false;
    // The service was reset where it was, and has said nothing since.
    bool reset = false;
    int64_t last_seen = 0;

    Connection() = default;

    // As the service opened it. A window in a SYN is never scaled.
    Connection(uint32_t ack, uint32_t seq, uint16_t window, uint8_t scale)
        : requests(ack, window), answers(seq, Flow::ANY_WINDOW), joined_late(false),
          ack(ack), seq(seq), scale(scale) {}

    // Whether a SYN-ACK is the one this connection was opened with, sent again.
    bool opened_by(uint32_t ack, uint32_t seq) const {
        return !joined_late && this->ack == ack && this->seq == seq;
    }

    // The room the service has made. How a window is scaled is agreed in the handshake.
    position window(uint16_t advertised) const {
        return joined_late ? Flow::ANY_WINDOW : position(advertised) << scale;
    }

    // Nothing more will be read. The service's end can overtake what came before it, and the
    // client's word that it has it all is not enough to stop reading.
    bool over() const { return requests.finished && answers.ended(); }

    bool expired(int64_t now) const {
        const bool closed = requests.finished && (answers.finished || answers.ended());
        return now - last_seen >= (closed || reset || !established ? LINGER_SECONDS : IDLE_SECONDS);
    }

private:
    uint32_t ack = 0, seq = 0;
    uint8_t scale = 0;
};

}} // namespace Firegex::NfQueue
#endif // CONNECTION_CLASS_CPP
