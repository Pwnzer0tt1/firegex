#ifndef STREAM_CTX_CPP
#define STREAM_CTX_CPP

#include <iostream>
#include <tins/tcp_ip/stream_identifier.h>
#include <map>
#include <list>
#include <memory>
#include <set>
#include <cstdlib>
#include <atomic>
#include <chrono>
#include <stdexcept>
#include <Python.h>
#include "../classes/nfqueue.cpp"

using namespace std;


namespace Firegex {
namespace PyProxy {

typedef Tins::TCPIP::StreamIdentifier stream_id;

// The library's `Action` values, which are the wire format between it and this binary.
// 3 was `MANGLE`, a rewrite of the payload; it is gone from the library, and the number
// stays unused so that nothing old can ever mean something new. Anything else is FAILED,
// like a filter that raised: the traffic goes through and the backend is told.
enum class Verdict { ACCEPT = 0, DROP = 1, REJECT = 2, FAILED = -1 };

struct Answer {
	Verdict verdict = Verdict::FAILED;
	// The function that decided, unless it accepted.
	string decided_by;
};

inline int64_t steady_seconds(){
	return std::chrono::duration_cast<std::chrono::seconds>(
		std::chrono::steady_clock::now().time_since_epoch()).count();
}

// How long between two tracebacks out of this process, in seconds.
//
// Filter code that throws throws on every packet — a typo does not fire once — and a
// traceback is a dozen lines. Unthrottled, one broken filter writes thousands of lines a
// minute into a log that is a bounded ring, so the flood does not merely repeat itself:
// it pushes out the first traceback, which was the one worth reading, along with
// everything that was in the log before the filter broke.
//
// The `EXCEPTION` sent to the backend is deliberately *not* throttled with it. That is
// one token, it costs nothing, and it is what the backend counts to say "still raising,
// N more since" — so the operator still learns how often this is happening while being
// shown the traceback once.
constexpr int64_t TRACEBACK_QUIET_SECONDS = 30;

// Process-wide rather than per stream: the flood is one broken filter, not one broken
// connection, and throttling per connection would let a hundred connections print a
// hundred copies of the same fault. Relaxed ordering is enough — two threads racing here
// print one traceback each, which is not a problem worth a lock.
static std::atomic<int64_t> last_traceback_at{-TRACEBACK_QUIET_SECONDS * 2};

inline void report_exception() {
	const int64_t now = steady_seconds();
	int64_t previous = last_traceback_at.load(std::memory_order_relaxed);
	if (now - previous >= TRACEBACK_QUIET_SECONDS && last_traceback_at.compare_exchange_strong(
		previous, now, std::memory_order_relaxed)) {
		cerr << "[error] [handle_packet] Failed to execute the code" << endl;
		PyErr_Print();
	}
	PyErr_Clear();
}

// How many dropped filter contexts may wait for a full collection, and how many have on
// this queue thread — each thread runs an interpreter of its own, so each counts its own.
constexpr unsigned COLLECT_EVERY = 64;
static thread_local unsigned dropped_since_collect = 0;

// The filter's module as one connection sees it: its own globals, from its own run of the code.
class pyfilter_ctx {

	PyObject * glob;

	static void set_item(PyObject* dict, const char* key, PyObject* value){
		const int rc = value == nullptr ? -1 : PyDict_SetItemString(dict, key, value);
		Py_XDECREF(value);
		if (rc != 0){
			PyErr_Print();
			throw runtime_error(string("Failed to set ") + key);
		}
	}

	// Remove a global, handing it over: a new reference, or nullptr if it was not there.
	PyObject* take_item(const char* key){
		PyObject* value = nullptr;
		if (PyDict_PopString(glob, key, &value) < 0) PyErr_Clear();
		return value;
	}

	static Answer read_answer(PyObject* result){
		if (result == nullptr || !PyDict_Check(result)) return {};
		PyObject* action = PyDict_GetItemString(result, "action");
		if (action == nullptr || !PyLong_Check(action)) return {};
		const Verdict verdict = static_cast<Verdict>(PyLong_AsLong(action));
		if (verdict == Verdict::ACCEPT) return {verdict, ""};
		if (verdict != Verdict::DROP && verdict != Verdict::REJECT) return {};
		PyObject* decided_by = PyDict_GetItemString(result, "matched_by");
		if (decided_by == nullptr || !PyUnicode_Check(decided_by)) return {};
		const char* name = PyUnicode_AsUTF8(decided_by);
		if (name == nullptr) return {};
		return {verdict, name};
	}

	public:

	// `joined_late`: this context starts after its connection did, so what arrives first can
	// be the middle of a message, which the library must not judge by its second half — see
	// `_met_mid_message` there.
	pyfilter_ctx(PyObject* code, bool joined_late): glob(PyDict_New()){
		PyObject* result = PyEval_EvalCode(code, glob, glob);
		if (result == nullptr){
			report_exception();
			Py_DECREF(glob);
			throw runtime_error("Failed to execute the filter code");
		}
		Py_DECREF(result);
		if (joined_late) set_item(glob, "__firegex_joined_late", PyBool_FromLong(1));
	}

	pyfilter_ctx(const pyfilter_ctx&) = delete;
	pyfilter_ctx& operator=(const pyfilter_ctx&) = delete;

	~pyfilter_ctx(){
		Py_DECREF(glob);
		// The module's functions hold these globals and the globals hold the functions,
		// so a context is a cycle only the collector frees. Left to the interpreter's
		// own schedule, one that lived long enough to be promoted waits for a full pass,
		// which is triggered by object counts rather than by bytes — measured, a filter
		// building a table at module level held ~200 MB more across a stream of short
		// connections. A full pass per context held memory flat and cost ~1 ms each, a
		// ceiling of about two hundred connections a second per queue thread. One pass
		// every `COLLECT_EVERY` contexts keeps both.
		if (++dropped_since_collect >= COLLECT_EVERY){
			dropped_since_collect = 0;
			PyGC_Collect();
		}
	}

	Answer handle_packet(PyObject* handler, NfQueue::PktRequest& pkt, const string& data){
		PyObject * packet_info = PyDict_New();
		// The application payload, and metadata about everything under it. No header
		// bytes cross this boundary in either direction: a filter reads where the
		// traffic came from and what it carries, which is the one contract both network
		// layers can honestly offer.
		try {
			const string src_ip = pkt.src_ip(), dst_ip = pkt.dst_ip();
			set_item(packet_info, "data", PyBytes_FromStringAndSize(data.data(), data.size()));
			// The packet's own direction, from the mark the rules put on it, rather than
			// which side of the stream the follower calls the client: on a stream followed
			// from the middle that is whoever it happened to see first, and the service
			// answering before the client speaks again made the filter read the answer as
			// the request.
			set_item(packet_info, "is_input", PyBool_FromLong(pkt.is_input));
			set_item(packet_info, "is_ipv6", PyBool_FromLong(pkt.is_ipv6));
			set_item(packet_info, "is_tcp", PyBool_FromLong(pkt.tcp != nullptr));
			set_item(packet_info, "src_ip", PyUnicode_FromStringAndSize(src_ip.data(), src_ip.size()));
			set_item(packet_info, "dst_ip", PyUnicode_FromStringAndSize(dst_ip.data(), dst_ip.size()));
			set_item(packet_info, "src_port", PyLong_FromLong(pkt.src_port()));
			set_item(packet_info, "dst_port", PyLong_FromLong(pkt.dst_port()));
		} catch (...) {
			Py_XDECREF(packet_info);
			throw;
		}
		set_item(glob, "__firegex_packet_info", packet_info);

		// No collection here. The interpreter's own collector is on (`before_loop`
		// makes sure), and a full pass per packet cost about a millisecond with the
		// library loaded — a ceiling of a thousand packets a second per queue thread,
		// spent finding nothing.
		PyObject * ran = PyEval_EvalCode(handler, glob, glob);
		if (ran == nullptr){
			report_exception();
		}
		Py_XDECREF(take_item("__firegex_packet_info"));
		PyObject* result = take_item("__firegex_pyfilter_result");
		const Answer answer = ran == nullptr ? Answer{} : read_answer(result);
		PyErr_Clear();
		Py_XDECREF(ran);
		Py_XDECREF(result);
		return answer;
	}

};


// How long a UDP flow keeps its filter's state with nothing arriving. A datagram has no
// close to observe, so this is the only thing that ends a flow — the same minute the
// proxy layer's relay gives one.
constexpr int64_t UDP_IDLE_SECONDS = 60;

inline long long env_number(const char* name){
	const char* env = getenv(name);
	if (env == nullptr) return 0;
	char* end = nullptr;
	long long parsed = strtoll(env, &end, 10);
	return end != env ? parsed : 0;
}

// How many UDP flows one queue thread may hold a filter's state for at once: the
// service's own "most connections at once", shared out between the threads — each holds
// the contexts of the flows hashed to it, so a limit applied per thread would be the
// operator's number times the thread count. 0, missing or unreadable means no limit, and
// idle flows still go after `UDP_IDLE_SECONDS`, which is what keeps that from growing
// without end.
inline size_t max_udp_flows(){
	static const size_t value = [](){
		const long long limit = env_number("FIREGEX_MAX_FLOWS");
		if (limit <= 0) return (size_t)0;
		const long long threads = env_number("NTHREADS") > 0 ? env_number("NTHREADS") : 1;
		return (size_t)((limit + threads - 1) / threads);
	}();
	return value;
}

// The contexts of one queue thread.
class stream_ctx {

	map<stream_id, unique_ptr<pyfilter_ctx>> contexts;

	// The UDP flows holding a context, most recently used first, with when each was
	// last seen — so the one to let go of, whether for being idle or to make room, is
	// always at the back. TCP contexts are not in here and are never evicted: a TCP
	// stream is released when libtins sees it close, and dropping its state while it
	// is still open would have its next packet parsed from a clean slate mid-message.
	typedef list<pair<stream_id, int64_t>> recently_used;
	recently_used udp_recent;
	map<stream_id, recently_used::iterator> udp_where;

	// The TCP streams whose filter context was thrown away while they were open — new
	// code arrived — so the context built for their next packet knows it is taking over
	// halfway, possibly in the middle of a message.
	set<stream_id> taken_over;

	public:

	// The context of `sid`, or nullptr if it has none yet.
	pyfilter_ctx* find(const stream_id& sid){
		const auto found = contexts.find(sid);
		return found == contexts.end() ? nullptr : found->second.get();
	}

	pyfilter_ctx* create(const stream_id& sid, PyObject* code, bool joined_late = false){
		joined_late |= taken_over.erase(sid) > 0;
		return (contexts[sid] = make_unique<pyfilter_ctx>(code, joined_late)).get();
	}

	void forget(const stream_id& sid){
		taken_over.erase(sid);
		contexts.erase(sid);
		const auto flow = udp_where.find(sid);
		if (flow != udp_where.end()){
			udp_recent.erase(flow->second);
			udp_where.erase(flow);
		}
	}

	// This UDP flow was just used.
	void udp_touch(const stream_id& sid){
		const auto flow = udp_where.find(sid);
		if (flow != udp_where.end()) udp_recent.erase(flow->second);
		udp_recent.emplace_front(sid, steady_seconds());
		udp_where[sid] = udp_recent.begin();
	}

	// Let go of the UDP flows nothing has arrived on for `idle` seconds.
	void udp_expire(int64_t idle){
		const int64_t now = steady_seconds();
		while (!udp_recent.empty() && now - udp_recent.back().second >= idle){
			forget(stream_id(udp_recent.back().first));
		}
	}

	// Make room for one more UDP flow under `limit`, letting the least recently used go;
	// a limit of zero is none. Only UDP flows are counted and only UDP flows go: the
	// ceiling used to be applied to every context, so a burst of datagrams could take the
	// state of a TCP connection still in the middle of a request.
	void udp_make_room(size_t limit){
		while (limit > 0 && !udp_recent.empty() && udp_where.size() >= limit){
			forget(stream_id(udp_recent.back().first));
		}
	}

	// Every context, TCP and UDP alike, for when the code they were built from is no
	// longer the code in force.
	void clear(){
		for (const auto& [sid, _]: contexts){
			if (!udp_where.contains(sid)) taken_over.insert(sid);
		}
		contexts.clear();
		udp_recent.clear();
		udp_where.clear();
	}
};


}}
#endif // STREAM_CTX_CPP
