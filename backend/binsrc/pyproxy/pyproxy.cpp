#ifndef PROXY_TUNNEL_CLASS_CPP
#define PROXY_TUNNEL_CLASS_CPP

#include <stdexcept>
#include <iostream>
#include "../classes/netfilter.cpp"
#include "stream_ctx.cpp"
#include "settings.cpp"
#include <Python.h>

using Tins::TCPIP::Stream;
using namespace std;

namespace Firegex {
namespace PyProxy {

class PyProxyQueue: public NfQueue::Worker {

	PyInterpreterConfig py_thread_config = {
		.use_main_obmalloc = 0,
		.allow_fork = 0,
		.allow_exec = 0,
		.allow_threads = 0,
		.allow_daemon_threads = 0,
		.check_multi_interp_extensions = 1,
		.gil = PyInterpreterConfig_OWN_GIL,
	};

	stream_ctx sctx;
	PyObject* handler = nullptr;

	// The configuration this thread's contexts are built from, and its code.
	shared_ptr<const MarshalledCode> current;
	PyObject* code = nullptr;

    void before_loop() override {
		// Attach a temporary thread state on the main interpreter so
		// Py_NewInterpreterFromConfig can switch from it into the new sub-interpreter
		// without overwriting or leaking the main interpreter's PyThreadState.
		PyEval_RestoreThread(PyThreadState_New(PyInterpreterState_Main()));
		PyThreadState* tstate = nullptr;
		const PyStatus status = Py_NewInterpreterFromConfig(&tstate, &py_thread_config);
		if (PyStatus_Exception(status)){
			cerr << "[fatal] [main] Failed to create new interpreter" << endl;
			Py_ExitStatusException(status);
		}
		PyGC_Enable();
		handler = handle_packet_code.load();
    }

	// A new configuration reaches the connections already open, the way it does on the
	// other two engines: `cppregex` resets its matchers on a new one and the proxy layer
	// hands the next chunk to the new chain. Their state starts again, as it does there.
	void follow_config(){
		auto latest = config.load();
		if (latest == current) return;
		sctx.clear();
		current = std::move(latest);
		Py_XDECREF(code);
		code = current->load();
	}

	// What the filter says about `pkt`, reported to the backend unless it is to accept.
	// `context` is the connection's, or nullptr if the filter's code would not run for it.
	Verdict judge(pyfilter_ctx* context, const string& data){
		const Answer answer = context ? context->handle_packet(handler, *pkt, data) : Answer{};
		switch (answer.verdict){
			case Verdict::ACCEPT:
				break;
			case Verdict::DROP:
			case Verdict::REJECT:
				control_socket.send_line("BLOCKED " + answer.decided_by);
				break;
			case Verdict::FAILED:
				control_socket.send_line("EXCEPTION");
		}
		return answer.verdict;
	}

	pyfilter_ctx* new_context(bool joined_late = false){
		try{
			return sctx.create(pkt->sid, code, joined_late);
		}catch(const exception& e){
			cerr << "[error] [new_context] " << e.what() << endl;
			return nullptr;
		}
	}

	// One datagram, judged on its own: there is no stream to follow, and no connection to
	// close either, so refusing means this one is not delivered and the next is judged
	// afresh. Each flow still gets its own module globals, keyed the same way a connection
	// is.
	void filter_udp(const string& data) override {
		follow_config();
		if (code == nullptr) return;
		// Idle flows first, so a limit is never met by flows that have already gone.
		sctx.udp_expire(UDP_IDLE_SECONDS);
		pyfilter_ctx* context = sctx.find(pkt->sid);
		if (context == nullptr){
			sctx.udp_make_room(max_udp_flows());
			context = new_context();
		}
		if (context != nullptr) sctx.udp_touch(pkt->sid);
		const Verdict verdict = judge(context, data);
		if (verdict == Verdict::DROP || verdict == Verdict::REJECT) pkt->drop();
	}

	void filter_tcp(Stream& stream, const string& data) override {
		follow_config();
		if (code == nullptr) return;
		pyfilter_ctx* context = sctx.find(pkt->sid);
		if (context == nullptr) context = new_context(stream.is_partial_stream());
		const Verdict verdict = judge(context, data);
		if (verdict == Verdict::DROP || verdict == Verdict::REJECT){
			refuse(stream, verdict == Verdict::DROP);
		}
	}

	void forget(const NfQueue::stream_id& sid) override {
		sctx.forget(sid);
	}
};

}}
#endif // PROXY_TUNNEL_CLASS_CPP
