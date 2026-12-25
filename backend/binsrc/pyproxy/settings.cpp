#ifndef PROXY_TUNNEL_SETTINGS_CPP
#define PROXY_TUNNEL_SETTINGS_CPP

#include <Python.h>
#include <marshal.h>
#include <memory>
#include <atomic>
#include <stdexcept>
#include "../utils.cpp"

using namespace std;

namespace Firegex {
namespace PyProxy {

UnixClientConnection control_socket;

/*  Compiled code crosses into the queue threads marshalled, because each of them runs an
    interpreter of its own and no object may be shared between two. */
class MarshalledCode {
	string dump;

	public:
	MarshalledCode() = default;

	// `run` also executes it once, for a module whose first run has to be seen to work.
	explicit MarshalledCode(const string& source, bool run = false){
		PyObject* code = Py_CompileStringExFlags(source.c_str(), "<pyfilter>", Py_file_input, NULL, 2);
		if (code == nullptr) _failed("compile");
		if (run){
			PyObject* glob = PyDict_New();
			PyObject* result = PyEval_EvalCode(code, glob, glob);
			Py_DECREF(glob);
			if (result == nullptr){
				Py_DECREF(code);
				_failed("execute");
			}
			Py_DECREF(result);
		}
		PyObject* bytes = PyMarshal_WriteObjectToString(code, Py_MARSHAL_VERSION);
		Py_DECREF(code);
		if (bytes == nullptr) _failed("dump");
		dump.assign(PyBytes_AS_STRING(bytes), PyBytes_GET_SIZE(bytes));
		Py_DECREF(bytes);
	}

	// A new reference, or nullptr if there is no code.
	PyObject* load() const {
		return dump.empty() ? nullptr : PyMarshal_ReadObjectFromString(dump.data(), dump.size());
	}

	private:
	[[noreturn]] static void _failed(const string& what){
		PyErr_Print();
		throw runtime_error("Failed to " + what + " the code");
	}
};

// What a queue thread runs on every packet, once the packet is in the module's globals.
MarshalledCode handle_packet_code;

// The filter in force; null until the backend sends one. Atomic because the updater swaps
// it while the queue threads copy it for every packet.
std::atomic<shared_ptr<const MarshalledCode>> config;

}}
#endif // PROXY_TUNNEL_SETTINGS_CPP
