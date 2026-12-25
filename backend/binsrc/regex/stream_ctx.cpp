#ifndef STREAM_CTX_CPP
#define STREAM_CTX_CPP

#include <iostream>
#include <hs.h>
#include <tins/tcp_ip/stream_identifier.h>
#include <map>
#include "regex_rules.cpp"

using namespace std;

namespace Firegex {
namespace Regex {

typedef Tins::TCPIP::StreamIdentifier stream_id;

// Where the patterns of one direction have got to in each connection, on one queue thread.
struct matchers {
	map<stream_id, hs_stream_t*> streams;
	hs_scratch_t* scratch = nullptr;

	// What the matching below works in, for the database it is about to use.
	void prepare(const regex_ruleset& ruleset){
		if (scratch == nullptr && hs_alloc_scratch(ruleset.hs_db, &scratch) != HS_SUCCESS){
			throw runtime_error("Cannot alloc scratch");
		}
	}

	hs_stream_t* stream(const stream_id& sid, const regex_ruleset& ruleset){
		hs_stream_t*& matcher = streams[sid];
		if (matcher == nullptr && hs_open_stream(ruleset.hs_db, 0, &matcher) != HS_SUCCESS){
			streams.erase(sid);
			throw runtime_error("Cannot open stream match on hyperscan");
		}
		return matcher;
	}

	void close(const stream_id& sid){
		const auto found = streams.find(sid);
		if (found == streams.end()) return;
		_close(found->second);
		streams.erase(found);
	}

	// Everything, for patterns no longer in force.
	void clear(){
		for (const auto& [_, matcher] : streams) _close(matcher);
		streams.clear();
		hs_free_scratch(scratch);
		scratch = nullptr;
	}

	private:
	void _close(hs_stream_t* matcher){
		if (hs_close_stream(matcher, scratch, nullptr, nullptr) != HS_SUCCESS){
			cerr << "[error] [matchers.close] Error closing the stream matcher (hs)" << endl;
		}
	}
};

}}
#endif // STREAM_CTX_CPP
