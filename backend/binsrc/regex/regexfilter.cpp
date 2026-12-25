#ifndef REGEX_FILTER_CLASS_CPP
#define REGEX_FILTER_CLASS_CPP

#include <hs.h>
#include <syncstream>
#include <iostream>
#include "../classes/netfilter.cpp"
#include "stream_ctx.cpp"
#include "regex_rules.cpp"

using namespace std;

namespace Firegex {
namespace Regex {

using Tins::TCPIP::Stream;

class RegexNfQueue : public NfQueue::Worker {
	shared_ptr<const RegexRules> rules;
	matchers from_client, from_server;

	matchers& looking_at(bool is_input){
		return is_input ? from_client : from_server;
	}

	// Whether `pkt` carries something one of its direction's patterns matches. `scan` is
	// the call into hyperscan that differs between a stream and a datagram.
	template<typename Scan>
	bool matches(Scan scan){
		auto current = regex_config.load();
		if (current != rules){
			from_client.clear();
			from_server.clear();
			rules = std::move(current);
		}
		const regex_ruleset& ruleset = rules->looking_at(pkt->is_input);
		if (ruleset.hs_db == nullptr) return false;
		matchers& state = looking_at(pkt->is_input);
		state.prepare(ruleset);

		int matched = -1;
		const match_event_handler on_match = [](unsigned int id, unsigned long long, unsigned long long, unsigned int, void* matched){
			*static_cast<int*>(matched) = id;
			return 1; // Stop matching
		};
		const hs_error_t err = scan(ruleset, state, on_match, &matched);
		if (err != HS_SUCCESS && err != HS_SCAN_TERMINATED) {
			throw runtime_error("Error while matching with hyperscan: " + to_string(err));
		}
		if (matched < 0) return false;
		osyncstream(cout) << "BLOCKED " << ruleset.codes[matched] << endl;
		return true;
	}

	void filter_tcp(Stream& stream, const string& data) override {
		if (matches([&](const regex_ruleset& ruleset, matchers& state, match_event_handler on_match, int* matched){
			return hs_scan_stream(
				state.stream(pkt->sid, ruleset), data.data(), data.size(), 0, state.scratch, on_match, matched
			);
		})) refuse(stream);
	}

	void filter_udp(const string& data) override {
		if (!data.empty() && matches([&](const regex_ruleset& ruleset, matchers& state, match_event_handler on_match, int* matched){
			return hs_scan(ruleset.hs_db, data.data(), data.size(), 0, state.scratch, on_match, matched);
		})) pkt->drop();
	}

	void forget(const NfQueue::stream_id& sid) override {
		from_client.close(sid);
		from_server.close(sid);
	}
};

}}
#endif // REGEX_FILTER_CLASS_CPP
