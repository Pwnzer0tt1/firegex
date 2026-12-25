#include "regex/regex_rules.cpp"
#include "regex/regexfilter.cpp"
#include "classes/netfilter.cpp"
#include <syncstream>
#include <sstream>
#include <iostream>

using namespace std;
using namespace Firegex::Regex;
using namespace Firegex::NfQueue;

// One line on stdin is one configuration: the codes of its patterns, separated by spaces.
void config_updater (bool stream_mode){
	string line;
	while (getline(cin, line)){
		istringstream words(line);
		vector<string> codes;
		for (string code; words >> code;) codes.push_back(code);
		try{
			regex_config.store(make_shared<const RegexRules>(codes, stream_mode));
			cerr << "[info] [updater] " << codes.size() << " patterns in force" << endl;
			osyncstream(cout) << "ACK OK" << endl;
		}catch(const std::exception& e){
			cerr << "[error] [updater] Failed to build new configuration!" << endl;
			osyncstream(cout) << "ACK FAIL " << e.what() << endl;
		}
	}
	cerr << "[fatal] [updater] the backend closed the configuration" << endl;
	exit(EXIT_FAILURE);
}

int main(){
	// Patterns follow a TCP stream from one segment to the next; a datagram is complete in
	// itself. Hyperscan compiles for one or the other.
	const char* matchmode = getenv("MATCH_MODE");
	const bool stream_mode = matchmode == nullptr || strcmp(matchmode, "block") != 0;
	const size_t n_threads = thread_count();

	regex_config.store(make_shared<const RegexRules>(vector<string>(), stream_mode));

	MultiThreadQueue<RegexNfQueue> queue(n_threads);
	osyncstream(cout) << "QUEUE " << queue.queue_num() << endl;
	cerr << "[info] [main] Queue: " << queue.queue_num() << " threads assigned: " << n_threads << " stream mode: " << stream_mode << " fail open: " << nfqueue_fail_open() << endl;

	run_queue(queue, [&](){ config_updater(stream_mode); });
}
