#ifndef REGEX_FILTER_CPP
#define REGEX_FILTER_CPP

#include <iostream>
#include "../utils.cpp"
#include <vector>
#include <hs.h>
#include <memory>
#include <atomic>

using namespace std;

namespace Firegex {
namespace Regex {

// The patterns looked for in one direction, compiled into one database. A match says which
// by its place in `codes`, which is how the backend named it.
struct regex_ruleset {
	hs_database_t* hs_db = nullptr;
	vector<string> codes;

	regex_ruleset() = default;
	regex_ruleset(const regex_ruleset&) = delete;
	regex_ruleset& operator=(const regex_ruleset&) = delete;
	~regex_ruleset(){
		hs_free_database(hs_db);
	}
};

/*  Every pattern of the filter. Each arrives as one word: `1` or `0` for whether case
    matters, `C` or `S` for whether the client or the server sends what it looks at, then
    the pattern in hex. */
class RegexRules{
	regex_ruleset from_client, from_server;

	static void compile(regex_ruleset& ruleset, bool is_stream){
		if (ruleset.codes.empty()) return;
		vector<string> patterns;
		vector<unsigned int> flags, ids;
		for (const string& code : ruleset.codes){
			string pattern;
			if (!unhexlify(code.substr(2), pattern)){
				throw runtime_error( "Invalid hex regex encoded value" );
			}
			ids.push_back(patterns.size());
			patterns.push_back(pattern);
			flags.push_back(HS_FLAG_SINGLEMATCH | HS_FLAG_ALLOWEMPTY | (code[0] == '1' ? 0 : HS_FLAG_CASELESS));
		}
		vector<const char*> expressions;
		for (const string& pattern : patterns) expressions.push_back(pattern.c_str());

		hs_compile_error_t *compile_err = nullptr;
		if (
			hs_compile_multi(
				expressions.data(), flags.data(), ids.data(), expressions.size(),
				is_stream ? HS_MODE_STREAM : HS_MODE_BLOCK,
				nullptr, &ruleset.hs_db, &compile_err
			) != HS_SUCCESS
		) {
			const string why = compile_err ? compile_err->message : "unknown error";
			hs_free_compile_error(compile_err);
			throw runtime_error( "Failed to compile hyperscan db: " + why );
		}
	}

	public:
		RegexRules(const vector<string>& codes, bool is_stream){
			for (const string& code : codes){
				if (code.size() < 2 || (code[0] != '0' && code[0] != '1') || (code[1] != 'C' && code[1] != 'S')){
					throw runtime_error( "Invalid pattern code '" + code + "'" );
				}
				(code[1] == 'C' ? from_client : from_server).codes.push_back(code);
			}
			compile(from_client, is_stream);
			compile(from_server, is_stream);
		}

		const regex_ruleset& looking_at(bool is_input) const {
			return is_input ? from_client : from_server;
		}
};

// Atomic, because it is swapped by the updater thread while every queue thread copies
// it per packet. A plain shared_ptr read and reset from two threads at once is a data
// race: the copy can take a reference on a control block the reset has just freed, and
// an operator editing a pattern under load could crash the binary with it.
std::atomic<shared_ptr<const RegexRules>> regex_config;

}}
#endif // REGEX_FILTER_CPP
