
#ifndef NFQUEUE_CLASS_CPP
#define NFQUEUE_CLASS_CPP

#include <libnetfilter_queue/libnetfilter_queue.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <tins/tcp_ip/stream_identifier.h>
#include <libmnl/libmnl.h>
#include <tins/tins.h>
#include <linux/netfilter.h>
#include <functional>
#include <memory>
#include <vector>
#include <iostream>
#include <cerrno>
#include <cstdlib>
#include <cstring>

using namespace std;

namespace Firegex{
namespace NfQueue{

/*  Reads the fail-open policy once, tolerating a missing variable.
    `strcmp(getenv(...), "1")` was the previous spelling, which dereferences a
    null pointer the moment the binary is run without the variable set — by
    hand, or by anything that is not the backend.
    Note that this only drives NFQA_CFG_F_FAIL_OPEN (what the kernel does when
    the queue is full) and the fallback verdict used when a packet cannot be
    parsed; the "what happens when this process is not running at all" half of
    the policy lives in the nftables rules (the `bypass` queue flag). */
inline bool nfqueue_fail_open(){
	static const bool value = [](){
		const char* env = getenv("FIREGEX_NFQUEUE_FAIL_OPEN");
		return env != nullptr && strcmp(env, "1") == 0;
	}();
	return value;
}

enum class FilterAction{ DROP, ACCEPT, MANGLE, NOACTION };
typedef Tins::TCPIP::StreamIdentifier stream_id;

// A packet the kernel is holding, and the one verdict it is owed.
class PktRequest {
	private:
	FilterAction action = FilterAction::NOACTION;
	mnl_socket* nl;
	uint16_t res_id;
	uint32_t packet_id;
	string packet;
	unique_ptr<Tins::PDU> ip;
	size_t header_size = 0;
	bool rewritten = false;

	public:
	const bool is_ipv6;
	const bool is_input;
	Tins::IP* ipv4 = nullptr;
	Tins::IPv6* ipv6 = nullptr;
	Tins::TCP* tcp = nullptr;
	Tins::UDP* udp = nullptr;
	stream_id sid;

	PktRequest(const char* payload, size_t plen, mnl_socket* nl, nfgenmsg *nfg, nfqnl_msg_packet_hdr *ph, bool is_input):
		nl(nl), res_id(nfg->res_id), packet_id(ph->packet_id), packet(payload, plen),
		is_ipv6((payload[0] & 0xf0) == 0x60), is_input(is_input)
	{
		const uint8_t* raw = reinterpret_cast<const uint8_t*>(packet.data());
		if (is_ipv6){
			ip.reset(ipv6 = new Tins::IPv6(raw, plen));
			sid = stream_id::make_identifier(*ipv6);
		}else{
			ip.reset(ipv4 = new Tins::IP(raw, plen));
			sid = stream_id::make_identifier(*ipv4);
		}
		tcp = ip->find_pdu<Tins::TCP>();
		if (tcp == nullptr) udp = ip->find_pdu<Tins::UDP>();

		const Tins::PDU* carried = l4()->inner_pdu();
		const size_t size = ip->size(), data_size = carried ? carried->size() : 0;
		if (size > packet.size() || data_size > size){
			throw Tins::malformed_packet();
		}
		header_size = size - data_size;
		debug("NEW_PACKET");
	}

	// What the packet carries, as it arrived.
	string data(){
		return packet.substr(header_size);
	}

	// Whether the checksum of what it carries is wrong, which its receiver would throw it
	// away for.
	bool corrupted(){
		if (udp && !is_ipv6 && udp->checksum() == 0) return false; // none was sent
		uint64_t sum = tcp ? IPPROTO_TCP : IPPROTO_UDP;
		const auto add = [&](const uint8_t* data, size_t size){
			for (; size > 1; data += 2, size -= 2) sum += (data[0] << 8) | data[1];
			if (size) sum += data[0] << 8;
		};
		const auto add_address = [&](const auto& address){
			const vector<uint8_t> raw(address.begin(), address.end());
			add(raw.data(), raw.size());
		};
		if (is_ipv6){
			add_address(ipv6->src_addr());
			add_address(ipv6->dst_addr());
		}else{
			for (const uint32_t address: {uint32_t(ipv4->src_addr()), uint32_t(ipv4->dst_addr())}){
				add(reinterpret_cast<const uint8_t*>(&address), sizeof(address));
			}
		}
		const size_t start = header_size - l4()->header_size(), size = packet.size() - start;
		sum += size;
		add(reinterpret_cast<const uint8_t*>(packet.data()) + start, size);
		while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
		return sum != 0xffff;
	}

	// The metadata a filter is allowed to know about the layers below it. Read-only by
	// construction: these are copies pulled out of the headers, and there is no way
	// back from them to the bytes they came from.
	string src_ip(){
		return is_ipv6 ? ipv6->src_addr().to_string() : ipv4->src_addr().to_string();
	}

	string dst_ip(){
		return is_ipv6 ? ipv6->dst_addr().to_string() : ipv4->dst_addr().to_string();
	}

	uint16_t src_port(){
		return tcp ? tcp->sport() : udp ? udp->sport() : 0;
	}

	uint16_t dst_port(){
		return tcp ? tcp->dport() : udp ? udp->dport() : 0;
	}

	FilterAction get_action(){
		return action;
	}

	void accept(){
		decide(rewritten ? FilterAction::MANGLE : FilterAction::ACCEPT);
	}

	void drop(){
		decide(FilterAction::DROP);
	}

	// Close the connection at the end this packet is going to: it is delivered as a reset,
	// without what it carried, nor anything that end might ignore it for.
	void reject(){
		tcp->set_flag(Tins::TCP::RST, 1);
		while (!tcp->options().empty()){
			tcp->remove_option(Tins::TCP::OptionTypes(tcp->options().front().option()));
		}
		if (is_ipv6) ipv6->hop_limit(64);
		else ipv4->ttl(64);
		strip();
	}

	// Deliver the segment without what it carried, nor the end of the stream that came after.
	void strip(){
		delete tcp->release_inner_pdu();
		tcp->flags(tcp->flags() & ~(Tins::TCP::FIN | Tins::TCP::PSH));
		decide(FilterAction::MANGLE);
	}

	// A byte marked urgent is taken out of the stream by the receiver's kernel, and read as
	// part of it by the filter: `NEE`, an urgent `x` and `DLE` were two different things.
	// Unmarked, it is the same stream to both.
	void in_band(){
		if (!tcp->get_flag(Tins::TCP::URG)) return;
		tcp->set_flag(Tins::TCP::URG, 0);
		tcp->urg_ptr(0);
		rewritten = true;
	}

	private:

	Tins::PDU* l4(){
		if (tcp) return tcp;
		if (udp) return udp;
		return ip.get();
	}

	void debug([[maybe_unused]] const char* what){
		#ifdef PKTDEBUG
		if (tcp){
			cerr << "[DEBUG] " << what << (is_input ? " -> IN" : " <- OUT")
				 << " [SIZE: " << packet.size() - header_size << "] [SEQ: " << tcp->seq()
				 << "] [ACK: " << tcp->ack_seq() << "] [WIN: " << tcp->window()
				 << "] [FLAGS: " << tcp->flags() << "]" << endl;
		}
		#endif
	}

	void decide(FilterAction verdict){
		if (action != FilterAction::NOACTION){
			throw invalid_argument("The packet already has a verdict");
		}
		action = verdict;
		if (action == FilterAction::MANGLE){
			auto data = ip->serialize();
			packet.assign(reinterpret_cast<const char*>(data.data()), data.size());
			debug("MANGLED");
		}
		/*  This used to be a VLA sized on the (attacker influenced) packet
		    length, which overflows the worker stack as soon as a packet is large.
		    A thread_local buffer keeps the allocation off the stack while still
		    avoiding a malloc per packet. */
		static thread_local vector<char> verdict_buffer;
		const size_t needed = MNL_SOCKET_BUFFER_SIZE + packet.size();
		if (verdict_buffer.size() < needed){
			verdict_buffer.resize(needed);
		}
		struct nlmsghdr *nlh_verdict = nfq_nlmsg_put(verdict_buffer.data(), NFQNL_MSG_VERDICT, ntohs(res_id));
		if (action == FilterAction::MANGLE){
			nfq_nlmsg_verdict_put_pkt(nlh_verdict, packet.data(), packet.size());
		}
		nfq_nlmsg_verdict_put(nlh_verdict, ntohl(packet_id), action == FilterAction::DROP ? NF_DROP : NF_ACCEPT);
		if (mnl_socket_sendto(nl, nlh_verdict, nlh_verdict->nlmsg_len) < 0) {
			throw runtime_error( "mnl_socket_send" );
		}
	}

};

const size_t NFQUEUE_BUFFER_SIZE = 0xffff + (MNL_SOCKET_BUFFER_SIZE/2);

/*  One netlink queue. Packets are read from it on one thread and may be given their
    verdict on any other: `handle` takes ownership of the PktRequest it is given. */
class NfQueue {
	public:
	typedef function<void(PktRequest*)> packet_handler;

	private:
	mnl_socket* nl = nullptr;
	unsigned int portid;
	vector<char> buffer = vector<char>(NFQUEUE_BUFFER_SIZE);
	packet_handler handle;

	public:
	const uint16_t queue_num;

	NfQueue(uint16_t queue_num, packet_handler handle): handle(std::move(handle)), queue_num(queue_num) {
		nl = mnl_socket_open(NETLINK_NETFILTER);
		if (nl == nullptr) { throw runtime_error( "mnl_socket_open" );}
		try{
			_bind();
		}catch(...){
			mnl_socket_close(nl);
			throw;
		}
	}

	NfQueue(const NfQueue&) = delete;
	NfQueue& operator=(const NfQueue&) = delete;

	~NfQueue() {
		_send_config_cmd(NFQNL_CFG_CMD_UNBIND);
		mnl_socket_close(nl);
	}

	void handle_next_packet(){
		ssize_t ret = _recv_packet();
		if (ret == -1) {
			throw runtime_error( "mnl_socket_recvfrom" );
		}
		ret = mnl_cb_run(buffer.data(), ret, 0, portid, _real_queue_cb, this);
		if (ret <= 0){
			cerr << "[error] [NfQueue.handle_next_packet] mnl_cb_run error with: " << ret << endl;
			throw runtime_error( "mnl_cb_run error!" );
		}
	}

    private:

	void _bind(){
		if (mnl_socket_bind(nl, 0, MNL_SOCKET_AUTOPID) < 0) {
			throw runtime_error( "mnl_socket_bind" );
		}
		portid = mnl_socket_get_portid(nl);

		if (_send_config_cmd(NFQNL_CFG_CMD_BIND) < 0) {
			throw runtime_error( "mnl_socket_send" );
		}
		//TEST if BIND was successful
		if (_send_config_cmd(NFQNL_CFG_CMD_NONE) < 0) { // SEND A NONE command to generate an error meessage
			throw runtime_error( "mnl_socket_send" );
		}
		if (_recv_packet() == -1) { //RECV the error message
			throw runtime_error( "mnl_socket_recvfrom" );
		}

		struct nlmsghdr *nlh = (struct nlmsghdr *) buffer.data();
		if (nlh->nlmsg_type != NLMSG_ERROR) {
			throw runtime_error( "unexpected packet from kernel (expected NLMSG_ERROR packet)" );
		}
		//nfqnl_msg_config_cmd
		nlmsgerr* error_msg = (nlmsgerr *)mnl_nlmsg_get_payload(nlh);

		// error code taken from the linux kernel:
		// https://elixir.bootlin.com/linux/v5.18.12/source/include/linux/errno.h#L27
		constexpr int KERNEL_ENOTSUPP = 524; /* Operation is not supported */

		if (error_msg->error != -KERNEL_ENOTSUPP && error_msg->error != -EOPNOTSUPP) {
			throw invalid_argument( "queueid is already busy" );
		}
		//END TESTING BIND

		/*  Room for as many packets as the queue may hold (1024 unless told otherwise),
		    each as large as it can be. The default holds three of those, and one that does
		    not fit is refused by the kernel the way one past the end of the queue is: with
		    fail-open on, a write of a few hundred kilobytes was mostly never looked at. It
		    is a ceiling, and the pages are the packets' own. */
		const int receive_buffer = 64 << 20;
		if (setsockopt(mnl_socket_get_fd(nl), SOL_SOCKET, SO_RCVBUFFORCE, &receive_buffer, sizeof(receive_buffer)) < 0) {
			cerr << "[warn] [NfQueue] cannot enlarge the queue's buffer: a burst of traffic may meet the fail-open policy instead of the filters" << endl;
		}

		nlh = nfq_nlmsg_put(buffer.data(), NFQNL_MSG_CONFIG, queue_num);
		nfq_nlmsg_cfg_put_params(nlh, NFQNL_COPY_PACKET, 0xffff);
		const uint32_t flags = NFQA_CFG_F_GSO | (nfqueue_fail_open() ? NFQA_CFG_F_FAIL_OPEN : 0);
		mnl_attr_put_u32(nlh, NFQA_CFG_FLAGS, htonl(flags));
		mnl_attr_put_u32(nlh, NFQA_CFG_MASK, htonl(flags));
		if (mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) < 0) {
			throw runtime_error( "mnl_socket_send" );
		}

		/*
		* ENOBUFS is signalled to userspace when packets were lost
		* on kernel side.  In most cases, userspace isn't interested
		* in this information, so turn it off.
		*/
		int tmp = 1;
		mnl_socket_setsockopt(nl, NETLINK_NO_ENOBUFS, &tmp, sizeof(int));
	}

	/*  Issues a plain verdict for a packet we could not build a PktRequest for.
	    Every early return below has to go through this: a packet that is never
	    given a verdict stays pinned in the kernel queue until it fills up. */
	void _send_raw_verdict(uint16_t res_id, uint32_t packet_id, int verdict) {
		char buf[MNL_SOCKET_BUFFER_SIZE];
		struct nlmsghdr *nlh_verdict = nfq_nlmsg_put(buf, NFQNL_MSG_VERDICT, ntohs(res_id));
		nfq_nlmsg_verdict_put(nlh_verdict, ntohl(packet_id), verdict);
		if (mnl_socket_sendto(nl, nlh_verdict, nlh_verdict->nlmsg_len) < 0) {
			cerr << "[error] [NfQueue._send_raw_verdict] failed to send the verdict" << endl;
		}
	}

	/*  Nothing here may answer MNL_CB_ERROR or throw: that aborts mnl_cb_run(), or
	    unwinds through libmnl's C frames and kills the process. A single unexpected
	    message must never be able to take the interceptor down, because the nftables
	    rules outlive the process. */
	static int _real_queue_cb(const nlmsghdr *nlh, void *self) {
		static_cast<NfQueue*>(self)->_on_message(nlh);
		return MNL_CB_OK;
	}

	void _on_message(const nlmsghdr *nlh) {
		//Extract attributes from the nlmsghdr
		nlattr *attr[NFQA_MAX+1] = {};
		if (nfq_nlmsg_parse(nlh, attr) < 0) {
			cerr << "[error] [NfQueue._on_message] problems parsing" << endl;
			return;
		}
		if (attr[NFQA_PACKET_HDR] == nullptr) {
			// Without the header there is no packet id, so there is nothing to
			// answer: just skip the message.
			cerr << "[error] [NfQueue._on_message] packet header not set" << endl;
			return;
		}

		struct nfqnl_msg_packet_hdr *ph = (nfqnl_msg_packet_hdr*) mnl_attr_get_payload(attr[NFQA_PACKET_HDR]);
		struct nfgenmsg *nfg = (nfgenmsg *)mnl_nlmsg_get_payload(nlh);

		// A packet we cannot inspect follows the service's fail-open policy
		// instead of being silently let through.
		auto cannot_inspect = [&](const string& why){
			cerr << "[error] [NfQueue._on_message] " << why << ", applying the fail-open policy" << endl;
			_send_raw_verdict(nfg->res_id, ph->packet_id, nfqueue_fail_open() ? NF_ACCEPT : NF_DROP);
		};

		if (attr[NFQA_MARK] == nullptr) {
			return cannot_inspect("mark not set");
		}

		const uint16_t plen = attr[NFQA_PAYLOAD] ? mnl_attr_get_payload_len(attr[NFQA_PAYLOAD]) : 0;
		if (plen == 0) {
			cerr << "[error] [NfQueue._on_message] empty payload" << endl;
			return _send_raw_verdict(nfg->res_id, ph->packet_id, NF_ACCEPT);
		}

		/*  A netlink attribute carries 65531 bytes, and a packet can be a little longer:
		    NFQA_CAP_LEN then reports the real length. Parsing a truncated packet yields a
		    wrong view of the stream and re-injecting one would corrupt the connection, so
		    treat it like any other packet we cannot inspect. The rules clamp the segment
		    size of the connections they see open so that this does not come up
		    (`MAX_SEGMENT` in nftables.py). */
		if (attr[NFQA_CAP_LEN] != nullptr) {
			const uint32_t cap_len = ntohl(mnl_attr_get_u32(attr[NFQA_CAP_LEN]));
			if (cap_len > plen) {
				return cannot_inspect("truncated packet (" + to_string(plen) + " of " + to_string(cap_len) + " bytes)");
			}
		}

		const bool is_input = ntohl(mnl_attr_get_u32(attr[NFQA_MARK])) & 0x1; // == 0x1337 that is odd

		/*  libtins throws (Tins::malformed_packet & friends) on a malformed ip
		    header, truncated tcp options or bogus ipv6 extension headers, and one
		    crafted packet must not be a way of disabling the firewall. */
		try {
			auto pkt = make_unique<PktRequest>(
				(char *)mnl_attr_get_payload(attr[NFQA_PAYLOAD]), plen, nl, nfg, ph, is_input
			);
			/*  The kernel says when it has not looked at the checksum, and the receiver will:
			    read, a packet it throws away stood in for the one it would get. When it is
			    not filled in yet — anything sent on this host — it cannot be wrong either. */
			const uint32_t info = attr[NFQA_SKB_INFO] ? ntohl(mnl_attr_get_u32(attr[NFQA_SKB_INFO])) : 0;
			if ((info & NFQA_SKB_CSUM_NOTVERIFIED) && !(info & NFQA_SKB_GSO)
				&& (pkt->tcp || pkt->udp) && pkt->corrupted()) return pkt->drop();
			handle(pkt.release());
		} catch (const std::exception& e) {
			cannot_inspect(string("cannot parse the packet: ") + e.what());
		} catch (...) {
			cannot_inspect("cannot parse the packet (unknown error)");
		}
    }

    ssize_t _send_config_cmd(nfqnl_msg_config_cmds cmd){
		struct nlmsghdr *nlh = nfq_nlmsg_put(buffer.data(), NFQNL_MSG_CONFIG, queue_num);
		nfq_nlmsg_cfg_put_cmd(nlh, AF_INET, cmd);
		return mnl_socket_sendto(nl, nlh, nlh->nlmsg_len);
	}

	/*  Retries the errors that simply mean "this message is gone, carry on".
	    ENOBUFS signals kernel side packet loss, ENOSPC is what libmnl reports
	    for a netlink message too big for our buffer (reachable with GSO super
	    packets) and EINTR is just a signal. Treating any of them as fatal used
	    to abort the whole interceptor. */
	ssize_t _recv_packet(){
		for(;;){
			ssize_t ret = mnl_socket_recvfrom(nl, buffer.data(), buffer.size());
			if (ret >= 0){
				return ret;
			}
			switch (errno) {
				case EINTR:
					continue;
				case ENOBUFS:
					cerr << "[warning] [NfQueue._recv_packet] the kernel dropped packets (ENOBUFS)" << endl;
					continue;
				case ENOSPC:
				case EMSGSIZE:
					cerr << "[warning] [NfQueue._recv_packet] netlink message too big for the buffer, skipped" << endl;
					continue;
				default:
					return -1;
			}
		}
	}

};

uint32_t hash_stream_id(const stream_id &sid) {
    uint32_t addr_hash = 0;
    const uint32_t* min_addr = reinterpret_cast<const uint32_t*>(sid.min_address.data());
    const uint32_t* max_addr = reinterpret_cast<const uint32_t*>(sid.max_address.data());
    addr_hash ^= min_addr[0] ^ min_addr[1] ^ min_addr[2] ^ min_addr[3];
    addr_hash ^= max_addr[0] ^ max_addr[1] ^ max_addr[2] ^ max_addr[3];

    uint32_t ports = (static_cast<uint32_t>(sid.min_address_port) << 16) | sid.max_address_port;
    
    uint32_t hash = addr_hash ^ ports;
    
    hash *= 0x9e3779b9;
    
    return hash;
}

}}
#endif // NFQUEUE_CLASS_CPP
