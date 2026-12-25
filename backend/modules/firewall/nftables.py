"""The plain-nftables firewall, in tables of firegex's own.

**Everything here is named `fgex_`, and that is not only cosmetic.** This module used to
write into the tables called `filter` and `mangle` — the ones `iptables-nft` claims —
putting base chains named INPUT and FORWARD beside iptables' own and setting their
policy. Two things went wrong with that, and both were reported from real hosts:

* **iptables stops working.** `iptables-nft` refuses a whole table as soon as it holds
  one rule it cannot express in its own format, and the first thing this module writes
  is a native `ct state` match — iptables stores that as an `xt` match blob instead. From
  then on `iptables -L`, `iptables-save` and everything built on them answer
  ``table `filter' is incompatible, use 'nft' tool``, on a box where Docker, ufw,
  fail2ban or the organisers' own scripts are the ones asking. It took nothing exotic to
  trigger: `allow_established` and `drop_invalid` are the two settings that write `ct
  state`, and both are on in any sane configuration.
* **Stopping firegex opened the host.** `reset()` set the policy of `filter INPUT` back
  to `accept`, and that chain belonged to the *administrator*: a host carrying a
  default-deny policy had it quietly removed the moment the firegex firewall was
  disabled.

Owning the tables fixes both by construction: a base chain carries its own policy
wherever it lives, so default-deny is expressed exactly as before, and a `drop` is
terminal no matter which table's chain reached it. What changes is that firegex now
*adds* a layer instead of taking over somebody else's — an `accept` here means "firegex
does not block this", never "nothing else will", which is what it already meant in
practice. Everything installed is visible under one prefix and removed by deleting two
tables per family.

One thing did change, and `dnat_rules` is what puts it back: sharing iptables' own
`FORWARD` chain, traffic Docker or podman accepted never met firegex's policy, while a
chain of our own is evaluated on its own — so a drop policy dropped every connection to a
published container port, every connection between two containers and every one a
container made to the outside. `allow_dnat` (on by default) leaves that traffic, when no
rule of ours matched it, to the container runtime's rules as it always was.
"""

from modules.firewall.models import FirewallSettings, Action, Rule, Protocol, Mode, Table
from utils import (NFTableManager, ip_family, is_ip_parse, nft_field, nft_match, nft_meta,
                   nftables_int_to_json)

FAMILIES = ("ip", "ip6")
ACCEPT = {"accept": None}
DROP = {"drop": None}


def _rule(family: str, table: str, chain: str, *expr: dict) -> dict:
    return {"add": {"rule": {"family": family, "table": table, "chain": chain,
                             "expr": list(expr)}}}


#: The bridges a container runtime forwards through: Docker's default one and its user
#: networks (`br-<id>`), and podman's. Traffic arriving from one of them is a container
#: talking — to another container, or out — and iptables' `FORWARD`, where Docker and
#: podman accept it, is where firegex's rules used to sit too.
CONTAINER_BRIDGES = ("docker0", "br-*", "docker_gwbridge", "podman*", "cni-podman*")

#: Where a rule's `table` — which is the operator's word, stored in the database and
#: shown in the interface — actually lands. The two are deliberately not the same string
#: any more: "filter" and "mangle" describe what a rule *does*, and used to double as the
#: name of somebody else's table.
NFT_TABLES = {
    Table.FILTER: "fgex_filter",
    Table.MANGLE: "fgex_mangle",
}


class FiregexTables(NFTableManager):
    rules_chain_in = "fgex_rules_in"
    rules_chain_out = "fgex_rules_out"
    rules_chain_fwd = "fgex_rules_fwd"
    filter_table = NFT_TABLES[Table.FILTER]
    mangle_table = NFT_TABLES[Table.MANGLE]

    #: The base chains, and the one rules chain each of them hands over to. Hook and
    #: priority are the same ones the rules used to be evaluated at, so what reaches a
    #: rule is unchanged; only the table around it is firegex's.
    base_chains = [
        # (table, chain, hook, priority, follows the configured policy, rules chain)
        (filter_table, "fgex_input", "input", 0, True, rules_chain_in),
        (filter_table, "fgex_forward", "forward", 0, True, rules_chain_fwd),
        (filter_table, "fgex_output", "output", 0, False, rules_chain_out),
        (mangle_table, "fgex_prerouting", "prerouting", -150, False, rules_chain_in),
        (mangle_table, "fgex_postrouting", "postrouting", -150, False, rules_chain_out),
    ]

    #: The rules chains, and which table each lives in. `fgex_rules_fwd` is filter-only:
    #: mangle has no forward hook in this layout, which is why a mangle rule in forward
    #: mode is refused by the router before it gets here.
    rules_chains = [
        (filter_table, rules_chain_in), (filter_table, rules_chain_out),
        (filter_table, rules_chain_fwd),
        (mangle_table, rules_chain_in), (mangle_table, rules_chain_out),
    ]

    def _skeleton(self, policy: str):
        """Everything that has to exist before a single rule can be added.

        The base chains are flushed and re-pointed rather than inspected for a jump that
        may already be there. Each holds exactly one rule and nothing else, so rebuilding
        is shorter than checking and cannot leave a duplicate behind; the version that
        checked had to, because the chain belonged to iptables and emptying it was not
        firegex's to do.
        """
        for family in FAMILIES:
            for table in (self.filter_table, self.mangle_table):
                yield {"add": {"table": {"name": table, "family": family}}}
            for table, chain in self.rules_chains:
                yield {"add": {"chain": {"family": family, "table": table, "name": chain}}}
            for table, chain, hook, prio, follows_policy, target in self.base_chains:
                yield {"add": {"chain": {
                    "family": family, "table": table, "name": chain,
                    "type": "filter", "hook": hook, "prio": prio,
                    "policy": policy if follows_policy else Action.ACCEPT,
                }}}
                yield {"flush": {"chain": {"family": family, "table": table, "name": chain}}}
                yield _rule(family, table, chain, {"jump": {"target": target}})

    def init_commands(self, policy: str = Action.ACCEPT,
                      opt: FirewallSettings | None = None) -> list[dict]:
        """The chains, and in them the rules the settings stand for."""
        commands = list(self._skeleton(policy))
        if opt is not None:
            commands += [
                _rule(family, self.filter_table, chain, *expr)
                for family in FAMILIES for chain, *expr in self._settings_rules(family, opt)
            ]
        return commands

    def _settings_rules(self, family: str, opt: FirewallSettings):
        """One `(chain, *expr)` per rule, in the order they are evaluated."""
        v6 = family == "ip6"
        arriving, leaving, crossing = (
            self.rules_chain_in, self.rules_chain_out, self.rules_chain_fwd)
        state = {"ct": {"key": "state"}}

        def udp(field: str, port: int) -> dict:
            return nft_match(nft_field("udp", field), port)

        def to_group(address: str, port: int) -> tuple:
            """Multicast, which arrives with nobody having asked for it."""
            return (arriving, nft_match(nft_field(family, "daddr"), nftables_int_to_json(address)),
                    udp("dport", port), ACCEPT)

        if opt.allow_loopback:
            yield leaving, nft_match(nft_meta("oif"), "lo"), ACCEPT
            yield arriving, nft_match(nft_meta("iif"), "lo"), ACCEPT
        if opt.allow_established:
            for chain in (arriving, crossing):
                yield chain, nft_match(state, ["related", "established"], "in"), ACCEPT
        if opt.drop_invalid:
            yield arriving, nft_match(state, "invalid"), DROP
        if opt.allow_icmp:
            for chain in (arriving, crossing):
                yield chain, nft_match(nft_meta("l4proto"), "ipv6-icmp" if v6 else "icmp"), ACCEPT
        if opt.multicast_dns:
            yield to_group("ff02::fb" if v6 else "224.0.0.251", 5353)
        if opt.allow_upnp:
            yield to_group("ff02::f" if v6 else "239.255.255.250", 1900)
        if opt.allow_dhcp:
            server, client = (547, 546) if v6 else (67, 68)
            yield arriving, udp("sport", server), udp("dport", client), ACCEPT

    def __init__(self):
        # Taking the firewall down is now deleting what firegex owns, nothing more.
        # This used to have to put things *back*: the base chains were the host's, so
        # stopping meant re-adding `filter INPUT` with an accept policy — which silently
        # undid an administrator's default-deny — and flushing the rules chains one by
        # one because deleting the table around them was not an option. `add` before
        # `delete` is there because a batch is atomic and deleting a table that is not
        # there fails the whole thing; adding one that already exists does nothing.
        self._teardown = [
            command
            for family in FAMILIES
            for table in (self.filter_table, self.mangle_table)
            for command in (
                {"add": {"table": {"name": table, "family": family}}},
                {"delete": {"table": {"name": table, "family": family}}},
            )
        ]
        super().__init__(self.init_commands(), self._teardown)

    def intact(self) -> bool:
        """Whether the firewall firegex installed is still in the kernel.

        The input chain of the IPv4 filter table always holds its jump, so it is the one
        place a deleted table and an emptied one both show.
        """
        code, listed, _ = self.raw_cmd({"list": {"chain": {
            "family": "ip", "table": self.filter_table, "name": "fgex_input",
        }}})
        return code == 0 and any("rule" in item for item in listed["nftables"])

    def set(self, srvs:list[Rule], policy:str=Action.ACCEPT, opt:FirewallSettings = None):
        """Replace the whole firewall with this one, or leave the one in force alone.

        **One batch, teardown included.** nft applies a batch whole or not at all, and the
        teardown used to be a batch of its own sent first: when nft then refused a rule —
        an interface name longer than the kernel allows was enough — the old tables were
        already gone and the new ones never arrived. A default-deny firewall became no
        firewall at all, and the watcher putting it back failed the same way every few
        seconds. Sent together, a refusal leaves the previous firewall exactly as it was.
        """
        srvs = list(srvs)
        if policy == Action.REJECT:
            policy = Action.DROP
            srvs.append(Rule(
                proto=Protocol.ANY,
                src="",
                dst="",
                port_src_from=1,
                port_dst_from=1,
                port_src_to=65535,
                port_dst_to=65535,
                action=Action.REJECT,
                mode=Mode.IN,
                table=Table.FILTER
            ))
        
        self.cmd(*self._teardown, *self.init_commands(policy, opt), *self.get_rules(*srvs),
                 *self.dnat_rules(opt))

    def dnat_rules(self, opt: FirewallSettings | None) -> list[dict]:
        """Leave port-forwarded traffic to the rules that forwarded it, when no rule of
        ours has matched it.

        A consequence of owning the base chains that the move to them did not keep. In
        iptables' own `FORWARD` chain, which is where firegex's rules used to be, Docker's
        and podman's accept for a published port came first or came after firegex's jump
        in the same chain — either way, traffic to a container's published port was
        accepted without ever meeting firegex's policy. A base chain of our own is
        evaluated on its own, so with the policy at drop every connection to a published
        container port was dropped, on the CTF box where that is how every service is
        reached. The rules chain still runs first, so a forward rule the operator wrote
        applies to that traffic exactly as before; this only decides what the *policy*
        does with what no rule matched, and the runtime's own chain still decides on its
        own whether it accepts it.
        """
        if opt is None or not opt.allow_dnat:
            return []
        matches = [
            nft_match({"ct": {"key": "status"}}, "dnat", "in"),
            # What the containers send, to each other and out. Leaving only the published
            # ports to the runtime was the first version, and with the policy at drop it
            # cut a web container off from its database on the same bridge, and every
            # container off from the network — neither of which met firegex's policy
            # while its rules lived in iptables' `FORWARD` beside Docker's own accepts.
            *(nft_match(nft_meta("iifname"), bridge) for bridge in CONTAINER_BRIDGES),
        ]
        return [
            _rule(family, self.filter_table, "fgex_forward", match, ACCEPT)
            for family in FAMILIES
            for match in matches
        ]

    def get_rules(self, *srvs: Rule) -> list[dict]:
        """The operator's rules, in their order."""
        return [
            command
            for srv in srvs
            for proto in ((Protocol.UDP, Protocol.TCP) if srv.proto == Protocol.BOTH
                          else (Protocol(srv.proto),))
            for command in self._commands(srv, proto)
        ]

    def _commands(self, srv: Rule, proto: Protocol) -> list[dict]:
        """One rule for one protocol: for the family its addresses are of, or for both."""
        families = FAMILIES
        expr = []
        # On output only the leaving interface exists and on input only the arriving one,
        # so an interface named in either field is read as that one.
        for value, field, iface in (
            (srv.src, "saddr", "oifname" if srv.output_mode else "iifname"),
            (srv.dst, "daddr", "iifname" if srv.input_mode else "oifname"),
        ):
            if value == "":
                continue
            if is_ip_parse(value):
                families = (ip_family(value),)
                expr.append(nft_match(nft_field(ip_family(value), field), nftables_int_to_json(value)))
            else:
                expr.append(nft_match(nft_meta(iface), value))

        if proto != Protocol.ANY:
            ports = [
                nft_match(nft_field(proto.value, field), int(bound), op)
                for field, first, last in (("sport", srv.port_src_from, srv.port_src_to),
                                           ("dport", srv.port_dst_from, srv.port_dst_to))
                if (first, last) != (1, 65535)
                for op, bound in ((">=", first), ("<=", last))
            ]
            # The protocol has to be said by itself when no port says it.
            expr += ports or [nft_match(nft_meta("l4proto"), proto.value)]

        if srv.action == Action.ACCEPT:
            expr.append(ACCEPT)
        elif srv.action == Action.REJECT and not srv.output_mode:
            expr.append({"reject": {}})
        else:
            # A reject too, on the way out: there it is not allowed.
            expr.append(DROP)

        chain = (self.rules_chain_out if srv.output_mode
                 else self.rules_chain_in if srv.input_mode else self.rules_chain_fwd)
        # `srv.table` is the operator's word for what the rule does, kept in the database
        # and in the API; the table it lands in is firegex's. The two were one string until
        # that string was iptables' table.
        table = NFT_TABLES.get(srv.table, self.filter_table)
        return [_rule(family, table, chain, *expr) for family in families]
