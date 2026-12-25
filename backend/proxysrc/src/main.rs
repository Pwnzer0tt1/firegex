use std::net::SocketAddr;
use std::process::exit;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use fgex_proxy::control::serve_stdin;
use fgex_proxy::filter::{ChainHandle, FilterChain};
use fgex_proxy::proxy::{Onward, Proxy, ProxyConfig, Published, Targets, TlsSetup, Upstream};
use fgex_proxy::quic::{QuicConfig, QuicManager, QuicSetup};
use fgex_proxy::relays::Relays;
use fgex_proxy::spec::parse_filters;
use fgex_proxy::transparent::probe_capability;
use fgex_proxy::udp::UdpManager;

/// How often the engine reports its connection counters. One short line, so the cost is
/// nothing; the first is sent immediately so a freshly started service has a baseline
/// rather than an unknown for the first interval.
const STATS_INTERVAL: Duration = Duration::from_secs(2);

/// Say why the engine cannot start, and stop. The backend repeats the last `[fatal]` line
/// to the operator, so this is the sentence they read. Written straight to stderr, unlike
/// everything on the datapath: it has to be there before the exit.
fn fatal(why: impl std::fmt::Display) -> ! {
    eprintln!("[fatal] [main] {why}");
    exit(1);
}

/// What was asked for, or the reason it cannot be had as the last thing this process says.
trait OrFatal<T> {
    fn or_fatal(self) -> T;
}

impl<T, E: std::fmt::Display> OrFatal<T> for Result<T, E> {
    fn or_fatal(self) -> T {
        self.unwrap_or_else(|why| fatal(why))
    }
}

fn env_or_exit(key: &str) -> String {
    std::env::var(key).map_err(|_| format!("{key} is required")).or_fatal()
}

fn env_flag(key: &str) -> bool {
    matches!(
        std::env::var(key).unwrap_or_default().trim(),
        "1" | "true" | "yes"
    )
}

fn env_number<T: std::str::FromStr>(key: &str) -> Option<T> {
    std::env::var(key).ok()?.trim().parse().ok()
}

/// The entries of a comma-separated list, none of them empty. Absent is an empty list.
fn env_list(key: &str) -> Vec<String> {
    std::env::var(key)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_addr(key: &str, raw: &str) -> SocketAddr {
    raw.trim()
        .parse()
        .map_err(|e| format!("{key}='{raw}' is not a valid address: {e}"))
        .or_fatal()
}

/// The certificate and key this service terminates with, read once.
///
/// Read rather than passed: a certificate on a command line or in an environment dump is
/// a certificate in a log somewhere. Both edges that need it — TLS over TCP and QUIC —
/// ask for the same pair, so it is read here and handed to whichever wants it.
fn read_material() -> Result<Option<(String, String)>, String> {
    let cert_path = std::env::var("FGEX_PROXY_TLS_CERT").ok();
    let key_path = std::env::var("FGEX_PROXY_TLS_KEY").ok();
    match (cert_path, key_path) {
        (Some(cert), Some(key)) => {
            let certificate =
                std::fs::read_to_string(&cert).map_err(|e| format!("cannot read {cert}: {e}"))?;
            let key =
                std::fs::read_to_string(&key).map_err(|e| format!("cannot read the key: {e}"))?;
            Ok(Some((certificate, key)))
        }
        (None, None) => Ok(None),
        _ => Err("FGEX_PROXY_TLS_CERT and FGEX_PROXY_TLS_KEY go together".to_string()),
    }
}

fn build_tls(material: Option<&(String, String)>, optional: bool) -> Result<TlsSetup, String> {
    let Some((cert, key)) = material else {
        return Ok(TlsSetup { optional, ..TlsSetup::default() });
    };
    Ok(TlsSetup {
        server: Some(fgex_proxy::tls::server_config(cert, key)?),
        // Built whenever this engine terminates anything, and *used* per address: whether a
        // given connection is re-encrypted on the way out is the address's answer
        // (`Onward`), not the process's. A plain TCP service terminates nothing, so it has
        // no client configuration and never did — which is why none of this reaches it.
        upstream: Some(fgex_proxy::tls::client_config()?),
        optional,
    })
}

/// Answer one regex-debug request and exit, instead of starting a datapath.
///
/// Its own mode rather than a long-running service: the backend asks rarely, an
/// operator's half-written pattern must not be able to affect anything that is
/// carrying traffic, and a process that exits cannot leak scratch space or state
/// between requests.
fn debug_regex() -> ! {
    let request = std::io::read_to_string(std::io::stdin())
        .map_err(|e| format!("cannot read the request: {e}"))
        .or_fatal();
    let response = serde_json::to_string(&fgex_proxy::debug::run(&request))
        .map_err(|e| format!("cannot encode the response: {e}"))
        .or_fatal();
    println!("{response}");
    exit(0);
}

/// How many worker threads the runtime gets.
///
/// `NTHREADS` is what `run.py --threads` sets, and it used to reach only the NFQUEUE
/// binaries — this engine took every core whatever the operator asked for, so the same
/// flag meant one thing on one layer and nothing on the other. It means the same thing
/// on both now. Absent or unparseable is "as many as there are cores", which is tokio's
/// own default and the right answer when nobody has said otherwise.
fn worker_threads() -> usize {
    env_number::<usize>("NTHREADS")
        .filter(|n| *n > 0)
        .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1))
}

fn main() {
    // Built by hand rather than through `#[tokio::main]`, which offers no way to say how
    // many workers it should have.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads())
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the runtime: {e}"))
        .or_fatal();
    runtime.block_on(run());
}

async fn run() {
    // Checked before anything else reads the environment: this mode starts no
    // listener, opens no sockets and touches no rules.
    if std::env::args().any(|a| a == "--debug-regex") {
        debug_regex();
    }

    let listen_raw = env_or_exit("FGEX_PROXY_LISTEN");
    let listen = parse_addr("FGEX_PROXY_LISTEN", &listen_raw);

    // "original" puts one listener in front of every intercepted service; a literal
    // address keeps the simpler one-listener-one-service shape.
    let upstream_raw = env_or_exit("FGEX_PROXY_UPSTREAM");
    let upstream = if matches!(upstream_raw.trim(), "original" | "auto") {
        Upstream::Original
    } else {
        Upstream::Fixed(parse_addr("FGEX_PROXY_UPSTREAM", &upstream_raw))
    };

    // Only the outbound dial needs IP_TRANSPARENT now: the listener is a plain one
    // that traffic is redirected into. Binding a foreign address was a tproxy
    // requirement, and tproxy is gone.
    let spoof_source = env_flag("FGEX_PROXY_SPOOF_SOURCE");

    // Fail here rather than per connection: a missing CAP_NET_ADMIN would otherwise
    // show up only as every service seeing the proxy's address instead of the client's.
    if spoof_source {
        probe_capability(listen.is_ipv6())
            .map_err(|e| {
                format!("transparent mode needs CAP_NET_ADMIN, IP_TRANSPARENT failed: {e}")
            })
            .or_fatal();
    }

    let deadline =
        Duration::from_millis(env_number("FGEX_PROXY_FILTER_TIMEOUT_MS").unwrap_or(2000));
    let connect_timeout =
        Duration::from_millis(env_number("FGEX_PROXY_CONNECT_TIMEOUT_MS").unwrap_or(5000));

    let filters = parse_filters(&std::env::var("FGEX_PROXY_FILTERS").unwrap_or_default())
        .map_err(|e| format!("bad FGEX_PROXY_FILTERS: {e}"))
        .or_fatal();

    // Read before either edge is built: TLS over TCP and QUIC terminate with the same
    // certificate, and a web service speaks both.
    let material = read_material().or_fatal();

    // QUIC is UDP on the wire, so it takes the place of the datagram relays rather than
    // sitting beside them: the same map of one port per protected address, bound by
    // something that terminates instead of something that forwards.
    let quic = env_flag("FGEX_PROXY_QUIC");

    // Whether the TCP listener terminates TLS, and whether it insists on it.
    //
    // `FGEX_PROXY_TLS_OPTIONAL` is what an `http` service sets: one certificate, one
    // chain, and each connection carried as whatever the client opened it with — in the
    // clear on one port and under TLS on another. It also means TLS on TCP and QUIC on
    // UDP live in **one** engine process, which they could not before: the two used to be
    // exclusive here, on the reasoning that a service speaks one or the other, and an
    // HTTP service speaks both.
    let tls_optional = env_flag("FGEX_PROXY_TLS_OPTIONAL");
    // Absent, the old rule: a certificate means terminate, unless this is a QUIC service,
    // where the certificate belongs to the QUIC edge and the TCP listener has nothing
    // pointed at it. Said explicitly by anything that wants both.
    let terminate_tls = env_flag("FGEX_PROXY_TLS") || tls_optional || !quic;
    let tls = build_tls(material.as_ref().filter(|_| terminate_tls), tls_optional).or_fatal();

    // Stamped on every socket this engine opens towards a service, so the rules that
    // intercept that service can tell our own dial from the traffic they are meant to
    // catch. Read once: the UDP relays need the same mark as the TCP path.
    let self_mark = std::env::var("FGEX_PROXY_SELF_MARK")
        .ok()
        .and_then(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).ok())
        .or(Some(fgex_proxy::transparent::SELF_MARK));

    // Read once and shared by both paths: TCP connections and UDP flows are the same
    // resource being defended, and two numbers meaning "how much of it may be spent"
    // would be two things to keep in step.
    let max_connections = env_number("FGEX_PROXY_MAX_CONNECTIONS").unwrap_or(0);
    let over_limit_forwards = env_flag("FGEX_PROXY_OVER_LIMIT_FORWARD");
    // In seconds, because that is the unit an operator thinks in for "how long may a
    // connection say nothing". Zero and absent both mean off.
    let first_byte_timeout = env_number("FGEX_PROXY_FIRST_BYTE_TIMEOUT")
        .filter(|secs| *secs > 0)
        .map(Duration::from_secs);

    // Opened once for the process and shared by every path that reconstructs something:
    // the interface belongs to the instance, not to a service or a connection.
    let capture = fgex_proxy::capture::Capture::open();

    // Where each published address sends its traffic, for the ones this engine starts
    // with. `10.0.0.1:443=10.0.0.1:80` reads as "what arrives at the first is the
    // service at the second" — an address published on a port the service does not
    // listen on. Absent, and for every address not named, the answer is the address
    // itself, which is what transparent means and what every service had before.
    //
    // `<address>|<edge>|<onward>=<service>`, and every part after the address optional: the
    // edge says what is spoken there, the word after it what is spoken to the service, and
    // the last where the service is.
    let targets = Arc::new(Targets::default());
    for entry in env_list("FGEX_PROXY_TARGETS") {
        let (address, target) = match entry.split_once('=') {
            Some((address, target)) => (address, Some(target.trim())),
            None => (entry.as_str(), None),
        };
        let mut words = address.split('|').map(str::trim);
        let public = parse_addr("FGEX_PROXY_TARGETS", words.next().unwrap_or_default());
        let what = Published::parse(words.next(), words.next(), target)
            .map_err(|e| format!("FGEX_PROXY_TARGETS: {e}"))
            .or_fatal();
        eprintln!("[info] [main] {public} {what}");
        targets.publish(public, what);
    }

    let cfg = ProxyConfig {
        listen,
        upstream,
        spoof_source,
        connect_timeout,
        tls,
        // `None` simply means nothing is watching, which is the ordinary case.
        capture: capture.clone(),
        // Zero means no limit, which is what it was before there was one. The backend
        // always sends a value; the default here is for anyone running the engine by
        // hand, where a surprise limit would be worse than none.
        max_connections,
        over_limit_forwards,
        first_byte_timeout,
        self_mark,
        targets: Arc::clone(&targets),
    };
    let chain = ChainHandle::new(FilterChain::new(filters, deadline));
    let proxy = Proxy::bind(cfg, chain.clone())
        .await
        .map_err(|e| format!("cannot bind {listen}: {e}"))
        .or_fatal();

    // Handshake, in the shape the other engines use (`QUEUE <n>` from cppregex):
    // one machine-readable line on stdout, so the caller can pass port 0 and learn
    // which port it actually got. Everything descriptive goes to stderr.
    let bound = proxy.local_addr().unwrap();
    // Taken before the UDP relays are built: they share it, so one service reports one
    // pair of numbers whichever half of it the traffic arrived on.
    let counters = proxy.stats();

    fgex_proxy::report::reply(format!("PORT {}", bound.port()));
    eprintln!(
        "[info] [main] listening on {bound} -> {upstream_raw} \
         (spoof_source={spoof_source})"
    );

    // The relays this service's addresses get, bound at startup and added to on demand.
    // Which kind is not a per-address choice: a service speaks QUIC or it speaks
    // datagrams, and the one it speaks is what every one of its addresses gets.
    let relays = if quic {
        let (cert, key) = material
            .as_ref()
            .ok_or(
                "a QUIC service needs a certificate: QUIC carries TLS 1.3 inside it, and \
                 terminating it is the only way a filter sees anything",
            )
            .or_fatal();
        let setup = Arc::new(QuicSetup::build(cert, key).or_fatal());
        eprintln!(
            "[info] [main] QUIC terminated here; each client's own protocols are offered \
             to the service"
        );
        Relays::Quic(QuicManager::new(
            chain.clone(),
            QuicConfig {
                setup,
                capture: capture.clone(),
                self_mark,
                spoof_source,
                max_connections,
                over_limit_forwards,
                first_byte_timeout,
                connect_timeout,
                // The default for a relay that was added without saying; the backend
                // says, per address, on `FGEX_PROXY_UDP` and on `ADD_UDP`.
                upstream: Onward::Same,
            },
            Arc::clone(&counters),
        ))
    } else {
        Relays::Datagram(UdpManager::new(
            chain.clone(),
            self_mark,
            spoof_source,
            max_connections,
            over_limit_forwards,
            Arc::clone(&counters),
        ))
    };

    // UDP, when the backend asks for it: a comma-separated list of protected
    // addresses, one relay each. One socket per address rather than one for all of
    // them, because `SO_ORIGINAL_DST` — which is how the TCP side learns where a
    // connection was headed — is TCP and SCTP only. With the upstream fixed per socket
    // there is nothing to recover.
    //
    // `<address>` or `<address>|<onward>`: what the service behind this one relay speaks.
    // Per relay because a relay is one protected address, and two ports of one service can
    // be reached differently.
    for entry in env_list("FGEX_PROXY_UDP") {
        let mut words = entry.split('|').map(str::trim);
        let upstream = parse_addr("FGEX_PROXY_UDP", words.next().unwrap_or_default());
        let onward = Onward::from_word(words.next())
            .map_err(|e| format!("FGEX_PROXY_UDP: {e}"))
            .or_fatal();
        let port = relays
            .add_relay(upstream, onward)
            .await
            .map_err(|e| format!("cannot bind a UDP relay for {upstream}: {e}"))
            .or_fatal();
        // With what it speaks onward, because that is half of what names a relay: two
        // addresses sending to one service port can want different answers, and each gets a
        // relay of its own.
        fgex_proxy::report::reply(format!("UDP {upstream}|{} {port}", onward.word()));
    }

    // Rulesets and control commands (e.g. ADD_UDP) arrive on stdin from here on.
    // It runs alongside the datapath rather than gating it: traffic must flow
    // before, during and after a rule change or relay addition.
    tokio::spawn(serve_stdin(chain, deadline, relays, targets));

    // Both counters live on the proxy, not on the chain: a chain is replaced wholesale
    // every time a ruleset is pushed, and counters that reset on a rule edit would make
    // the ratio jump for a reason nobody could see.
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(STATS_INTERVAL);
        loop {
            // The first tick fires immediately, which is the point: zero out of zero is
            // a baseline, and "no answer yet" is not.
            tick.tick().await;
            // `live` and `over_limit` ride along with the two that were already here:
            // the backend parses this line as key/value pairs, so a new number costs no
            // protocol. `over_limit` is cumulative on purpose — a service that hit the
            // wall once an hour ago still says so, which is the whole point of a trace.
            // Dropped rather than waited for when the backend is behind: the next one
            // carries the same cumulative numbers two seconds later.
            let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
            fgex_proxy::report::event(format!(
                "STATS seen={} refused={} live={} over_limit={} no_first_byte={}",
                count(&counters.accepted),
                count(&counters.closed_by_filter),
                count(&counters.live),
                count(&counters.over_limit),
                count(&counters.no_first_byte),
            ));
        }
    });

    proxy.serve().await.map_err(|e| format!("accept loop died: {e}")).or_fatal();
}
