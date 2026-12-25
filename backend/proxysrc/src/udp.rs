//! The proxy layer for UDP: relays with transparent source IP preservation.
//!
//! The TCP side of this engine stays invisible in two ways at once: it recovers where
//! the client was originally headed with `SO_ORIGINAL_DST`, and it dials the service
//! *from the client's own address* via `IP_TRANSPARENT`.
//!
//! On UDP:
//! * **`SO_ORIGINAL_DST` is TCP and SCTP only.** The kernel answers `ENOPROTOOPT` for a
//!   UDP socket, so a single listener cannot ask where a datagram was going. This relay
//!   handles it by binding **one socket per protected address**, each with the
//!   upstream already known.
//! * **The client's address is preserved.** The relay dials the upstream service from
//!   the client's own address using `IP_TRANSPARENT` and mark-based policy routing,
//!   keeping source IP transparency on both TCP and UDP.
//!
//! What is kept is everything the filter layer cares about: each client flow is a
//! connection with its own filter state and its own module globals, both directions are
//! inspected.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::task::JoinSet;

use crate::filter::{
    ChainHandle, ChainSessions, ConnectionMeta, Direction, OpenConnection, Verdict, L4,
};
use crate::proxy::{Admitted, ProxyStats};

/// The largest datagram this relay will carry. Comfortably past the practical MTU and
/// past anything a filter is going to be shown in one piece.
const MAX_DATAGRAM: usize = 65_535;

/// How long a client flow with no traffic is kept before its filter state is released.
///
/// UDP has no close to observe, so this is the only thing that ends a flow. Too short
/// and a filter keeping per-stream state forgets mid-conversation; too long and a
/// service under a spoofed-source flood accumulates one session per forged address.
const IDLE: Duration = Duration::from_secs(60);

/// How often idle flows are swept.
const SWEEP: Duration = Duration::from_secs(10);

/// How many of one flow's datagrams may wait for its verdicts. Past it they are dropped,
/// which is what the socket buffer would have done with them: a flow whose filter is slow
/// falls behind on its own, and the budget bounds what it can make this process hold.
const FLOW_QUEUE: usize = 32;

struct Flow {
    /// This flow's datagrams, on their way to be judged and sent on — by a task of the
    /// flow's own, so a slow verdict holds up this client and nobody else.
    ///
    /// The receive loop used to judge every datagram itself, one after the other, for
    /// every client of the address: a filter taking a second over one client's datagram
    /// was a second in which no other client's was even read, and the socket buffer
    /// overflowing behind it dropped theirs.
    to_service: tokio::sync::mpsc::Sender<Vec<u8>>,
    /// When either end last said anything. Shared with the task that carries the answers,
    /// because a flow can live on those alone.
    last_seen: Arc<LastSeen>,
    /// Judging what the client sends, and carrying the answers back. Both end with the flow.
    _tasks: JoinSet<()>,
    /// This flow to the filters, told it is over when the flow goes.
    _connection: OpenConnection,
    /// This flow's place in the service's count of what it is carrying.
    _place: Admitted,
}

/// A moment, in milliseconds since the flow opened.
struct LastSeen {
    since: tokio::time::Instant,
    at_ms: AtomicU64,
}

impl LastSeen {
    fn now() -> Self {
        Self { since: tokio::time::Instant::now(), at_ms: AtomicU64::new(0) }
    }

    fn touch(&self) {
        self.at_ms.store(self.since.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    fn silent_for(&self) -> Duration {
        self.since
            .elapsed()
            .saturating_sub(Duration::from_millis(self.at_ms.load(Ordering::Relaxed)))
    }
}

/// One protected address, relayed.
pub struct UdpRelay {
    listener: Arc<UdpSocket>,
    /// Where this listener's traffic goes. Fixed, which is the whole trick: with the
    /// upstream known up front there is nothing to recover per datagram, and the kernel
    /// option that cannot answer for UDP is never asked.
    upstream: SocketAddr,
    chain: ChainHandle,
    self_mark: Option<u32>,
    pub spoof_source: bool,
    /// How many connections and flows the service may carry at once, counted together
    /// with its TCP connections in `stats.live`. `0` means no limit.
    max_flows: usize,
    /// Whether a flow from a new source past the limit is carried unfiltered rather than
    /// dropped. The operator's choice, the same one the TCP side offers.
    over_limit_forwards: bool,
    /// Shared with the TCP side, so one service reports one pair of numbers and spends one
    /// budget.
    stats: Arc<ProxyStats>,
}

impl UdpRelay {
    /// Bind a listener for one protected address. Port 0 lets the kernel choose, and
    /// [`UdpRelay::local_addr`] reports what it chose.
    #[allow(clippy::too_many_arguments)]
    pub async fn bind(
        listen: SocketAddr,
        upstream: SocketAddr,
        chain: ChainHandle,
        self_mark: Option<u32>,
        spoof_source: bool,
        max_flows: usize,
        over_limit_forwards: bool,
        stats: Arc<ProxyStats>,
    ) -> io::Result<Self> {
        let listener = UdpSocket::bind(listen).await?;
        Ok(Self {
            listener: Arc::new(listener),
            upstream,
            chain,
            self_mark,
            spoof_source,
            max_flows,
            over_limit_forwards,
            stats,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Relay forever.
    ///
    /// Nothing one flow does may end this loop: a datagram that cannot be forwarded
    /// costs that datagram, and a filter that refuses one costs that one too. The
    /// listener outliving every flow is the same property the TCP side has.
    pub async fn serve(self) -> io::Result<()> {
        let mut flows: HashMap<SocketAddr, Flow> = HashMap::new();
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let mut sweep = tokio::time::interval(SWEEP);
        sweep.tick().await;

        loop {
            let (len, client) = tokio::select! {
                received = self.listener.recv_from(&mut buf) => match received {
                    Ok(pair) => pair,
                    // A per-datagram error (an ICMP port-unreachable landing on the
                    // socket, most often) must not end the relay.
                    Err(e) => {
                        crate::diag_throttled!("[warn] [udp] failed receives", 5, 10, "[warn] [udp] receive failed: {e}");
                        continue;
                    }
                },
                // The only thing that ends a UDP flow: there is no close to observe. Without
                // it a service would accumulate one set of filter state — and, for a Python
                // filter, one set of module globals — per client address for as long as it
                // ran.
                _ = sweep.tick() => {
                    flows.retain(|_, flow| flow.last_seen.silent_for() <= IDLE);
                    continue;
                }
            };

            let flow = match flows.get_mut(&client) {
                Some(flow) => flow,
                None => {
                    // The cheapest attack there is, and it was unbounded: a flow is
                    // created per *source address*, a datagram's source is not verified
                    // by any handshake, and a flow holds a socket, a task and a set of
                    // filter sessions for `IDLE` after the last datagram. Six hundred
                    // datagrams from six hundred forged sources, sent in three
                    // hundredths of a second, took four hundred descriptors and held
                    // them for a minute after the sender had gone.
                    //
                    // Counted in the **same** number as the service's TCP connections: it
                    // was a count of this relay's own flows, so a service with three UDP
                    // addresses could hold three times its limit in flows and every one of
                    // them beside a full complement of TCP connections.
                    let Some(place) =
                        self.stats.admit(self.max_flows, self.over_limit_forwards, "udp")
                    else {
                        continue;
                    };
                    match self.open(client, place).await {
                        Ok(flow) => {
                            self.stats.accepted.fetch_add(1, Ordering::Relaxed);
                            flows.entry(client).or_insert(flow)
                        }
                        Err(e) => {
                            crate::diag_throttled!("[warn] [udp] flows that could not reach the service", 5, 10, "[warn] [udp] cannot reach {} for {client}: {e}", self.upstream);
                            continue;
                        }
                    }
                }
            };
            flow.last_seen.touch();
            match flow.to_service.try_send(buf[..len].to_vec()) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    crate::diag_throttled!("[warn] [udp] datagrams dropped behind a slow verdict", 5, 10, "[warn] [udp] {client} is sending faster than its datagrams are judged; one was dropped");
                }
                // Its task is gone — it only ends when the flow does — so the flow goes
                // too, and the client's next datagram opens a new one.
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    flows.remove(&client);
                }
            }
        }
    }

    /// Start relaying one client's flow: a socket towards the service, a task judging and
    /// sending on what the client sends, and one carrying the answers back.
    ///
    /// Which chain judges them is decided here, once: a flow admitted past the limit because
    /// the operator chose to forward what does not fit has none for its whole life, the same
    /// trade a TCP connection makes. It is carried as a flow all the same. It used to be a
    /// datagram sent from a socket closed straight after, so the service's answer reached a
    /// port nobody was listening on.
    async fn open(&self, client: SocketAddr, place: Admitted) -> io::Result<Flow> {
        use crate::transparent::{connect_as_udp, connect_plain_udp};
        let as_client = if self.spoof_source {
            connect_as_udp(client.ip(), self.upstream, self.self_mark)
                .await
                .inspect_err(|e| {
                    self.stats
                        .lost_the_client_address("udp", self.upstream, client, &e.to_string())
                })
                .ok()
        } else {
            None
        };
        let upstream = Arc::new(match as_client {
            Some(socket) => socket,
            None => connect_plain_udp(self.upstream, self.self_mark).await?,
        });

        let chain = place.chain(&self.chain);
        // Told once, before any datagram of this flow is judged. `client` is the real
        // peer: a filter reads who is talking, and that stays true whatever address the
        // relay dials from.
        let connection =
            chain.open(&ConnectionMeta { client, server: self.upstream, l4: L4::Udp });
        let last_seen = Arc::new(LastSeen::now());
        let refused = Arc::new(AtomicBool::new(false));
        let judge = |direction| Judge {
            chain: chain.clone(),
            sessions: ChainSessions::new(connection.id()),
            direction,
            refused: Arc::clone(&refused),
            stats: Arc::clone(&self.stats),
        };
        let (to_service, datagrams) = tokio::sync::mpsc::channel(FLOW_QUEUE);
        let mut tasks = JoinSet::new();
        tasks.spawn(forward(
            datagrams,
            Arc::clone(&upstream),
            self.upstream,
            judge(Direction::ClientToServer),
        ));
        tasks.spawn(replies(
            upstream,
            Arc::clone(&self.listener),
            client,
            judge(Direction::ServerToClient),
            Arc::clone(&last_seen),
        ));
        Ok(Flow { to_service, last_seen, _tasks: tasks, _connection: connection, _place: place })
    }
}

/// One direction of a flow in front of the filters, with its own position in them, exactly
/// as the TCP pumps keep theirs.
struct Judge {
    chain: ChainHandle,
    sessions: ChainSessions,
    direction: Direction,
    /// The flow's, shared by both directions: refusals are counted once per flow, because
    /// the number they go into is compared with the flows seen.
    refused: Arc<AtomicBool>,
    stats: Arc<ProxyStats>,
}

impl Judge {
    /// Whether this datagram may go on. There is no connection to close, so not going on is
    /// the whole of what refusing it can mean here.
    async fn passes(&mut self, datagram: &[u8]) -> bool {
        // Re-read the handle every datagram, so a chain swapped in mid-flow takes effect
        // without anyone losing their session.
        let chain = self.chain.current();
        let verdict = chain.run(self.direction, datagram, &mut self.sessions).await;
        let passes = matches!(verdict, Verdict::Accept);
        if !passes && !self.refused.swap(true, Ordering::Relaxed) {
            self.stats.closed_by_filter.fetch_add(1, Ordering::Relaxed);
        }
        passes
    }
}

/// Judge one flow's datagrams in the order they arrived, and send on what is accepted.
async fn forward(
    mut datagrams: tokio::sync::mpsc::Receiver<Vec<u8>>,
    upstream: Arc<UdpSocket>,
    service: SocketAddr,
    mut judge: Judge,
) {
    while let Some(datagram) = datagrams.recv().await {
        if !judge.passes(&datagram).await {
            continue;
        }
        if let Err(e) = upstream.send(&datagram).await {
            crate::diag_throttled!("[warn] [udp] datagrams that could not be forwarded", 5, 10, "[warn] [udp] cannot forward to {service}: {e}");
        }
    }
}

/// Carry one flow's answers back, inspecting them on the way.
///
/// Replies leave through the *listener* socket, so conntrack rewrites them to appear
/// from the address the client dialled. Sending them from the upstream socket would
/// reach a client that is not expecting that source and would be dropped by it.
async fn replies(
    upstream: Arc<UdpSocket>,
    listener: Arc<UdpSocket>,
    client: SocketAddr,
    mut judge: Judge,
    last_seen: Arc<LastSeen>,
) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let len = match upstream.recv(&mut buf).await {
            Ok(len) => len,
            // The service's port answered a datagram with ICMP "unreachable", which a
            // connected socket reports once, on its next call: the service was down for a
            // moment — being restarted, most often. Nothing about the flow is over. This
            // used to end the task, which left the flow in the relay's table with nobody
            // reading the service's answers, so a client that went on talking never heard
            // back again while its datagrams kept the flow from ever going idle.
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
            Err(e) => {
                crate::diag_throttled!("[info] [udp] flows that ended with an error", 20, 10, "[info] [udp] flow for {client} ended: {e}");
                return;
            }
        };
        // A client that asked once and is being sent the answer for minutes — a stream, a
        // subscription, a game's state — is a flow in use. Only what the client sent used to
        // count, so one like that was cut off after `IDLE` in the middle of it.
        last_seen.touch();
        let datagram = &buf[..len];
        if !judge.passes(datagram).await {
            continue;
        }
        if let Err(e) = listener.send_to(datagram, client).await {
            crate::diag_throttled!("[warn] [udp] answers that could not be delivered", 5, 10, "[warn] [udp] cannot answer {client}: {e}");
        }
    }
}

/// Manages running UDP relays and allows adding new relays dynamically at runtime.
#[derive(Clone)]
pub struct UdpManager {
    chain: ChainHandle,
    self_mark: Option<u32>,
    spoof_source: bool,
    max_flows: usize,
    over_limit_forwards: bool,
    stats: Arc<ProxyStats>,
    relays: Arc<tokio::sync::Mutex<HashMap<SocketAddr, u16>>>,
}

impl UdpManager {
    pub fn new(
        chain: ChainHandle,
        self_mark: Option<u32>,
        spoof_source: bool,
        max_flows: usize,
        over_limit_forwards: bool,
        stats: Arc<ProxyStats>,
    ) -> Self {
        Self {
            chain,
            self_mark,
            spoof_source,
            max_flows,
            over_limit_forwards,
            stats,
            relays: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        }
    }

    pub async fn add_relay(&self, upstream: SocketAddr) -> io::Result<u16> {
        let mut map = self.relays.lock().await;
        if let Some(&port) = map.get(&upstream) {
            return Ok(port);
        }
        let bind: SocketAddr = if upstream.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let relay = UdpRelay::bind(
            bind,
            upstream,
            self.chain.clone(),
            self.self_mark,
            self.spoof_source,
            self.max_flows,
            self.over_limit_forwards,
            Arc::clone(&self.stats),
        )
        .await?;

        let port = relay.local_addr()?.port();
        map.insert(upstream, port);
        tokio::spawn(async move {
            if let Err(e) = relay.serve().await {
                crate::diag!("[fatal] [udp] relay for {upstream} died: {e}");
            }
        });
        Ok(port)
    }
}

