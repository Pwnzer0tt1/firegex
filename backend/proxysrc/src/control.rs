//! The control channel: one JSON ruleset per line on stdin, one ACK per line out.
//!
//! Same shape the NFQUEUE engines use, so the backend side is the code it already
//! has: write the whole ruleset, wait for `ACK OK` or `ACK FAIL <why>`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};

use crate::filter::{ChainHandle, FilterChain};
use crate::proxy::{Onward, Published, Targets};
use crate::relays::Relays;
use crate::rules::parse_ruleset_reusing;

/// Apply rulesets and handle control commands until stdin closes.
///
/// Every line gets exactly one `ACK`, because the backend waits for it.
pub async fn serve_stdin(
    chain: ChainHandle,
    deadline: Duration,
    relays: Relays,
    targets: Arc<Targets>,
) {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    loop {
        let line = match lines.next_line().await {
            Ok(Some(line)) => line,
            // stdin closed: the backend is gone. Keep serving traffic with the
            // ruleset we have — the datapath outliving its control channel is the
            // whole point of failing open.
            Ok(None) => {
                eprintln!("[info] [control] stdin closed, keeping the current ruleset");
                return;
            }
            Err(e) => {
                eprintln!("[warn] [control] cannot read stdin: {e}");
                return;
            }
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (command, outcome) = match line.split_once(' ') {
            Some((command @ "ADD_UDP", rest)) => (command, add_udp(rest, &relays).await),
            Some((command @ "PUBLISH", rest)) => (command, publish(rest, &targets)),
            Some((command @ "WITHDRAW", rest)) => (command, withdraw(rest, &targets)),
            _ => ("ruleset", replace_ruleset(line, &chain, deadline).await),
        };
        crate::report::reply(match outcome {
            Ok(()) => "ACK OK".to_string(),
            Err(why) => {
                eprintln!("[warn] [control] {command} rejected, nothing changed: {why}");
                // One line, whatever a filter's own error had in it: the rest of a longer
                // one would be read as the engine saying something else.
                format!("ACK FAIL {}", why.replace(['\r', '\n'], " "))
            }
        });
    }
}

/// `ADD_UDP <address> [<onward>]`: bind a relay for one more address, and say which port.
///
/// `ADD_UDP` whatever is behind it: the command names what the *rules* match on, and a QUIC
/// service is UDP to the kernel. The backend asks for a port to point an address at, and
/// that question has one answer whichever relay gives it.
async fn add_udp(rest: &str, relays: &Relays) -> Result<(), String> {
    let mut words = rest.split_whitespace();
    let upstream = address(words.next())?;
    let onward = Onward::from_word(words.next())?;
    let port = relays
        .add_relay(upstream, onward)
        .await
        .map_err(|e| format!("cannot bind a UDP relay for {upstream}: {e}"))?;
    crate::report::reply(format!("UDP {upstream}|{} {port}", onward.word()));
    Ok(())
}

/// `PUBLISH <address> <edge> <onward> [<service>]`: what is spoken at one address, what is
/// spoken to the service behind it, and — where it is not simply the service, for which
/// there is a dash — where that service is. Sent while the engine runs because an address
/// can be added to a running service; the startup list (`FGEX_PROXY_TARGETS`) says the same
/// thing for the ones it began with.
fn publish(rest: &str, targets: &Targets) -> Result<(), String> {
    let mut words = rest.split_whitespace();
    let public = address(words.next())?;
    let what = Published::parse(words.next(), words.next(), words.next())?;
    targets.publish(public, what);
    eprintln!("[info] [control] {public} {what}");
    Ok(())
}

/// `WITHDRAW <address>`: forget what was said about it.
fn withdraw(rest: &str, targets: &Targets) -> Result<(), String> {
    targets.withdraw(&address(Some(rest.trim()))?);
    Ok(())
}

fn address(word: Option<&str>) -> Result<SocketAddr, String> {
    let word = word.unwrap_or_default();
    word.parse().map_err(|e| format!("'{word}' is not a valid address: {e}"))
}

/// Anything else is a whole ruleset, replacing the one in force.
///
/// A rejected update leaves the running chain in place: the engine keeps enforcing
/// what it already had rather than falling back to enforcing nothing, which is the
/// opposite of the fail-open rule and deliberately so. Failing open covers a filter
/// that breaks at runtime; it is not a licence to silently drop a ruleset the
/// operator asked for.
///
/// Everything that has to be started is started here, while the old chain is still the one
/// enforcing — on a blocking thread, because starting a Python worker takes an interpreter's
/// start-up and an import, and this task shares the runtime with every relay: with one
/// worker thread, which is what a one-core host is given, the service carried nothing while
/// a reload was loading a file.
async fn replace_ruleset(line: &str, chain: &ChainHandle, deadline: Duration) -> Result<(), String> {
    let line = line.to_string();
    let previous = chain.current().filters();
    let filters = tokio::task::spawn_blocking(move || {
        let filters = parse_ruleset_reusing(&line, &previous)?;
        for filter in &filters {
            filter.prepare()?;
        }
        Ok(filters)
    })
    .await
    .unwrap_or_else(|e| Err(format!("preparing the ruleset failed: {e}")))?;
    let n = filters.len();
    chain.replace(FilterChain::new(filters, deadline));
    eprintln!("[info] [control] ruleset replaced, {n} rule(s) active");
    Ok(())
}
