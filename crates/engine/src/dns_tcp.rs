//! MagicDNS over TCP (RFC 7766): a query whose answer came back cut off is asked again over TCP, so macOS's TCP to
//! MagicDNS's addresses, port 53, is answered here, on a userspace stack of its own, as the UDP queries are. Its
//! packets go back to macOS and never into the tailnet. The stack starts with the first such connection.

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use taillight_core::dns::{MAGIC_DNS_V4, MAGIC_DNS_V6, PORT};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Semaphore,
    task::JoinHandle,
};
use ts_netstack_smoltcp::netsock::CreateSocket;

use crate::stack::{Stack, tcp_ends};

/// The stack's buffer per connection: a DNS message is at most 64 KiB.
const TCP_BUFFER: usize = 64 * 1024;
/// How long a connection may wait for its next query before it is closed.
const IDLE: Duration = Duration::from_secs(10);
/// How long one query may take once its length came: the rest of it, its answer and the reply's writing. A client
/// that sends slowly or never reads loses its connection.
const TURN: Duration = Duration::from_secs(10);
/// How long one connection may take new queries, and how many it may ask: a client that holds its connection with a
/// query now and then gives way to others (#38). A query begun before the end is answered, so a connection lasts at
/// most `LIFETIME` + [`TURN`].
const LIFETIME: Duration = Duration::from_secs(30);
const MAX_QUERIES: usize = 100;
/// The most connections answered at once; more wait to be accepted. A process that keeps reconnecting can still hold
/// them all, and that is accepted (#40): every client is a process on this Mac, as MagicDNS takes only what macOS hands
/// the tunnel, all from the Mac's own address, so nothing tells one app from another to share them out. A process that
/// wants to hurt this Mac's DNS has easier ways, and [`LIFETIME`] still moves the slots on.
const MAX_CONNECTIONS: usize = 32;

/// Whether a packet from macOS is TCP to MagicDNS.
pub fn is_for_magic_dns(packet: &[u8]) -> bool {
    tcp_ends(packet).is_some_and(|(_, to)| {
        to.port() == PORT
            && (to.ip() == IpAddr::V4(MAGIC_DNS_V4) || to.ip() == IpAddr::V6(MAGIC_DNS_V6))
    })
}

/// MagicDNS over TCP while it runs; dropping it stops it.
pub struct DnsTcp {
    stack: Stack,
    tasks: Vec<JoinHandle<()>>,
}

impl DnsTcp {
    /// Starts listening on MagicDNS's addresses. `answer` answers one query's bytes with a reply's bytes; the
    /// stack's packets go to `out`, for macOS. Call within a Tokio runtime.
    pub async fn start<A, F>(
        answer: A,
        out: impl Fn(Vec<u8>) + Send + Sync + 'static,
    ) -> Result<Self, String>
    where
        A: Fn(Vec<u8>) -> F + Clone + Send + Sync + 'static,
        F: Future<Output = Option<Vec<u8>>> + Send,
    {
        let ips = [IpAddr::V4(MAGIC_DNS_V4), IpAddr::V6(MAGIC_DNS_V6)];
        let stack = Stack::start(&ips, TCP_BUFFER, out).await?;
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut tasks = Vec::new();
        for ip in ips {
            let listener = match stack.channel.tcp_listen(SocketAddr::new(ip, PORT)).await {
                Ok(listener) => listener,
                Err(e) => {
                    tasks.iter().for_each(JoinHandle::abort);
                    return Err(format!("MagicDNS over TCP on {ip}: {e}"));
                }
            };
            let (answer, connections) = (answer.clone(), connections.clone());
            tasks.push(tokio::spawn(async move {
                loop {
                    let Ok(permit) = connections.clone().acquire_owned().await else {
                        return;
                    };
                    let stream = match listener.accept().await {
                        Ok(stream) => stream,
                        Err(e) => {
                            tracing::warn!(error = %e, "MagicDNS over TCP stopped");
                            return;
                        }
                    };
                    let answer = answer.clone();
                    tokio::spawn(async move {
                        serve(stream, answer).await;
                        drop(permit);
                    });
                }
            }));
        }
        Ok(Self { stack, tasks })
    }

    /// Takes a packet from macOS if it is for MagicDNS over TCP.
    pub fn take(&self, packet: &[u8]) -> bool {
        let ours = is_for_magic_dns(packet);
        if ours {
            self.stack.give(packet);
        }
        ours
    }

    /// Whether it still runs.
    pub fn runs(&self) -> bool {
        self.stack.runs() && self.tasks.iter().all(|task| !task.is_finished())
    }
}

impl Drop for DnsTcp {
    fn drop(&mut self) {
        self.tasks.iter().for_each(JoinHandle::abort);
    }
}

/// Answers the queries of one connection, each a 2-byte length and the message, until it closes, idles, takes too
/// long over a query, or has had its time or its queries.
async fn serve<S, A, F>(mut stream: S, answer: A)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    A: Fn(Vec<u8>) -> F,
    F: Future<Output = Option<Vec<u8>>>,
{
    let start = tokio::time::Instant::now();
    for _ in 0..MAX_QUERIES {
        let Some(left) = LIFETIME
            .checked_sub(start.elapsed())
            .filter(|left| !left.is_zero())
        else {
            return;
        };
        let mut length = [0; 2];
        let Ok(Ok(_)) = tokio::time::timeout(IDLE.min(left), stream.read_exact(&mut length)).await
        else {
            return;
        };
        let turn = async {
            let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut query).await.ok()?;
            let reply = answer(query).await?;
            let Ok(length) = u16::try_from(reply.len()) else {
                tracing::warn!(
                    bytes = reply.len(),
                    "a DNS answer too long for TCP was dropped"
                );
                return None;
            };
            let mut message = length.to_be_bytes().to_vec();
            message.extend_from_slice(&reply);
            stream.write_all(&message).await.ok()
        };
        let Ok(Some(())) = tokio::time::timeout(TURN, turn).await else {
            return;
        };
    }
}

#[cfg(test)]
mod tests {
    use ts_netstack_smoltcp::netcore::{self, HasChannel, NetstackControl};

    use super::*;

    /// macOS, as a second stack whose packets reach only [`DnsTcp::take`], and back: two queries on one connection.
    #[tokio::test]
    async fn two_queries_on_one_connection_are_answered() {
        const MAC: [u8; 4] = [100, 64, 0, 1];
        let (mut mac, pipe) = ts_netstack_smoltcp::piped(netcore::Config::default());
        let channel = mac.command_channel();
        let ts_netstack_smoltcp::WakingPipe {
            rx: mut from_mac,
            tx: to_mac,
        } = pipe;
        let mut tasks = vec![tokio::spawn(async move { mac.run_tokio().await })];
        channel.set_ips([IpAddr::from(MAC)]).await.unwrap();
        // The "answer" sends the query back reversed.
        let answer = |query: Vec<u8>| async move { Some(query.into_iter().rev().collect()) };
        let dns = Arc::new(
            DnsTcp::start(answer, move |packet: Vec<u8>| to_mac.send(&packet))
                .await
                .unwrap(),
        );
        let taker = dns.clone();
        tasks.push(tokio::spawn(async move {
            while let Some(packet) = from_mac.recv_async().await {
                assert!(taker.take(&packet), "macOS sent only to MagicDNS over TCP");
            }
        }));
        let mut stream = channel
            .tcp_connect(
                SocketAddr::from((MAC, 50000)),
                SocketAddr::new(MAGIC_DNS_V4.into(), PORT),
            )
            .await
            .unwrap();
        for query in [b"abc".as_slice(), b"hello"] {
            let mut message = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
            message.extend_from_slice(query);
            stream.write_all(&message).await.unwrap();
            let mut length = [0; 2];
            stream.read_exact(&mut length).await.unwrap();
            let mut reply = vec![0; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, query.iter().rev().copied().collect::<Vec<_>>());
        }
        assert!(dns.runs());
        tasks.iter().for_each(JoinHandle::abort);
    }

    /// A client's query: its length, then its bytes.
    fn framed(query: &[u8]) -> Vec<u8> {
        let mut message = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
        message.extend_from_slice(query);
        message
    }

    /// A connection kept with one query just inside the idle time is closed once its time is up.
    #[tokio::test(start_paused = true)]
    async fn a_connection_kept_with_a_query_now_and_then_is_closed_in_time() {
        let (server, mut client) = tokio::io::duplex(64 * 1024);
        let answer = |query: Vec<u8>| async move { Some(query) };
        let served = tokio::spawn(serve(server, answer));
        let client = tokio::spawn(async move {
            let mut reply = [0; 5];
            loop {
                if client.write_all(&framed(b"abc")).await.is_err()
                    || client.read_exact(&mut reply).await.is_err()
                {
                    return;
                }
                tokio::time::sleep(IDLE - Duration::from_secs(1)).await;
            }
        });
        let ended = tokio::time::timeout(LIFETIME + IDLE, served).await;
        client.abort();
        assert!(ended.is_ok(), "the connection was still kept");
    }

    /// A query under way when the connection's time is up is still answered: only new ones are not taken.
    #[tokio::test(start_paused = true)]
    async fn a_query_under_way_at_the_end_is_answered() {
        let (server, mut client) = tokio::io::duplex(64 * 1024);
        // Each answer takes 4 s, as a slow resolver's does, and the client asks again at once: the query it begins at
        // 28 s ends after the connection's time.
        let answer = |query: Vec<u8>| async move {
            tokio::time::sleep(Duration::from_secs(4)).await;
            Some(query)
        };
        let start = tokio::time::Instant::now();
        let served = tokio::spawn(serve(server, answer));
        let (mut reply, mut last) = ([0; 5], None);
        while client.write_all(&framed(b"abc")).await.is_ok()
            && client.read_exact(&mut reply).await.is_ok()
        {
            last = Some(start.elapsed());
        }
        served.await.unwrap();
        let last = last.unwrap();
        assert!(
            last > LIFETIME && last <= LIFETIME + TURN,
            "the last answer came at {last:?}"
        );
    }

    /// A client that sends queries and never reads their replies loses its connection.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_never_reads_loses_its_connection() {
        let (server, mut client) = tokio::io::duplex(1024);
        let answer = |query: Vec<u8>| async move { Some(query) };
        let served = tokio::spawn(serve(server, answer));
        let query = framed(&[0; 500]);
        // Replies fill the pipe; the queries go on until the server stops reading them.
        let sender = tokio::spawn(async move { while client.write_all(&query).await.is_ok() {} });
        let ended = tokio::time::timeout(TURN + Duration::from_secs(1), served).await;
        sender.abort();
        assert!(ended.is_ok(), "the connection was still kept");
    }

    /// No connection asks more than its share of queries.
    #[tokio::test]
    async fn a_connection_asks_at_most_its_queries() {
        let (server, mut client) = tokio::io::duplex(64 * 1024);
        let answer = |query: Vec<u8>| async move { Some(query) };
        let served = tokio::spawn(serve(server, answer));
        let asking = async {
            let (mut answered, mut reply) = (0, [0; 5]);
            while client.write_all(&framed(b"abc")).await.is_ok()
                && client.read_exact(&mut reply).await.is_ok()
            {
                answered += 1;
            }
            answered
        };
        let answered = tokio::time::timeout(Duration::from_secs(10), asking).await;
        served.abort();
        assert_eq!(answered.ok(), Some(MAX_QUERIES));
    }

    #[test]
    fn only_tcp_to_magic_dns_port_53_is_taken() {
        let tcp = |to: [u8; 4], port: u16| {
            let mut packet = vec![0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 100, 64, 0, 1];
            packet.extend_from_slice(&to);
            packet.extend_from_slice(&50000u16.to_be_bytes());
            packet.extend_from_slice(&port.to_be_bytes());
            packet.resize(40, 0);
            packet
        };
        assert!(is_for_magic_dns(&tcp([100, 100, 100, 100], 53)));
        assert!(!is_for_magic_dns(&tcp([100, 100, 100, 100], 80)));
        assert!(!is_for_magic_dns(&tcp([100, 64, 0, 2], 53)));
        let mut udp = tcp([100, 100, 100, 100], 53);
        udp[9] = 17;
        assert!(!is_for_magic_dns(&udp));
    }
}
