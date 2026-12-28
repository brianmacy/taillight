//! Whether an exit node that is not in use can still reach the internet, asked through its PeerAPI's DNS over HTTPS
//! (`POST /dns-query`, as Go's PeerAPI answers it): brianmacy/taillight#34, ADR 0007.
//!
//! Only the root's name servers are asked, never a name that the user looked up. It shows that the node resolves names,
//! not that it forwards packets: a node that answers here can still forward nothing. So it only counts against a node's
//! score, and never stands in for the probe through the node in use.

use std::{future::Future, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, StatusCode,
    client::conn::http1,
    header::{ACCEPT, CONTENT_TYPE, HOST},
};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::dns::{MAX_MESSAGE, root_query};

/// How long Go's PeerAPI gives its resolvers before it answers 500.
const GO_LIMIT: Duration = Duration::from_secs(5);
/// How long one check may take in all, from connecting to the answer: past [`GO_LIMIT`], so that Go's own 500 is heard.
pub const WAIT: Duration = GO_LIMIT.saturating_add(Duration::from_secs(3));

/// What both sides say a DNS message over HTTPS is.
const MEDIA_TYPE: &str = "application/dns-message";
/// The DNS response code for a server failure.
const SERVFAIL: u8 = 2;
/// What Go's PeerAPI says with its 500 on a system where it can't ask the resolvers: no failure of the node's.
const UNSUPPORTED: &[u8] = b"unsupported exit node OS";

/// How a node's DNS service answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// With the root's name servers: it reaches the internet.
    Answered,
    /// A forwarding failure: its DNS service runs, but its resolvers don't answer. Go's PeerAPI says HTTP 500 when they
    /// fail or its own 5 s limit is up; SERVFAIL comes from a resolver behind it.
    Failed,
    /// Nothing that says anything of its way out, so it never counts against the node: no PeerAPI, no DNS service on it
    /// (the fork's own today, older versions), no permission (403: the tailnet's rules don't let this Mac ask), Go's 500
    /// on a system it can't ask the resolvers of, nothing came back in time (the check could not be made), or another
    /// DNS answer: REFUSED (a name the node's rules don't allow, as on an app connector), NOTIMP or NOERROR without
    /// records (some home routers' resolvers, for NS queries).
    Nothing,
}

/// Asks the node behind `connect`, as `host`, for the root's name servers, within [`WAIT`] from the start.
pub async fn ask<S, C>(connect: C, host: &str) -> Answer
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Future<Output = Result<S, String>>,
{
    ask_within(connect, host, WAIT).await
}

async fn ask_within<S, C>(connect: C, host: &str, wait: Duration) -> Answer
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Future<Output = Result<S, String>>,
{
    match tokio::time::timeout(wait, exchange(connect, host)).await {
        Ok(Ok((status, body))) => judge(status, &body),
        Ok(Err(_)) | Err(_) => Answer::Nothing,
    }
}

async fn exchange<S, C>(connect: C, host: &str) -> Result<(StatusCode, Vec<u8>), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Future<Output = Result<S, String>>,
{
    let stream = connect.await?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| e.to_string())?;
    let connection = tokio::spawn(connection);
    // Over HTTPS the id is 0 (RFC 8484).
    let request = Request::post("/dns-query")
        .header(HOST, host)
        .header(CONTENT_TYPE, MEDIA_TYPE)
        .header(ACCEPT, MEDIA_TYPE)
        .body(Full::new(Bytes::from(root_query(0))))
        .map_err(|e| e.to_string())?;
    let answer = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| e.to_string())?;
        let status = response.status();
        let body = Limited::new(response.into_body(), MAX_MESSAGE)
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes()
            .to_vec();
        Ok((status, body))
    }
    .await;
    connection.abort();
    answer
}

/// What an HTTP answer says of the node's way out.
fn judge(status: StatusCode, body: &[u8]) -> Answer {
    // Go's resolvers failed, or its own limit was up.
    if status == StatusCode::INTERNAL_SERVER_ERROR && !body.starts_with(UNSUPPORTED) {
        return Answer::Failed;
    }
    // A refusal by the PeerAPI (403 for the tailnet's rules, 404 without a DNS service) says nothing.
    if status != StatusCode::OK {
        return Answer::Nothing;
    }
    // Not a DNS answer: something else answered.
    let Some(&[_, _, flags, codes]) = body.first_chunk::<4>() else {
        return Answer::Nothing;
    };
    if body.len() < 12 || flags & 0x80 == 0 {
        return Answer::Nothing;
    }
    let answers = u16::from_be_bytes([body[6], body[7]]);
    match codes & 0x0f {
        0 if answers > 0 => Answer::Answered,
        SERVFAIL => Answer::Failed,
        _ => Answer::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use hyper::{Response, body::Incoming, server::conn::http1 as server, service::service_fn};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    /// A DNS answer to the root query with `codes` and `answers` records (their bytes are left out: only the header
    /// counts).
    fn dns_answer(codes: u8, answers: u16) -> Vec<u8> {
        let mut answer = root_query(0);
        answer[2] |= 0x80;
        answer[3] = codes;
        answer[6..8].copy_from_slice(&answers.to_be_bytes());
        answer
    }

    /// A PeerAPI on a local port that answers every request with `status` and `body`, after `delay`.
    async fn peerapi(status: StatusCode, body: Vec<u8>, delay: Duration) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let body = body.clone();
                let service = service_fn(move |request: Request<Incoming>| {
                    let body = body.clone();
                    async move {
                        assert_eq!(request.uri().path(), "/dns-query");
                        assert_eq!(request.headers()[CONTENT_TYPE], MEDIA_TYPE);
                        let asked = request.into_body().collect().await.unwrap().to_bytes();
                        // Only the root's name servers: never a name of the user's.
                        assert_eq!(&asked[..], &root_query(0)[..]);
                        tokio::time::sleep(delay).await;
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                tokio::spawn(
                    server::Builder::new().serve_connection(TokioIo::new(stream), service),
                );
            }
        });
        address
    }

    async fn asked(address: std::net::SocketAddr, wait: Duration) -> Answer {
        let connect = async move { TcpStream::connect(address).await.map_err(|e| e.to_string()) };
        ask_within(connect, "node", wait).await
    }

    #[tokio::test]
    async fn the_root_name_servers_mean_a_way_out() {
        let at = peerapi(StatusCode::OK, dns_answer(0, 13), Duration::ZERO).await;
        assert_eq!(asked(at, WAIT).await, Answer::Answered);
    }

    #[tokio::test]
    async fn only_servfail_means_no_way_out() {
        let at = peerapi(StatusCode::OK, dns_answer(SERVFAIL, 0), Duration::ZERO).await;
        assert_eq!(asked(at, WAIT).await, Answer::Failed);
        // REFUSED (Go's rules for the name), NOTIMP, and NOERROR without records (home routers for NS): nothing.
        for (codes, answers) in [(5, 0), (4, 0), (0, 0)] {
            let at = peerapi(StatusCode::OK, dns_answer(codes, answers), Duration::ZERO).await;
            assert_eq!(asked(at, WAIT).await, Answer::Nothing, "rcode {codes}");
        }
    }

    /// Go's PeerAPI says 500 when its resolvers fail, or when its own 5 s limit is up.
    #[tokio::test]
    async fn a_forwarding_failure_means_no_way_out() {
        for body in ["DNS forwarding error", "context deadline exceeded"] {
            let at = peerapi(
                StatusCode::INTERNAL_SERVER_ERROR,
                body.into(),
                Duration::ZERO,
            )
            .await;
            assert_eq!(asked(at, WAIT).await, Answer::Failed, "{body}");
        }
    }

    #[tokio::test]
    async fn a_refusal_no_service_or_no_answer_says_nothing() {
        for (status, body) in [
            (StatusCode::FORBIDDEN, "DNS access denied"),
            (StatusCode::FORBIDDEN, "invalid peerapi request"),
            (StatusCode::NOT_FOUND, "404 page not found"),
            // A node whose system Go can't ask: no way to know.
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "unsupported exit node OS",
            ),
            (StatusCode::BAD_GATEWAY, "bad gateway"),
        ] {
            let at = peerapi(status, body.into(), Duration::ZERO).await;
            assert_eq!(asked(at, WAIT).await, Answer::Nothing, "{status} {body}");
        }
        // Something that is no DNS answer.
        let at = peerapi(StatusCode::OK, b"hello".to_vec(), Duration::ZERO).await;
        assert_eq!(asked(at, WAIT).await, Answer::Nothing);
        // Nothing listens.
        let closed = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        assert_eq!(asked(closed, WAIT).await, Answer::Nothing);
    }

    #[tokio::test]
    async fn an_answer_too_late_is_none() {
        let at = peerapi(StatusCode::OK, dns_answer(0, 13), Duration::from_secs(2)).await;
        let start = tokio::time::Instant::now();
        assert_eq!(asked(at, Duration::from_millis(300)).await, Answer::Nothing);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "it waited past its time"
        );
    }
}
