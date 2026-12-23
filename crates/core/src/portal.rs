//! Captive portals while an exit node is wanted (ADR 0013): what the check asks, what it may ask, and what its reply
//! means. The reply comes from whatever network the Mac is on, so it is untrusted: it is only told apart from Apple's
//! page, and nothing in it is kept, followed or shown.

use std::{net::IpAddr, time::Duration};

/// The host whose page tells an open network from a portal, as macOS's own check uses.
pub const HOST: &str = "captive.apple.com";
/// The page the check fetches.
const PATH: &str = "/hotspot-detect.html";
/// What the app opens in the browser for the user to sign in: fixed, never an address the network gave.
pub const SIGN_IN_PAGE: &str = "http://captive.apple.com/";
/// The longest the check waits, for the name and for the page each.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(3);
/// The most of a reply that is read. Apple's page is about 70 bytes; a portal's may be larger, and is cut off.
pub const MAX_REPLY: usize = 64 * 1024;
/// How often the check runs by itself while the exit node can't be reached.
pub const CHECK_EVERY: Duration = Duration::from_secs(30);
/// How often it runs while a window is open, to close it as soon as the portal lets the Mac out.
pub const CHECK_EVERY_IN_WINDOW: Duration = Duration::from_secs(5);
/// How long a sign-in window lasts at most.
pub const WINDOW: Duration = Duration::from_secs(5 * 60);

/// The question before a window opens: the menu and the command line ask it in the same words.
pub const CONFIRM_TITLE: &str = "Sign in to this network?";
/// What a window does and risks. The last sentence stays until a live test shows that macOS ends such connections when
/// `block` comes back (ADR 0013, L14).
pub const CONFIRM_TEXT: &str = "Everything on this Mac goes out directly, not through the exit node, for up to 5 \
    minutes, so that you can sign in. This network can see what you load meanwhile and can choose what the page shows. \
    Connections opened meanwhile may go on outside the exit node until they close.";

/// What the check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Apple's page: the internet is open, so something else is wrong.
    Open,
    /// Anything else: a redirect, another page, a page cut off at [`MAX_REPLY`].
    Portal,
}

/// The HTTP request for the check.
pub fn request() -> Vec<u8> {
    format!("GET {PATH} HTTP/1.0\r\nHost: {HOST}\r\nUser-Agent: CaptiveNetworkSupport\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

/// What a reply means. `cut_off` says that more than [`MAX_REPLY`] came.
pub fn verdict(reply: &[u8], cut_off: bool) -> Verdict {
    if cut_off {
        return Verdict::Portal;
    }
    let Some(end) = reply.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Verdict::Portal;
    };
    let (head, body) = (&reply[..end], &reply[end + 4..]);
    let status = head.split(|&b| b == b'\r').next().unwrap_or_default();
    let ok = status.starts_with(b"HTTP/1.")
        && status.split(|&b| b == b' ').nth(1) == Some(b"200".as_slice());
    let body = String::from_utf8_lossy(body).to_ascii_lowercase();
    let success = body.contains("<title>success</title>") && body.contains("<body>success</body>");
    if ok && success {
        Verdict::Open
    } else {
        Verdict::Portal
    }
}

/// Whether `address` may be Apple's: a public unicast address. A portal that answers every name with its own address
/// gives a private one, and such an answer is never connected to.
pub fn public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let cgnat = v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64;
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || cgnat
                || v4.octets()[0] == 0
                || v4.octets()[0] >= 240)
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80
                || first == 0x2001 && v6.segments()[1] == 0x0db8
                || v6.to_ipv4_mapped().is_some())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Apple's page, as `captive.apple.com` sends it on an open network.
    const APPLE: &[u8] =
        b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nContent-Length: 68\r\n\r\n\
        <HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>\n";

    #[test]
    fn apples_page_is_an_open_network() {
        assert_eq!(verdict(APPLE, false), Verdict::Open);
        let http11 = String::from_utf8_lossy(APPLE).replace("HTTP/1.0", "HTTP/1.1");
        assert_eq!(verdict(http11.as_bytes(), false), Verdict::Open);
    }

    #[test]
    fn anything_else_is_a_portal() {
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: http://portal.example/login\r\n\r\n";
        let login = b"HTTP/1.1 200 OK\r\n\r\n<html><title>Hotel Wi-Fi</title>Sign in</html>";
        let success_elsewhere =
            b"HTTP/1.1 302 Found\r\n\r\n<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";
        for reply in [&redirect[..], login, success_elsewhere, b"", b"garbage"] {
            assert_eq!(
                verdict(reply, false),
                Verdict::Portal,
                "{}",
                String::from_utf8_lossy(reply)
            );
        }
        assert_eq!(verdict(APPLE, true), Verdict::Portal, "cut off");
    }

    #[test]
    fn only_public_answers_are_connected_to() {
        for public_address in ["17.253.144.10", "2620:149:a44::10"] {
            assert!(public(public_address.parse().unwrap()), "{public_address}");
        }
        for not in [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.5.5",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!public(not.parse().unwrap()), "{not}");
        }
    }

    #[test]
    fn the_request_names_the_host_and_closes() {
        let request = String::from_utf8(request()).unwrap();
        assert!(request.starts_with("GET /hotspot-detect.html HTTP/1.0\r\n"));
        assert!(request.contains("\r\nHost: captive.apple.com\r\n"));
        assert!(request.ends_with("\r\n\r\n"));
    }
}
