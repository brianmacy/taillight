//! A Mach service over XPC that answers one message with one message: the extension serves it, other apps of
//! the same team ask it. Each message is a dictionary with the bytes under `KEY`.

use std::{
    ffi::{CString, c_char, c_void},
    ptr,
    sync::mpsc,
    time::Duration,
};

use block2::RcBlock;

/// The dictionary key of a message's bytes.
const KEY: &str = "message";

type Object = *mut c_void;

#[repr(C)]
struct XpcType {
    _private: [u8; 0],
}

// libxpc, part of libSystem.
unsafe extern "C" {
    static _xpc_type_connection: XpcType;
    static _xpc_type_dictionary: XpcType;
    static _xpc_type_error: XpcType;
    static _xpc_error_connection_invalid: XpcType;
    fn xpc_connection_create(name: *const c_char, queue: *mut c_void) -> Object;
    fn xpc_connection_create_mach_service(
        name: *const c_char,
        queue: *mut c_void,
        flags: u64,
    ) -> Object;
    fn xpc_connection_create_from_endpoint(endpoint: Object) -> Object;
    fn xpc_endpoint_create(connection: Object) -> Object;
    fn xpc_connection_set_event_handler(
        connection: Object,
        handler: &block2::DynBlock<dyn Fn(Object)>,
    );
    fn xpc_connection_set_peer_code_signing_requirement(
        connection: Object,
        requirement: *const c_char,
    ) -> i32;
    fn xpc_connection_resume(connection: Object);
    fn xpc_connection_cancel(connection: Object);
    fn xpc_connection_send_message(connection: Object, message: Object);
    fn xpc_connection_send_message_with_reply(
        connection: Object,
        message: Object,
        queue: *mut c_void,
        handler: &block2::DynBlock<dyn Fn(Object)>,
    );
    fn xpc_get_type(object: Object) -> *const XpcType;
    fn xpc_dictionary_create(
        keys: *const *const c_char,
        values: *const Object,
        count: usize,
    ) -> Object;
    fn xpc_dictionary_create_reply(original: Object) -> Object;
    fn xpc_dictionary_get_data(
        dictionary: Object,
        key: *const c_char,
        length: *mut usize,
    ) -> *const c_void;
    fn xpc_dictionary_set_data(
        dictionary: Object,
        key: *const c_char,
        bytes: *const c_void,
        length: usize,
    );
    fn xpc_retain(object: Object) -> Object;
    fn xpc_release(object: Object);
}

/// `XPC_CONNECTION_MACH_SERVICE_LISTENER`.
const LISTENER: u64 = 1 << 0;
/// `XPC_CONNECTION_MACH_SERVICE_PRIVILEGED`: the service is looked up in the system domain only, where system
/// extensions are, so that a user's own agent can't stand in for it.
const PRIVILEGED: u64 = 1 << 1;

/// Why a message got no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XpcError {
    /// No such service, or it refused this program (another team's signature, or none).
    #[error("the service is not there, or does not accept this program")]
    Unavailable,
    /// The service did not answer in time.
    #[error("the service did not answer in time")]
    Timeout,
    /// The answer was not a message.
    #[error("the service's answer is not a message")]
    Malformed,
}

fn key() -> CString {
    CString::new(KEY).unwrap_or_default()
}

fn is(object: Object, kind: &XpcType) -> bool {
    // SAFETY: `object` is a live XPC object; xpc_get_type only reads it.
    unsafe { xpc_get_type(object) == ptr::from_ref(kind) }
}

/// The bytes of a message, if it is one.
fn bytes_of(message: Object) -> Option<Vec<u8>> {
    // SAFETY: only a type's address is taken.
    if !is(message, unsafe { &_xpc_type_dictionary }) {
        return None;
    }
    let mut length = 0;
    let key = key();
    // SAFETY: a dictionary and a C string; the pointer is valid for `length` bytes while the dictionary lives.
    let data = unsafe { xpc_dictionary_get_data(message, key.as_ptr(), &mut length) };
    if data.is_null() {
        return None;
    }
    // SAFETY: as above; the bytes are copied before the dictionary can go.
    Some(unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length) }.to_vec())
}

/// Puts `bytes` into `dictionary` under [`KEY`].
fn put(dictionary: Object, bytes: &[u8]) {
    let key = key();
    // SAFETY: a dictionary, a C string, and bytes that XPC copies.
    unsafe { xpc_dictionary_set_data(dictionary, key.as_ptr(), bytes.as_ptr().cast(), bytes.len()) }
}

/// A service that answers messages. It answers until the process ends.
pub struct Listener {
    _connection: Object,
}

// SAFETY: XPC connections may be used from any thread.
unsafe impl Send for Listener {}
// SAFETY: as for Send.
unsafe impl Sync for Listener {}

type Answer = dyn Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static;

/// Serves the peers that connect to `listener`: each message gets `answer`'s reply. Peers whose signature does
/// not meet `requirement` (a code signing requirement) are turned away by XPC before they are heard.
fn serve(
    listener: Object,
    requirement: Option<&str>,
    answer: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
) -> Listener {
    let answer: std::sync::Arc<Answer> = std::sync::Arc::new(answer);
    let requirement = requirement.map(|text| CString::new(text).unwrap_or_default());
    let on_peer = RcBlock::new(move |peer: Object| {
        // SAFETY: only a type's address is taken.
        if !is(peer, unsafe { &_xpc_type_connection }) {
            return;
        }
        if let Some(requirement) = &requirement {
            // SAFETY: a connection not yet resumed, and a C string XPC copies.
            if unsafe {
                xpc_connection_set_peer_code_signing_requirement(peer, requirement.as_ptr())
            } != 0
            {
                // SAFETY: the peer is cancelled before it is ever resumed.
                unsafe { xpc_connection_cancel(peer) };
                return;
            }
        }
        // SAFETY: the peer is kept until XPC says it is gone (below).
        let peer = unsafe { xpc_retain(peer) };
        let answer = answer.clone();
        let on_message = RcBlock::new(move |message: Object| {
            // SAFETY: only a type's address is taken.
            if is(message, unsafe { &_xpc_type_error }) {
                // SAFETY: only an address is taken.
                let invalid = ptr::from_ref(unsafe { &_xpc_error_connection_invalid });
                if message.cast_const().cast::<XpcType>() == invalid {
                    // The last event of a peer: release the reference taken when it came.
                    // SAFETY: retained once above; nothing uses the peer after this event.
                    unsafe { xpc_release(peer) };
                }
                return;
            }
            let Some(bytes) = bytes_of(message) else {
                return;
            };
            let reply_bytes = answer(&bytes);
            // SAFETY: `message` is a dictionary from a peer; the reply is sent on the same connection and released.
            unsafe {
                let reply = xpc_dictionary_create_reply(message);
                if reply.is_null() {
                    return;
                }
                put(reply, &reply_bytes);
                xpc_connection_send_message(peer, reply);
                xpc_release(reply);
            }
        });
        // SAFETY: XPC copies the handler; the peer is resumed once.
        unsafe {
            xpc_connection_set_event_handler(peer, &on_message);
            xpc_connection_resume(peer);
        }
    });
    // SAFETY: XPC copies the handler; the listener is resumed once.
    unsafe {
        xpc_connection_set_event_handler(listener, &on_peer);
        xpc_connection_resume(listener);
    }
    Listener {
        _connection: listener,
    }
}

/// A code signing requirement met only by programs that a certificate from Apple says are the team's (any of its
/// certificates, those for development too), and that have one of these bundle identifiers.
pub fn one_of(team_id: &str, identifiers: &[&str]) -> String {
    let identifiers: Vec<String> = (identifiers.iter())
        .map(|it| format!("identifier \"{it}\""))
        .collect();
    format!(
        "anchor apple generic and certificate leaf[subject.OU] = \"{team_id}\" and ({})",
        identifiers.join(" or ")
    )
}

/// As [`one_of`], and only for programs signed for distribution with the team's Developer ID, not with a
/// certificate for development (#38).
pub fn developer_id_one_of(team_id: &str, identifiers: &[&str]) -> String {
    // Apple's Developer ID intermediate, and the leaf of a Developer ID Application certificate.
    format!(
        "{} and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists",
        one_of(team_id, identifiers)
    )
}

/// Serves the Mach service `name`, which must be in the process's Info.plist (for a system extension,
/// `NetworkExtension.NEMachServiceName`). Peers must meet the code signing `requirement`. `None` if macOS gives
/// no listener.
pub fn listen(
    name: &str,
    requirement: &str,
    answer: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
) -> Option<Listener> {
    let name = CString::new(name).ok()?;
    // SAFETY: a C string XPC copies; a listener comes back, or nothing.
    let listener =
        unsafe { xpc_connection_create_mach_service(name.as_ptr(), ptr::null_mut(), LISTENER) };
    (!listener.is_null()).then(|| serve(listener, Some(requirement), answer))
}

/// Sends `message` on a resumed `connection` and waits up to `timeout` for the answer; then cancels it.
fn ask_on(connection: Object, message: &[u8], timeout: Duration) -> Result<Vec<u8>, XpcError> {
    let (sender, answer) = mpsc::channel();
    let on_reply = RcBlock::new(move |reply: Object| {
        // SAFETY: only a type's address is taken.
        let result = if is(reply, unsafe { &_xpc_type_error }) {
            Err(XpcError::Unavailable)
        } else {
            bytes_of(reply).ok_or(XpcError::Malformed)
        };
        // Nobody waits after a timeout.
        sender.send(result).ok();
    });
    // SAFETY: a new dictionary, filled, sent with a handler XPC copies, then released; the connection is cancelled
    // and released once the answer is in or the time is up.
    unsafe {
        let request = xpc_dictionary_create(ptr::null(), ptr::null(), 0);
        put(request, message);
        xpc_connection_send_message_with_reply(connection, request, ptr::null_mut(), &on_reply);
        xpc_release(request);
    }
    let result = answer
        .recv_timeout(timeout)
        .unwrap_or(Err(XpcError::Timeout));
    // SAFETY: as above.
    unsafe {
        xpc_connection_cancel(connection);
        xpc_release(connection);
    }
    result
}

/// A handler for events on a client connection: answers come to their own handlers, so the rest is ignored.
fn ignore_events(connection: Object) {
    let ignore = RcBlock::new(|_: Object| {});
    // SAFETY: XPC copies the handler; the connection is resumed once.
    unsafe {
        xpc_connection_set_event_handler(connection, &ignore);
        xpc_connection_resume(connection);
    }
}

/// Asks the system's Mach service `name`, which must meet the code signing `requirement`, and waits up to
/// `timeout` for the answer.
pub fn ask(
    name: &str,
    requirement: &str,
    message: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, XpcError> {
    let name = CString::new(name).map_err(|_| XpcError::Unavailable)?;
    let requirement = CString::new(requirement).map_err(|_| XpcError::Unavailable)?;
    // SAFETY: a C string XPC copies; a connection comes back, resumed below.
    let connection =
        unsafe { xpc_connection_create_mach_service(name.as_ptr(), ptr::null_mut(), PRIVILEGED) };
    // SAFETY: a connection not yet resumed, and a C string XPC copies.
    if unsafe { xpc_connection_set_peer_code_signing_requirement(connection, requirement.as_ptr()) }
        != 0
    {
        // SAFETY: never resumed; cancelled and released here only.
        unsafe {
            xpc_connection_cancel(connection);
            xpc_release(connection);
        }
        return Err(XpcError::Unavailable);
    }
    ignore_events(connection);
    ask_on(connection, message, timeout)
}

/// A service without a name, reached through its [`Endpoint`]: the same messages, for tests in this process.
pub struct Anonymous {
    _listener: Listener,
    endpoint: Endpoint,
}

/// Where an [`Anonymous`] service is.
pub struct Endpoint(Object);

impl Clone for Endpoint {
    fn clone(&self) -> Endpoint {
        // SAFETY: a live endpoint; each copy holds its own reference.
        Endpoint(unsafe { xpc_retain(self.0) })
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        // SAFETY: the reference this copy holds.
        unsafe { xpc_release(self.0) }
    }
}

// SAFETY: XPC endpoints may be used from any thread.
unsafe impl Send for Endpoint {}
// SAFETY: as for Send.
unsafe impl Sync for Endpoint {}

impl Anonymous {
    /// Serves `answer`, without a signature requirement.
    pub fn serve(answer: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> Anonymous {
        // SAFETY: an anonymous listener comes back; its endpoint is made before it is resumed in `serve`.
        let (listener, endpoint) = unsafe {
            let listener = xpc_connection_create(ptr::null(), ptr::null_mut());
            (listener, xpc_endpoint_create(listener))
        };
        Anonymous {
            _listener: serve(listener, None, answer),
            endpoint: Endpoint(endpoint),
        }
    }

    /// Where it is.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
}

impl Endpoint {
    /// Asks the service here, as [`ask`] does by name.
    pub fn ask(&self, message: &[u8], timeout: Duration) -> Result<Vec<u8>, XpcError> {
        // SAFETY: a live endpoint; a connection comes back, resumed below.
        let connection = unsafe { xpc_connection_create_from_endpoint(self.0) };
        ignore_events(connection);
        ask_on(connection, message, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_gets_its_answer() {
        let service = Anonymous::serve(|message| [b"re: ", message].concat());
        let answer = service.endpoint().ask(b"hello", Duration::from_secs(5));
        assert_eq!(answer.as_deref(), Ok(&b"re: hello"[..]));
        // Many at once, each on its own connection.
        let answers: Vec<_> = std::thread::scope(|scope| {
            let asking: Vec<_> = (0..8)
                .map(|i| {
                    let endpoint = service.endpoint();
                    scope.spawn(move || endpoint.ask(&[i], Duration::from_secs(5)))
                })
                .collect();
            asking.into_iter().map(|t| t.join().unwrap()).collect()
        });
        for (i, answer) in answers.into_iter().enumerate() {
            assert_eq!(answer, Ok([b"re: ".as_slice(), &[i as u8]].concat()));
        }
    }

    #[test]
    fn a_slow_service_times_out() {
        let service = Anonymous::serve(|message| {
            std::thread::sleep(Duration::from_millis(500));
            message.to_vec()
        });
        assert_eq!(
            service.endpoint().ask(b"x", Duration::from_millis(50)),
            Err(XpcError::Timeout)
        );
    }

    #[test]
    fn the_requirement_is_one_that_macos_reads() {
        let requirement = one_of("0000000000", &["com.example.a", "com.example.b"]);
        let read = std::process::Command::new("/usr/bin/csreq")
            .arg(format!("-r={requirement}"))
            .arg("-t")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&read.stdout).into_owned();
        assert!(read.status.success(), "{read:?}");
        assert!(
            said.contains("com.example.a") && said.contains(" or "),
            "{said}"
        );
    }

    #[test]
    fn the_developer_id_requirement_is_one_that_macos_reads() {
        let requirement = developer_id_one_of("0000000000", &["com.example.a"]);
        let read = std::process::Command::new("/usr/bin/csreq")
            .arg(format!("-r={requirement}"))
            .arg("-t")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&read.stdout).into_owned();
        assert!(read.status.success(), "{read:?}");
        assert!(
            said.contains("1.2.840.113635.100.6.2.6") && said.contains("1.2.840.113635.100.6.1.13"),
            "{said}"
        );
    }

    #[test]
    fn a_missing_service_is_unavailable_at_once() {
        let patience = Duration::from_secs(5);
        let start = std::time::Instant::now();
        let answer = ask(
            "com.example.no-such-service",
            &one_of("0000000000", &["com.example.service"]),
            b"x",
            patience,
        );
        assert_eq!(answer, Err(XpcError::Unavailable));
        assert!(start.elapsed() < patience / 2, "{:?}", start.elapsed());
    }
}
