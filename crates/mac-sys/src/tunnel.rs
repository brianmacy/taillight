//! The packet tunnel provider: the class macOS starts in the system extension, and the tunnel it hands to the engine.
//!
//! Network Extension calls the provider on its own queue. Every call goes to the [`TunnelHandler`] on a thread of
//! its own, so a slow start or login never holds up the others.

use std::{
    ffi::c_void,
    ops::Range,
    ptr::{self, NonNull},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use block2::{DynBlock, RcBlock};
use objc2::{
    AllocAnyThread, ClassType, Message, define_class,
    rc::{Retained, autoreleasepool},
    runtime::AnyClass,
    runtime::AnyObject,
};
use objc2_foundation::{
    NSArray, NSData, NSDictionary, NSError, NSNumber, NSObject, NSObjectProtocol, NSString,
};
use objc2_network_extension::{
    NEPacketTunnelNetworkSettings, NEPacketTunnelProvider, NEProvider, NEProviderStopReason,
    NETunnelProvider, NETunnelProviderProtocol,
};
use taillight_core::tunnel_settings::TunnelSettings;

use crate::network_settings::{bare_settings, network_settings};

/// The provider's Objective-C class name, which the extension's `Info.plist` names.
pub const CLASS_NAME: &str = "TaillightTunnelProvider";

/// The key in the VPN configuration's `providerConfiguration` that holds the settings file's text.
pub const SETTINGS_KEY: &str = "settings";

/// The domain of the errors the provider gives macOS.
const ERROR_DOMAIN: &str = "com.brianmacy.taillight";

/// How long macOS may take to apply new network settings.
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

/// What the tunnel was started with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartOptions {
    /// The settings file's text, as the app last saved it into the VPN configuration.
    pub settings_yaml: Option<String>,
}

/// The engine's side of the tunnel. Set once per process, by [`run`].
pub trait TunnelHandler: Send + Sync + 'static {
    /// Starts the engine. The tunnel's network settings carry nothing yet (no addresses, routes or DNS) when this is
    /// called. `tunnel` stays valid until [`stop`](Self::stop), for writing packets and changing the settings, also
    /// before this returns: macOS counts the tunnel as up only then.
    fn start(&self, tunnel: Tunnel, options: StartOptions) -> Result<(), String>;
    /// Stops the engine. The tunnel is gone once this returns.
    fn stop(&self);
    /// Answers a message from the app (see `taillight_core::ipc`).
    fn message(&self, message: Vec<u8>) -> Vec<u8>;
    /// The Mac is about to sleep.
    fn sleep(&self);
    /// The Mac woke up.
    fn wake(&self);
    /// Packets that macOS sent into the tunnel, each a whole IP packet, borrowed from macOS for the call: what is kept
    /// is copied.
    fn packets_from_os(&self, packets: &[&[u8]]);
}

static HANDLER: OnceLock<Box<dyn TunnelHandler>> = OnceLock::new();
/// Whether the tunnel is up, so the packet flow is read.
static READING: AtomicBool = AtomicBool::new(false);

define_class!(
    /// The packet tunnel provider macOS creates in the system extension.
    // SAFETY: NEPacketTunnelProvider is made to be subclassed, and Provider does not implement Drop.
    #[unsafe(super(NEPacketTunnelProvider, NETunnelProvider, NEProvider, NSObject))]
    #[name = "TaillightTunnelProvider"]
    struct Provider;

    impl Provider {
        // SAFETY: the signatures match NEPacketTunnelProvider and NEProvider, which subclasses override.
        #[unsafe(method(startTunnelWithOptions:completionHandler:))]
        fn start_tunnel(
            &self,
            _options: Option<&NSDictionary<NSString, NSObject>>,
            done: &DynBlock<dyn Fn(*mut NSError)>,
        ) {
            let done = Reply(done.copy());
            let tunnel = Tunnel(self.retain());
            let options = StartOptions { settings_yaml: self.settings_yaml() };
            thread::spawn(move || {
                let error = start(&tunnel, options).err().map(|message| error(&message));
                done.block().call((error.as_ref().map_or(ptr::null_mut(), |e| Retained::as_ptr(e).cast_mut()),));
            });
        }

        #[unsafe(method(stopTunnelWithReason:completionHandler:))]
        fn stop_tunnel(&self, _reason: NEProviderStopReason, done: &DynBlock<dyn Fn()>) {
            let done = Reply(done.copy());
            thread::spawn(move || {
                READING.store(false, Ordering::SeqCst);
                if let Some(handler) = HANDLER.get() {
                    handler.stop();
                }
                done.block().call(());
            });
        }

        #[unsafe(method(handleAppMessage:completionHandler:))]
        fn app_message(&self, message: &NSData, done: Option<&DynBlock<dyn Fn(*mut NSData)>>) {
            let message = message.to_vec();
            let done = done.map(|done| Reply(done.copy()));
            thread::spawn(move || {
                let answer = HANDLER.get().map(|handler| handler.message(message)).unwrap_or_default();
                if let Some(done) = done {
                    let answer = NSData::with_bytes(&answer);
                    done.block().call((Retained::as_ptr(&answer).cast_mut(),));
                }
            });
        }

        #[unsafe(method(sleepWithCompletionHandler:))]
        fn sleep(&self, done: &DynBlock<dyn Fn()>) {
            let done = Reply(done.copy());
            thread::spawn(move || {
                if let Some(handler) = HANDLER.get() {
                    handler.sleep();
                }
                done.block().call(());
            });
        }

        #[unsafe(method(wake))]
        fn wake(&self) {
            thread::spawn(|| {
                if let Some(handler) = HANDLER.get() {
                    handler.wake();
                }
            });
        }
    }

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Provider {}
);

impl Provider {
    /// The settings text the app put in the VPN configuration, if any.
    fn settings_yaml(&self) -> Option<String> {
        // SAFETY: the provider's configuration is set before macOS starts the tunnel.
        let protocol = unsafe { self.protocolConfiguration() };
        crate::vpn::settings_yaml(&*protocol.downcast::<NETunnelProviderProtocol>().ok()?)
    }
}

/// A completion handler that Network Extension gave the provider.
struct Reply<F: ?Sized>(RcBlock<F>);

// SAFETY: Network Extension's completion handlers may be called on any thread, and each is called once.
unsafe impl<F: ?Sized> Send for Reply<F> {}

impl<F: ?Sized> Reply<F> {
    /// The handler, taken through the whole `Reply` so that threads capture that and not the block.
    fn block(&self) -> &RcBlock<F> {
        &self.0
    }
}

/// The running tunnel, for the engine: it writes packets to macOS and changes the network settings.
#[derive(Clone)]
pub struct Tunnel(Retained<Provider>);

// SAFETY: setTunnelNetworkSettings and the packet flow's reads and writes may be called from any thread; the
// provider object itself is only retained and released here, which is thread safe.
unsafe impl Send for Tunnel {}
// SAFETY: as above; none of those calls needs exclusive access.
unsafe impl Sync for Tunnel {}

impl Tunnel {
    /// Applies new network settings, and waits until macOS has. Called from threads of our own, which have
    /// no autorelease pool: one is made here, or what macOS autoreleases would stay until the thread ends.
    pub fn set_settings(&self, settings: &TunnelSettings) -> Result<(), String> {
        autoreleasepool(|_| self.apply(&network_settings(settings)))
    }

    fn apply(&self, ns: &NEPacketTunnelNetworkSettings) -> Result<(), String> {
        let (sender, receiver) = mpsc::channel();
        let done = RcBlock::new(move |error: *mut NSError| {
            // A send fails only when the caller stopped waiting, which it has already reported.
            sender.send(describe(error)).ok();
        });
        // SAFETY: valid settings and handler; macOS copies the handler.
        unsafe {
            self.0
                .setTunnelNetworkSettings_completionHandler(Some(ns), Some(&done))
        };
        receiver
            .recv_timeout(REPLY_TIMEOUT)
            .map_err(|_| "macOS did not apply the tunnel's network settings in time".to_string())?
            .map_err(|message| format!("macOS refused the tunnel's network settings: {message}"))
    }

    /// Hands IP packets to macOS, without copying them: each `NSData` takes its `Vec`, and frees it when macOS lets
    /// go. Packets that are not IPv4 or IPv6 are left out and counted in the error.
    ///
    /// Called from the engine's threads, which never end and have no autorelease pool: as for
    /// [`Tunnel::set_settings`], one is made for each call, or the memory grows with the traffic.
    pub fn write_packets<P: OwnedPacket>(&self, packets: Vec<P>) -> Result<(), String> {
        autoreleasepool(|_| self.write(packets))
    }

    fn write<P: OwnedPacket>(&self, packets: Vec<P>) -> Result<(), String> {
        let (data, families, skipped) = for_macos(packets);
        let refused = write_or_each(data.len(), |packets: Range<usize>| {
            // SAFETY: the packet flow belongs to the provider, and both arrays are as long as each other.
            unsafe {
                self.0.packetFlow().writePackets_withProtocols(
                    &NSArray::from_retained_slice(&data[packets.clone()]),
                    &NSArray::from_retained_slice(&families[packets]),
                )
            }
        });
        if let Some(&first) = refused.first() {
            let family = if families[first].as_i32() == libc::AF_INET6 {
                6
            } else {
                4
            };
            return Err(format!(
                "macOS refused {} of {} packets, the first IPv{family} of {} bytes",
                refused.len(),
                data.len(),
                data[first].length()
            ));
        }
        match skipped {
            0 => Ok(()),
            n => Err(format!("left out {n} packets that were not IP")),
        }
    }
}

/// A packet's own buffer, which can be handed to macOS without a copy: the bytes it gives stay where they are, and
/// unchanged, for as long as it lives, wherever it is moved. Dropping it frees the buffer, or returns it to a pool.
///
/// # Safety
///
/// `as_ref` must give the same bytes, at the same address, every time, until the value is dropped, even after the
/// value itself has moved.
pub unsafe trait OwnedPacket: AsRef<[u8]> + Send + 'static {}

// SAFETY: a Vec's bytes are on the heap and move only when it grows, which needs `&mut`, which nobody has once it is
// handed over.
unsafe impl OwnedPacket for Vec<u8> {}

// SAFETY: the fork's packet keeps its bytes in a `BytesMut` on the heap, which moves only when it grows or is split,
// both of which need `&mut`, which nobody has once it is handed over.
unsafe impl OwnedPacket for ts_packet::PacketMut {}

/// An `NSData` over `packet`'s own bytes, without a copy; `packet` is dropped when macOS releases it.
fn no_copy<P: OwnedPacket>(packet: P) -> Retained<NSData> {
    let bytes = packet.as_ref();
    let (pointer, length) = (NonNull::from(bytes).cast::<c_void>(), bytes.len());
    // Called once, when the data is freed, on whatever thread macOS frees it on: `P` is `Send`.
    let owner = std::cell::Cell::new(Some(packet));
    let deallocator = RcBlock::new(move |_: NonNull<c_void>, _: usize| drop(owner.take()));
    // SAFETY: the bytes stay valid and unchanged until the deallocator drops their owner (`OwnedPacket`), and NSData
    // never writes to bytes it was given this way; the deallocator is retained by the data until it is called.
    unsafe {
        NSData::initWithBytesNoCopy_length_deallocator(
            NSData::alloc(),
            pointer,
            length,
            Some(&deallocator),
        )
    }
}

/// Writes `count` packets with `write`, which says whether macOS took the ones it is given. If it refuses the batch, each
/// is written alone, so that one packet it won't take doesn't lose the others (#35); returns those it refused. macOS
/// doesn't say whether it took a part of a batch it refused: a packet of it may arrive twice, which TCP and DNS bear,
/// rather than all being lost.
fn write_or_each(count: usize, mut write: impl FnMut(Range<usize>) -> bool) -> Vec<usize> {
    if count == 0 || write(0..count) {
        return Vec::new();
    }
    if count == 1 {
        return vec![0];
    }
    (0..count).filter(|&i| !write(i..i + 1)).collect()
}

/// The packets as macOS takes them, each `NSData` over the packet's own buffer, with their families; and how many were
/// left out as not IP.
fn for_macos<P: OwnedPacket>(
    packets: Vec<P>,
) -> (Vec<Retained<NSData>>, Vec<Retained<NSNumber>>, usize) {
    let mut data = Vec::with_capacity(packets.len());
    let mut families = Vec::with_capacity(packets.len());
    let mut skipped = 0;
    for packet in packets {
        match family(packet.as_ref()) {
            Some(family) => {
                data.push(no_copy(packet));
                families.push(family.clone());
            }
            None => skipped += 1,
        }
    }
    (data, families, skipped)
}

/// The address family macOS wants with a packet, from its IP version: one of two numbers made once, not one per
/// packet.
fn family(packet: &[u8]) -> Option<&'static Retained<NSNumber>> {
    static FAMILIES: OnceLock<[Retained<NSNumber>; 2]> = OnceLock::new();
    let [v4, v6] = FAMILIES.get_or_init(|| {
        [
            NSNumber::new_i32(libc::AF_INET),
            NSNumber::new_i32(libc::AF_INET6),
        ]
    });
    match packet.first()? >> 4 {
        4 => Some(v4),
        6 => Some(v6),
        _ => None,
    }
}

fn start(tunnel: &Tunnel, options: StartOptions) -> Result<(), String> {
    let handler = HANDLER.get().ok_or("the tunnel has no engine")?;
    // First, or they could replace what the engine sets.
    tunnel.apply(&bare_settings())?;
    handler.start(tunnel.clone(), options)?;
    READING.store(true, Ordering::SeqCst);
    read_next(tunnel.clone());
    Ok(())
}

/// Reads the next packets from macOS, then asks for more, until the tunnel stops.
fn read_next(tunnel: Tunnel) {
    if !READING.load(Ordering::SeqCst) {
        return;
    }
    let next = tunnel.clone();
    let got = RcBlock::new(
        move |packets: NonNull<NSArray<NSData>>, _: NonNull<NSArray<NSNumber>>| {
            // SAFETY: macOS passes a valid array for the duration of the call.
            let packets = unsafe { packets.as_ref() };
            // SAFETY: macOS's array and its packets, immutable data, live for the call and nothing changes them;
            // the slices go no further than the handler's call.
            let packets: Vec<&[u8]> = unsafe { packets.iter_unchecked() }
                // SAFETY: as above.
                .map(|p| unsafe { p.as_bytes_unchecked() })
                .collect();
            if let Some(handler) = HANDLER.get() {
                handler.packets_from_os(&packets);
            }
            read_next(next.clone());
        },
    );
    // SAFETY: the packet flow belongs to the provider; macOS copies the handler.
    unsafe { tunnel.0.packetFlow().readPacketsWithCompletionHandler(&got) };
}

fn describe(error: *mut NSError) -> Result<(), String> {
    // SAFETY: macOS passes nil or a valid error for the duration of the call.
    match unsafe { error.as_ref() } {
        None => Ok(()),
        Some(error) => Err(error.localizedDescription().to_string()),
    }
}

fn error(message: &str) -> Retained<NSError> {
    let info = NSDictionary::<NSString, AnyObject>::from_retained_objects(
        &[NSError::NSLocalizedDescriptionKey()],
        &[Retained::into_super(Retained::into_super(
            NSString::from_str(message),
        ))],
    );
    // SAFETY: a valid domain and a dictionary of string keys.
    unsafe {
        NSError::errorWithDomain_code_userInfo(&NSString::from_str(ERROR_DOMAIN), 1, Some(&info))
    }
}

/// The provider class, registered with the Objective-C runtime.
pub fn register() -> &'static AnyClass {
    Provider::class()
}

/// Runs the system extension with `handler` as its engine. Call once, from `main`.
/// `serve` runs once the extension has started, before the main thread is handed to dispatch: it may start
/// the extension's own services.
pub fn run(handler: impl TunnelHandler, serve: impl FnOnce()) -> ! {
    if HANDLER.set(Box::new(handler)).is_err() {
        panic!("the tunnel's engine is set once per process");
    }
    register();
    // SAFETY: called once, before handing the main thread to dispatch.
    unsafe { NEProvider::startSystemExtensionMode() };
    serve();
    dispatch2::dispatch_main()
}

/// The extension's Mach service: `NetworkExtension.NEMachServiceName` in its Info.plist, which macOS registers
/// for it. `None` outside an extension.
pub fn mach_service_name() -> Option<String> {
    let bundle = objc2_foundation::NSBundle::mainBundle();
    let extension = bundle.objectForInfoDictionaryKey(&NSString::from_str("NetworkExtension"))?;
    let extension = extension.downcast::<NSDictionary>().ok()?;
    let name = extension.objectForKey(&NSString::from_str("NEMachServiceName"))?;
    Some(name.downcast::<NSString>().ok()?.to_string())
}

#[cfg(test)]
mod tests {
    use std::{
        alloc::{GlobalAlloc, Layout, System},
        sync::atomic::AtomicUsize,
    };

    use super::*;

    /// A batch macOS refuses is written packet by packet, and only the packet it refuses again is lost; a batch it takes
    /// is written once.
    #[test]
    fn one_packet_refused_loses_only_itself() {
        let mut calls = Vec::new();
        let refused = write_or_each(5, |packets| {
            calls.push(packets.clone());
            !packets.contains(&2)
        });
        assert_eq!(refused, [2]);
        assert_eq!(calls, [0..5, 0..1, 1..2, 2..3, 3..4, 4..5]);

        let mut calls = 0;
        assert!(
            write_or_each(5, |_| {
                calls += 1;
                true
            })
            .is_empty()
        );
        assert_eq!(calls, 1);
        assert_eq!(write_or_each(1, |_| false), [0]);
        assert!(write_or_each(0, |_| unreachable!()).is_empty());
    }

    /// The system's allocator, counting how often the buffer at [`WATCHED`] is freed.
    struct Watching;

    static WATCHED: AtomicUsize = AtomicUsize::new(0);
    static FREED: AtomicUsize = AtomicUsize::new(0);

    // SAFETY: every call goes to the system allocator with its own arguments; the counting reads only the address.
    unsafe impl GlobalAlloc for Watching {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: as the caller promises for `layout`.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if ptr as usize == WATCHED.load(Ordering::SeqCst) {
                FREED.fetch_add(1, Ordering::SeqCst);
            }
            // SAFETY: `ptr` came from `alloc` with `layout`, as the caller promises.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[global_allocator]
    static ALLOCATOR: Watching = Watching;

    /// A packet for macOS is not copied: its `NSData` reads the packet's own buffer, which stays as it was while
    /// macOS holds it, and is freed once, when macOS lets go.
    #[test]
    fn a_packet_for_macos_is_not_copied_and_is_freed_once() {
        let packet: Vec<u8> = (0..1280u32).map(|i| 0x40 | (i % 7) as u8).collect();
        let (buffer, expected) = (packet.as_ptr(), packet.clone());
        WATCHED.store(buffer as usize, Ordering::SeqCst);
        let (mut data, families, skipped) = for_macos(vec![packet, vec![0x00]]);
        assert_eq!((data.len(), families.len(), skipped), (1, 1, 1));
        // SAFETY: nothing writes to this data, which is not mutable.
        let bytes = unsafe { data[0].as_bytes_unchecked() };
        assert!(std::ptr::eq(bytes.as_ptr(), buffer));

        // macOS keeps it (one more reference), while the engine's own goes, and memory is used meanwhile.
        let held = data.pop().unwrap();
        drop((data, families));
        let busy: Vec<Vec<u8>> = (0..64).map(|i| vec![i; 1280]).collect();
        assert_eq!(
            FREED.load(Ordering::SeqCst),
            0,
            "freed while macOS holds it"
        );
        // SAFETY: as above.
        assert_eq!(unsafe { held.as_bytes_unchecked() }, &expected[..]);
        drop(busy);

        drop(held);
        let freed = FREED.load(Ordering::SeqCst);
        WATCHED.store(0, Ordering::SeqCst);
        assert_eq!(freed, 1);
    }

    #[test]
    fn packets_get_their_family_from_the_version() {
        let number = |packet: &[u8]| family(packet).map(|n| n.as_i32());
        assert_eq!(number(&[0x45, 0, 0, 20]), Some(libc::AF_INET));
        assert_eq!(number(&[0x60, 0, 0, 0]), Some(libc::AF_INET6));
        assert_eq!(number(&[0x00]), None);
        assert_eq!(number(&[]), None);
        // The same two each time.
        assert!(std::ptr::eq(
            family(&[0x45]).unwrap(),
            family(&[0x46]).unwrap()
        ));
    }

    #[test]
    fn errors_carry_the_message() {
        let error = error("no engine");
        assert_eq!(error.localizedDescription().to_string(), "no engine");
        assert_eq!(error.domain().to_string(), ERROR_DOMAIN);
        assert_eq!(
            describe(Retained::as_ptr(&error).cast_mut()),
            Err("no engine".to_string())
        );
        assert_eq!(describe(ptr::null_mut()), Ok(()));
    }
}
