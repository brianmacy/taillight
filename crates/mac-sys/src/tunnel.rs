//! The packet tunnel provider: the class macOS starts in the system extension, and the tunnel it hands to the engine.
//!
//! Network Extension calls the provider on its own queue. Every call goes to the [`TunnelHandler`] on a thread of
//! its own, so a slow start or login never holds up the others.

use std::{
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
    ClassType, Message, define_class,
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
    /// Starts the engine and returns the tunnel's first network settings, or `None` for settings that carry nothing
    /// yet (no addresses, routes or DNS). `tunnel` stays valid until [`stop`](Self::stop), for writing packets and
    /// changing the settings later.
    fn start(
        &self,
        tunnel: Tunnel,
        options: StartOptions,
    ) -> Result<Option<TunnelSettings>, String>;
    /// Stops the engine. The tunnel is gone once this returns.
    fn stop(&self);
    /// Answers a message from the app (see `taillight_core::ipc`).
    fn message(&self, message: Vec<u8>) -> Vec<u8>;
    /// The Mac is about to sleep.
    fn sleep(&self);
    /// The Mac woke up.
    fn wake(&self);
    /// Packets that macOS sent into the tunnel, each a whole IP packet.
    fn packets_from_os(&self, packets: Vec<Vec<u8>>);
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

    /// Hands IP packets to macOS. Packets that are not IPv4 or IPv6 are left out and counted in the error.
    ///
    /// Called from the engine's threads, which never end and have no autorelease pool: as for
    /// [`Tunnel::set_settings`], one is made for each call, or the memory grows with the traffic.
    pub fn write_packets<P: AsRef<[u8]>>(&self, packets: &[P]) -> Result<(), String> {
        autoreleasepool(|_| self.write(packets))
    }

    fn write<P: AsRef<[u8]>>(&self, packets: &[P]) -> Result<(), String> {
        let mut data = Vec::with_capacity(packets.len());
        let mut families = Vec::with_capacity(packets.len());
        for packet in packets.iter().map(AsRef::as_ref) {
            if let Some(family) = family(packet) {
                data.push(NSData::with_bytes(packet));
                families.push(NSNumber::new_i32(family));
            }
        }
        let skipped = packets.len() - data.len();
        if !data.is_empty() {
            // SAFETY: the packet flow belongs to the provider, and both arrays are as long as each other.
            let written = unsafe {
                self.0.packetFlow().writePackets_withProtocols(
                    &NSArray::from_retained_slice(&data),
                    &NSArray::from_retained_slice(&families),
                )
            };
            if !written {
                return Err(format!("macOS refused {} packets", data.len()));
            }
        }
        match skipped {
            0 => Ok(()),
            n => Err(format!("left out {n} packets that were not IP")),
        }
    }
}

/// The address family macOS wants with a packet, from its IP version.
fn family(packet: &[u8]) -> Option<i32> {
    match packet.first()? >> 4 {
        4 => Some(libc::AF_INET),
        6 => Some(libc::AF_INET6),
        _ => None,
    }
}

fn start(tunnel: &Tunnel, options: StartOptions) -> Result<(), String> {
    let handler = HANDLER.get().ok_or("the tunnel has no engine")?;
    match handler.start(tunnel.clone(), options)? {
        Some(settings) => tunnel.set_settings(&settings)?,
        None => tunnel.apply(&bare_settings())?,
    }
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
            let packets = packets.iter().map(|p| p.to_vec()).collect();
            if let Some(handler) = HANDLER.get() {
                handler.packets_from_os(packets);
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
    use super::*;

    #[test]
    fn packets_get_their_family_from_the_version() {
        assert_eq!(family(&[0x45, 0, 0, 20]), Some(libc::AF_INET));
        assert_eq!(family(&[0x60, 0, 0, 0]), Some(libc::AF_INET6));
        assert_eq!(family(&[0x00]), None);
        assert_eq!(family(&[]), None);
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
