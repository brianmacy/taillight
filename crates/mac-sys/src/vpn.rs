//! The app's side of the VPN: its configuration in macOS, connecting and disconnecting, and messages to the tunnel.
//!
//! macOS answers some of these calls on the main thread, so never call them there: the main thread must be free to
//! run its queue (see [`crate::off_main::run`]).

use std::{sync::mpsc, time::Duration};

use block2::RcBlock;
use objc2::{AnyThread, rc::Retained, runtime::AnyObject};
use objc2_foundation::{NSArray, NSData, NSDictionary, NSError, NSString};
use objc2_network_extension::{
    NEOnDemandRule, NEOnDemandRuleConnect, NEOnDemandRuleInterfaceType, NETunnelProviderManager,
    NETunnelProviderProtocol, NETunnelProviderSession, NEVPNStatus,
};

use crate::tunnel::SETTINGS_KEY;

/// The tunnel extension's bundle identifier.
pub const TUNNEL_ID: &str = "com.brianmacy.taillight.tunnel";
/// The VPN's name in System Settings.
const NAME: &str = "Taillight";
/// How long macOS may take to load or save the configuration.
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the tunnel may take to answer; a login waits for control.
const MESSAGE_TIMEOUT: Duration = Duration::from_secs(30);

/// The VPN's connection, as macOS reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnStatus {
    /// The configuration is not usable.
    Invalid,
    /// Off.
    Disconnected,
    /// Coming up.
    Connecting,
    /// Up.
    Connected,
    /// Coming up again after a network change.
    Reasserting,
    /// Going down.
    Disconnecting,
}

/// Taillight's VPN configuration in macOS.
pub struct Manager(Retained<NETunnelProviderManager>);

// SAFETY: the manager's methods may be called from any thread; macOS serializes them and answers on its own queues.
unsafe impl Send for Manager {}

fn describe(error: &NSError) -> String {
    format!(
        "{} ({} {})",
        error.localizedDescription(),
        error.domain(),
        error.code()
    )
}

fn raw_describe(error: *mut NSError) -> Result<(), String> {
    // SAFETY: completion handlers receive nil or a valid NSError that lives for the call.
    unsafe { error.as_ref() }.map_or(Ok(()), |error| Err(describe(error)))
}

/// Waits for a completion handler that reports only success or failure.
fn wait_for(what: &str, begin: impl FnOnce(&RcBlock<dyn Fn(*mut NSError)>)) -> Result<(), String> {
    let (sender, reply) = mpsc::channel();
    let done = RcBlock::new(move |error: *mut NSError| {
        // The receiver is gone only after a timeout, which is reported below.
        sender.send(raw_describe(error)).ok();
    });
    begin(&done);
    reply
        .recv_timeout(REPLY_TIMEOUT)
        .map_err(|_| format!("{what}: macOS did not answer"))?
        .map_err(|message| format!("{what}: {message}"))
}

/// The configuration for the tunnel, holding the settings file's text.
pub(crate) fn protocol(settings_yaml: &str) -> Retained<NETunnelProviderProtocol> {
    let config = NSDictionary::<NSString, AnyObject>::from_retained_objects(
        &[&*NSString::from_str(SETTINGS_KEY)],
        &[Retained::into_super(Retained::into_super(
            NSString::from_str(settings_yaml),
        ))],
    );
    // SAFETY: a fresh object; each setter takes a valid object of its type.
    unsafe {
        let protocol = NETunnelProviderProtocol::init(NETunnelProviderProtocol::alloc());
        protocol.setProviderBundleIdentifier(Some(&NSString::from_str(TUNNEL_ID)));
        protocol.setServerAddress(Some(&NSString::from_str(NAME)));
        protocol.setProviderConfiguration(Some(&config));
        // The tunnel's routes win over more specific ones of other interfaces, such as a hostile DHCP server's, so
        // that what the menu bar icon says is where traffic goes. The excluded routes, the bypass list, still go
        // outside (brianmacy/taillight#21).
        protocol.setEnforceRoutes(true);
        protocol
    }
}

/// Whether a tunnel configuration has its routes win over other interfaces', as [`protocol`] makes it.
pub(crate) fn enforces_routes(protocol: &NETunnelProviderProtocol) -> bool {
    // SAFETY: a getter on a valid configuration.
    unsafe { protocol.enforceRoutes() }
}

/// The settings text a tunnel configuration holds, if any.
pub(crate) fn settings_yaml(protocol: &NETunnelProviderProtocol) -> Option<String> {
    // SAFETY: a getter on a valid configuration.
    let config = unsafe { protocol.providerConfiguration() }?;
    let value = config.objectForKey(&NSString::from_str(SETTINGS_KEY))?;
    Some(value.downcast::<NSString>().ok()?.to_string())
}

impl Manager {
    /// Taillight's configuration, if the app has saved one.
    pub fn load() -> Result<Option<Manager>, String> {
        let (sender, reply) = mpsc::channel();
        let done = RcBlock::new(
            move |managers: *mut NSArray<NETunnelProviderManager>, error: *mut NSError| {
                let result = raw_describe(error).map(|()| {
                    // SAFETY: nil or a valid array that lives for the call.
                    let managers = unsafe { managers.as_ref() };
                    managers
                        .map(|m| m.to_vec())
                        .unwrap_or_default()
                        .into_iter()
                        .map(Manager)
                        .collect::<Vec<_>>()
                });
                // As in wait_for.
                sender.send(result).ok();
            },
        );
        // SAFETY: a valid handler; macOS copies it.
        unsafe { NETunnelProviderManager::loadAllFromPreferencesWithCompletionHandler(&done) };
        let managers = reply
            .recv_timeout(REPLY_TIMEOUT)
            .map_err(|_| "loading the VPN configuration: macOS did not answer".to_string())?
            .map_err(|message| format!("loading the VPN configuration: {message}"))?;
        Ok(managers
            .into_iter()
            .find(|m| m.tunnel_id().as_deref() == Some(TUNNEL_ID)))
    }

    /// Taillight's configuration, or a new one that is not saved yet.
    pub fn load_or_create() -> Result<Manager, String> {
        match Manager::load()? {
            Some(manager) => Ok(manager),
            // SAFETY: a fresh manager.
            None => Ok(Manager(unsafe { NETunnelProviderManager::new() })),
        }
    }

    fn tunnel_id(&self) -> Option<String> {
        // SAFETY: getters on a loaded manager.
        let protocol = unsafe { self.0.protocolConfiguration() }?;
        let protocol = protocol.downcast::<NETunnelProviderProtocol>().ok()?;
        // SAFETY: as above.
        Some(unsafe { protocol.providerBundleIdentifier() }?.to_string())
    }

    /// The settings text saved in the configuration, if any.
    pub fn settings_yaml(&self) -> Option<String> {
        // SAFETY: a getter on a loaded manager.
        let protocol = unsafe { self.0.protocolConfiguration() }?;
        settings_yaml(&*protocol.downcast::<NETunnelProviderProtocol>().ok()?)
    }

    /// Whether the saved configuration is as [`Manager::save`] makes it now with `settings_yaml`: one saved by an older
    /// version lacks [`enforces_routes`].
    pub fn is_current(&self, settings_yaml: &str) -> bool {
        // SAFETY: a getter on a loaded manager.
        let protocol = unsafe { self.0.protocolConfiguration() };
        let protocol = protocol.and_then(|p| p.downcast::<NETunnelProviderProtocol>().ok());
        protocol.is_some_and(|p| {
            enforces_routes(&p) && self::settings_yaml(&p).as_deref() == Some(settings_yaml)
        })
    }

    /// Saves the configuration with `settings_yaml`, enabled, and loads it again as macOS asks before connecting.
    /// The first save asks the user to allow the VPN configuration.
    pub fn save(&self, settings_yaml: &str) -> Result<(), String> {
        let protocol = protocol(settings_yaml);
        // SAFETY: setters taking valid objects.
        unsafe {
            self.0.setProtocolConfiguration(Some(&protocol));
            self.0
                .setLocalizedDescription(Some(&NSString::from_str(NAME)));
            self.0.setEnabled(true);
        }
        // SAFETY: valid handlers; macOS copies them.
        wait_for("saving the VPN configuration", |done| unsafe {
            self.0.saveToPreferencesWithCompletionHandler(Some(done))
        })?;
        // SAFETY: as above.
        wait_for("loading the VPN configuration", |done| unsafe {
            self.0.loadFromPreferencesWithCompletionHandler(done)
        })
    }

    fn session(&self) -> Result<Retained<NETunnelProviderSession>, String> {
        // SAFETY: a getter on a loaded manager.
        let connection = unsafe { self.0.connection() };
        connection
            .downcast::<NETunnelProviderSession>()
            .map_err(|_| "the VPN is not Taillight's tunnel".to_string())
    }

    /// Connects. Returns once macOS has begun; [`status`](Self::status) tells when it is up.
    pub fn start(&self) -> Result<(), String> {
        // SAFETY: a session of a saved configuration.
        unsafe { self.session()?.startTunnelWithOptions_andReturnError(None) }
            .map_err(|error| format!("connecting: {}", describe(&error)))
    }

    /// Disconnects.
    pub fn stop(&self) -> Result<(), String> {
        // SAFETY: as above.
        unsafe { self.session()?.stopTunnel() };
        Ok(())
    }

    /// The connection's status.
    pub fn status(&self) -> VpnStatus {
        // SAFETY: getters on a loaded manager.
        match unsafe { self.0.connection().status() } {
            NEVPNStatus::Disconnected => VpnStatus::Disconnected,
            NEVPNStatus::Connecting => VpnStatus::Connecting,
            NEVPNStatus::Connected => VpnStatus::Connected,
            NEVPNStatus::Reasserting => VpnStatus::Reasserting,
            NEVPNStatus::Disconnecting => VpnStatus::Disconnecting,
            _ => VpnStatus::Invalid,
        }
    }

    /// Whether macOS keeps the tunnel up: it connects at boot, and again after it drops, while on.
    pub fn stays_connected(&self) -> bool {
        // SAFETY: a getter on a loaded manager.
        unsafe { self.0.isOnDemandEnabled() }
    }

    /// Turns [`stays_connected`](Self::stays_connected) on or off, with one rule: connect on any
    /// network. It has to be off before [`stop`](Self::stop), or macOS connects again at once.
    pub fn set_stays_connected(&self, on: bool) -> Result<(), String> {
        // SAFETY: a fresh rule, and setters taking valid objects.
        unsafe {
            let rule = NEOnDemandRuleConnect::new();
            rule.setInterfaceTypeMatch(NEOnDemandRuleInterfaceType::Any);
            let rule: Retained<NEOnDemandRule> = Retained::into_super(rule);
            self.0
                .setOnDemandRules(Some(&NSArray::from_retained_slice(&[rule])));
            self.0.setOnDemandEnabled(on);
        }
        // SAFETY: valid handlers; macOS copies them.
        wait_for("saving the VPN configuration", |done| unsafe {
            self.0.saveToPreferencesWithCompletionHandler(Some(done))
        })?;
        // SAFETY: as above.
        wait_for("loading the VPN configuration", |done| unsafe {
            self.0.loadFromPreferencesWithCompletionHandler(done)
        })
    }

    /// Sends a message to the running tunnel and waits for its answer.
    pub fn send(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let session = self.session()?;
        let (sender, reply) = mpsc::channel();
        let done = RcBlock::new(move |answer: *mut NSData| {
            // SAFETY: nil or valid data that lives for the call.
            let answer = unsafe { answer.as_ref() }.map(|data| data.to_vec());
            // As in wait_for.
            sender.send(answer).ok();
        });
        let mut error = None;
        // SAFETY: valid data and handler; macOS copies the handler.
        let sent = unsafe {
            session.sendProviderMessage_returnError_responseHandler(
                &NSData::with_bytes(message),
                Some(&mut error),
                Some(&done),
            )
        };
        if !sent {
            let reason = error.map_or_else(|| "no reason given".to_string(), |e| describe(&e));
            return Err(format!("the tunnel did not take the message: {reason}"));
        }
        reply
            .recv_timeout(MESSAGE_TIMEOUT)
            .map_err(|_| "the tunnel did not answer in time".to_string())?
            .ok_or_else(|| "the tunnel is not running".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_carries_the_settings() {
        let yaml = "exit_node: mini\nbypass: [local, 17.0.0.0/8]\n";
        let protocol = protocol(yaml);
        assert_eq!(settings_yaml(&protocol).as_deref(), Some(yaml));
        // SAFETY: a getter on an object made above.
        let id = unsafe { protocol.providerBundleIdentifier() }.map(|s| s.to_string());
        assert_eq!(id.as_deref(), Some(TUNNEL_ID));
        assert!(enforces_routes(&protocol));
    }
}
