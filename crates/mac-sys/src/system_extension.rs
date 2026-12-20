//! The app's side of the system extension: asking macOS to install or update it.

use std::{sync::mpsc, time::Duration};

use dispatch2::DispatchQueue;
use objc2::{
    AnyThread, DefinedClass, define_class, msg_send, rc::Retained, runtime::ProtocolObject,
};
use objc2_foundation::{NSArray, NSError, NSObject, NSObjectProtocol, NSString};
use objc2_system_extensions::{
    OSSystemExtensionManager, OSSystemExtensionProperties, OSSystemExtensionReplacementAction,
    OSSystemExtensionRequest, OSSystemExtensionRequestDelegate, OSSystemExtensionRequestResult,
};

/// How it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activation {
    /// The extension is installed and enabled.
    Activated,
    /// It will be, after the Mac restarts.
    AfterRestart,
}

/// What macOS reported.
enum Event {
    NeedsApproval,
    /// The builds of the extension that are enabled.
    Found(Vec<String>),
    Finished(OSSystemExtensionRequestResult),
    Failed(String),
}

define_class!(
    /// Hears how an activation request goes.
    // SAFETY: NSObject may be subclassed, and Watcher does not implement Drop.
    #[unsafe(super(NSObject))]
    #[ivars = mpsc::Sender<Event>]
    struct Watcher;

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Watcher {}

    // SAFETY: the signatures match OSSystemExtensionRequestDelegate.
    unsafe impl OSSystemExtensionRequestDelegate for Watcher {
        #[unsafe(method(request:actionForReplacingExtension:withExtension:))]
        fn replace(
            &self,
            _: &OSSystemExtensionRequest,
            existing: &OSSystemExtensionProperties,
            new: &OSSystemExtensionProperties,
        ) -> OSSystemExtensionReplacementAction {
            // SAFETY: only read.
            let (existing, new) = unsafe { (existing.bundleVersion(), new.bundleVersion()) };
            let (existing, new) = (existing.to_string(), new.to_string());
            if is_older(&new, &existing) {
                self.tell(Event::Failed(older(&new, &existing)));
                return OSSystemExtensionReplacementAction::Cancel;
            }
            OSSystemExtensionReplacementAction::Replace
        }

        #[unsafe(method(requestNeedsUserApproval:))]
        fn needs_approval(&self, _: &OSSystemExtensionRequest) {
            self.tell(Event::NeedsApproval);
        }

        #[unsafe(method(request:didFinishWithResult:))]
        fn finished(&self, _: &OSSystemExtensionRequest, result: OSSystemExtensionRequestResult) {
            self.tell(Event::Finished(result));
        }

        #[unsafe(method(request:foundProperties:))]
        fn found(
            &self,
            _: &OSSystemExtensionRequest,
            found: &NSArray<OSSystemExtensionProperties>,
        ) {
            let enabled = found.iter().filter(|it| {
                // SAFETY: only read, as `bundleVersion` below.
                unsafe { it.isEnabled() && !it.isUninstalling() }
            });
            // SAFETY: as above.
            let builds = enabled.map(|it| unsafe { it.bundleVersion() }.to_string());
            self.tell(Event::Found(builds.collect()));
        }

        #[unsafe(method(request:didFailWithError:))]
        fn failed(&self, _: &OSSystemExtensionRequest, error: &NSError) {
            self.tell(Event::Failed(format!(
                "{} ({} {})",
                error.localizedDescription(),
                error.domain(),
                error.code()
            )));
        }
    }
);

impl Watcher {
    fn new(events: mpsc::Sender<Event>) -> Retained<Self> {
        let this = Self::alloc().set_ivars(events);
        // SAFETY: NSObject's init, on a fresh object.
        unsafe { msg_send![super(this), init] }
    }

    fn tell(&self, event: Event) {
        // The receiver is gone only once `activate` gave up waiting, which it has reported.
        self.ivars().send(event).ok();
    }
}

/// Whether the build `new` is older than `installed`, as macOS counts `CFBundleVersion`: number by number. An older
/// tunnel could have faults that were fixed since, so it never takes a newer one's place.
pub fn is_older(new: &str, installed: &str) -> bool {
    let numbers = |build: &str| -> Vec<u64> {
        let mut numbers: Vec<u64> = build.split('.').map(|n| n.parse().unwrap_or(0)).collect();
        while numbers.last() == Some(&0) {
            numbers.pop();
        }
        numbers
    };
    numbers(new) < numbers(installed)
}

/// Why the build `new` is not installed.
pub fn older(new: &str, installed: &str) -> String {
    format!(
        "this app's tunnel is of build {new}, older than the installed one of build {installed}: install a newer \
         Taillight, or remove the app first to go back to this one"
    )
}

/// How long macOS may take to say which extensions there are.
const LOOK: Duration = Duration::from_secs(30);

/// The enabled build (`CFBundleVersion`) of the extension `identifier`; `None` if it is not installed. Never call it on
/// the main thread.
pub fn installed_build(identifier: &str) -> Result<Option<String>, String> {
    let (sender, events) = mpsc::channel();
    let watcher = Watcher::new(sender);
    let queue = DispatchQueue::new("com.brianmacy.taillight.extension", None);
    // SAFETY: a valid identifier and a serial queue of our own for the delegate's calls.
    let request = unsafe {
        OSSystemExtensionRequest::propertiesRequestForExtension_queue(
            &NSString::from_str(identifier),
            &queue,
        )
    };
    // SAFETY: the watcher outlives the request's use of it: both live until this function returns.
    unsafe {
        request.setDelegate(Some(ProtocolObject::from_ref(&*watcher)));
        OSSystemExtensionManager::sharedManager().submitRequest(&request);
    }
    loop {
        match events.recv_timeout(LOOK) {
            Ok(Event::Found(builds)) => return Ok(builds.into_iter().next()),
            Ok(Event::Failed(why)) => {
                return Err(format!(
                    "macOS did not say which extension is installed: {why}"
                ));
            }
            Ok(_) => {}
            Err(_) => return Err("macOS did not say which extension is installed in time".into()),
        }
    }
}

/// Asks macOS to install or update the extension `identifier`, which must be inside this app. Calls `needs_approval`
/// if the user has to allow it in System Settings, then waits up to `wait` for that. Never call it on the main thread.
pub fn activate(
    identifier: &str,
    wait: Duration,
    needs_approval: impl FnOnce(),
) -> Result<Activation, String> {
    let (sender, events) = mpsc::channel();
    let watcher = Watcher::new(sender);
    let queue = DispatchQueue::new("com.brianmacy.taillight.activation", None);
    // SAFETY: a valid identifier and a serial queue of our own for the delegate's calls.
    let request = unsafe {
        OSSystemExtensionRequest::activationRequestForExtension_queue(
            &NSString::from_str(identifier),
            &queue,
        )
    };
    // SAFETY: the watcher outlives the request's use of it: both live until this function returns.
    unsafe {
        request.setDelegate(Some(ProtocolObject::from_ref(&*watcher)));
        OSSystemExtensionManager::sharedManager().submitRequest(&request);
    }
    let mut needs_approval = Some(needs_approval);
    loop {
        let event = events
            .recv_timeout(wait)
            .map_err(|_| "macOS did not finish installing the extension in time")?;
        match event {
            Event::NeedsApproval => {
                if let Some(tell) = needs_approval.take() {
                    tell();
                }
            }
            Event::Finished(OSSystemExtensionRequestResult::WillCompleteAfterReboot) => {
                return Ok(Activation::AfterRestart);
            }
            Event::Found(_) => {}
            Event::Finished(_) => return Ok(Activation::Activated),
            Event::Failed(message) => {
                return Err(format!("macOS did not install the extension: {message}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_are_compared_as_numbers() {
        for (new, installed) in [("99", "126"), ("1.2", "1.10"), ("1", "1.0.1"), ("x", "1")] {
            assert!(is_older(new, installed), "{new} {installed}");
            assert!(!is_older(installed, new), "{installed} {new}");
        }
        assert!(!is_older("126", "126") && !is_older("1.0", "1"));
    }
}
