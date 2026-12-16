//! The app's side of the system extension: asking macOS to install or update it.

use std::{sync::mpsc, time::Duration};

use dispatch2::DispatchQueue;
use objc2::{
    AnyThread, DefinedClass, define_class, msg_send, rc::Retained, runtime::ProtocolObject,
};
use objc2_foundation::{NSError, NSObject, NSObjectProtocol, NSString};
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
            _: &OSSystemExtensionProperties,
            _: &OSSystemExtensionProperties,
        ) -> OSSystemExtensionReplacementAction {
            // The app's copy is the one to run, newer or not: it is what the app speaks to.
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
            Event::Finished(_) => return Ok(Activation::Activated),
            Event::Failed(message) => {
                return Err(format!("macOS did not install the extension: {message}"));
            }
        }
    }
}
