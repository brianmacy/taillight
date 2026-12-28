//! Which way of quitting the app is the user's own (brianmacy/taillight#42).
//!
//! *Quit Taillight* and ⌘Q in the app's menus send the menu's own `quit:`. Every other quit reaches AppKit's
//! `terminate:`, and what asked for it is told apart here, in `applicationShouldTerminate:`, from the Apple event being
//! handled:
//! - macOS's quit event with a reason (`kAEQuitReason`): logging out, restarting, shutting down. Left alone.
//! - The same event without a reason, sent by the Dock: *Quit* in the Dock's menu, or Q in the app switcher, which the
//!   Dock runs. The user's quit, while a window has put the app in the Dock.
//! - The same event from another process of this app: `taillight` quitting it for an update or a new extension
//!   ([`quit_others`](crate::program::quit_others)). Left alone.
//! - No Apple event: this app ending itself, as for its own update ([`quit`](crate::program::quit)). Left alone.
//! - Anything else, or what can't be read: left alone, for a quit that is not known to be the user's must not stop the
//!   tunnel.

use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, rc::Retained,
    runtime::ProtocolObject,
};
use objc2_app_kit::{
    NSApplication, NSApplicationDelegate, NSApplicationTerminateReply, NSRunningApplication,
};
use objc2_foundation::{NSAppleEventDescriptor, NSAppleEventManager, NSObject, NSObjectProtocol};

/// A four-character code of the Apple event headers.
type Code = u32;

const fn code(text: &[u8; 4]) -> Code {
    u32::from_be_bytes(*text)
}

/// `kCoreEventClass` and `kAEQuitApplication` (AppleEvents.h): macOS's quit event.
const CORE_EVENT_CLASS: Code = code(b"aevt");
const QUIT_APPLICATION: Code = code(b"quit");
/// `kAEQuitReason` (AERegistry.h): in a quit event, if there, why it was sent.
const QUIT_REASON: Code = code(b"why?");
/// `keySenderPIDAttr` (AEDataModel.h): the process that sent the event.
const SENDER_PID: Code = code(b"spid");
/// The Dock, which also runs the app switcher.
const DOCK: &str = "com.apple.dock";

/// What asked the app to quit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Asker {
    /// No Apple event: this app itself.
    ThisApp,
    /// An Apple event, from the process with this bundle identifier, if it has one.
    Process(Option<String>),
}

/// The Apple event being handled when the app is asked to quit, as far as it matters here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QuitEvent {
    /// Its class and ID.
    pub(crate) event: (Code, Code),
    /// `kAEQuitReason`, if it has one.
    pub(crate) reason: Option<Code>,
}

/// Whether a quit is the user's own, from what was being handled and who sent it. Only macOS's quit event without a
/// reason, from the Dock, is.
pub(crate) fn is_users_quit(event: Option<&QuitEvent>, asker: &Asker) -> bool {
    let Some(event) = event else {
        return false;
    };
    let Asker::Process(Some(sender)) = asker else {
        return false;
    };
    event.event == (CORE_EVENT_CLASS, QUIT_APPLICATION) && event.reason.is_none() && sender == DOCK
}

/// The Apple event AppKit is handling now, and who sent it.
fn current() -> (Option<QuitEvent>, Asker) {
    let manager = NSAppleEventManager::sharedAppleEventManager();
    let Some(event) = manager.currentAppleEvent() else {
        return (None, Asker::ThisApp);
    };
    // The methods that take and give four-character codes are called directly: objc2-foundation has them only with
    // objc2-core-services, a crate more for four methods.
    // SAFETY: NSAppleEventDescriptor's `paramDescriptorForKeyword:` takes an AEKeyword (UInt32) and returns a
    // descriptor or nil.
    let reason: Option<Retained<NSAppleEventDescriptor>> =
        unsafe { msg_send![&*event, paramDescriptorForKeyword: QUIT_REASON] };
    // SAFETY: as above, for `attributeDescriptorForKeyword:`.
    let sender: Option<Retained<NSAppleEventDescriptor>> =
        unsafe { msg_send![&*event, attributeDescriptorForKeyword: SENDER_PID] };
    // SAFETY: `eventClass` and `eventID` take nothing and return an AEEventClass and an AEEventID (UInt32).
    let class: Code = unsafe { msg_send![&*event, eventClass] };
    // SAFETY: as above.
    let id: Code = unsafe { msg_send![&*event, eventID] };
    let sender = sender
        .map(|pid| pid.int32Value())
        .and_then(NSRunningApplication::runningApplicationWithProcessIdentifier)
        .and_then(|app| app.bundleIdentifier())
        .map(|id| id.to_string());
    let quit = QuitEvent {
        event: (class, id),
        reason: reason.map(|reason| reason.enumCodeValue()),
    };
    (Some(quit), Asker::Process(sender))
}

/// What the delegate does on the user's quit.
pub(crate) struct Ivars {
    users_quit: Box<dyn Fn()>,
}

define_class!(
    /// The app's delegate, for `applicationShouldTerminate:`.
    // SAFETY: NSObject may be subclassed, and Delegate does not implement Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = Ivars]
    pub(crate) struct Delegate;

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Delegate {}

    // SAFETY: the method has the type NSApplicationDelegate declares.
    unsafe impl NSApplicationDelegate for Delegate {
        #[unsafe(method(applicationShouldTerminate:))]
        fn should_terminate(&self, _sender: &NSApplication) -> NSApplicationTerminateReply {
            let (event, asker) = current();
            if !is_users_quit(event.as_ref(), &asker) {
                return NSApplicationTerminateReply::TerminateNow;
            }
            // The user's quit takes the menu's path, which stops the tunnel and then ends the app with no Apple event.
            (self.ivars().users_quit)();
            NSApplicationTerminateReply::TerminateCancel
        }
    }
);

/// Makes the app's delegate, which calls `users_quit` for the user's quit instead of quitting at once. Keep it for as
/// long as the app runs: the app holds its delegate weakly.
pub(crate) fn delegate(
    main: MainThreadMarker,
    users_quit: impl Fn() + 'static,
) -> Retained<Delegate> {
    let delegate = Delegate::alloc(main).set_ivars(Ivars {
        users_quit: Box::new(users_quit),
    });
    // SAFETY: NSObject's init, on a fresh object.
    let delegate: Retained<Delegate> = unsafe { msg_send![super(delegate), init] };
    NSApplication::sharedApplication(main).setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    delegate
}

#[cfg(test)]
mod tests {
    use super::*;

    const THIS_APP: &str = "com.brianmacy.taillight";

    fn quit(reason: Option<&[u8; 4]>) -> QuitEvent {
        QuitEvent {
            event: (CORE_EVENT_CLASS, QUIT_APPLICATION),
            reason: reason.map(code),
        }
    }

    fn from(id: &str) -> Asker {
        Asker::Process(Some(id.into()))
    }

    /// The codes as AppleEvents.h, AERegistry.h and AEDataModel.h give them.
    #[test]
    fn the_codes_are_apples() {
        assert_eq!(CORE_EVENT_CLASS, 0x6165_7674);
        assert_eq!(QUIT_APPLICATION, 0x7175_6974);
        assert_eq!(QUIT_REASON, 0x7768_793f);
        assert_eq!(SENDER_PID, 0x7370_6964);
        // kAERestart and kAEShutDown, with the values the headers note.
        assert_eq!(code(b"rest"), 0x7265_7374);
        assert_eq!(code(b"shut"), 0x7368_7574);
    }

    /// Quit in the Dock's menu, or Q in the app switcher.
    #[test]
    fn the_docks_quit_is_the_users() {
        assert!(is_users_quit(Some(&quit(None)), &from(DOCK)));
    }

    /// Logging out, restarting, shutting down, and *Quit All*: kAEQuitReason's values (AERegistry.h). Whoever sends
    /// them, they leave the tunnel alone.
    #[test]
    fn a_quit_with_a_reason_is_not_the_users() {
        for reason in [
            b"logo", b"rlgo", b"rrst", b"rsdn", b"rest", b"shut", b"quia",
        ] {
            for asker in [
                from(DOCK),
                from("com.apple.loginwindow"),
                Asker::Process(None),
            ] {
                assert!(
                    !is_users_quit(Some(&quit(Some(reason))), &asker),
                    "{reason:?} from {asker:?}"
                );
            }
        }
    }

    /// `taillight` quitting the app for an update or a new extension sends the same event without a reason.
    #[test]
    fn the_command_lines_quit_is_not_the_users() {
        assert!(!is_users_quit(Some(&quit(None)), &from(THIS_APP)));
    }

    /// The app's own update quits it with no Apple event.
    #[test]
    fn the_apps_own_quit_is_not_the_users() {
        assert!(!is_users_quit(None, &Asker::ThisApp));
    }

    /// Another app, a sender that can't be named, or an event that isn't macOS's quit: not known to be the user's.
    #[test]
    fn a_quit_that_cant_be_told_is_not_the_users() {
        assert!(!is_users_quit(
            Some(&quit(None)),
            &from("com.apple.ActivityMonitor")
        ));
        assert!(!is_users_quit(Some(&quit(None)), &Asker::Process(None)));
        let other = QuitEvent {
            event: (CORE_EVENT_CLASS, code(b"odoc")),
            reason: None,
        };
        assert!(!is_users_quit(Some(&other), &from(DOCK)));
    }
}
