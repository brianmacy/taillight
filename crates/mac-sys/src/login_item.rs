//! Whether macOS opens Taillight when the user logs in (ADR 0002: start at login).

use objc2_service_management::{SMAppService, SMAppServiceStatus};

/// Whether macOS opens the app at login.
pub fn is_on() -> bool {
    // SAFETY: a class method without arguments; the status has no requirements.
    unsafe { SMAppService::mainAppService().status() == SMAppServiceStatus::Enabled }
}

/// Turns it on or off. macOS refuses for an app outside a folder of applications, or one that is
/// not signed.
pub fn set(on: bool) -> Result<(), String> {
    // SAFETY: a class method without arguments.
    let service = unsafe { SMAppService::mainAppService() };
    // SAFETY: both only report errors, which are checked.
    let result = unsafe {
        if on {
            service.registerAndReturnError()
        } else {
            service.unregisterAndReturnError()
        }
    };
    result.map_err(|error| {
        format!(
            "{} login: {} ({} {})",
            if on { "starting at" } else { "not starting at" },
            error.localizedDescription(),
            error.domain(),
            error.code()
        )
    })
}
