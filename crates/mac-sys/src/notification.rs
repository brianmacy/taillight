//! Notifications in Notification Center, such as that the internet is blocked.
//!
//! What macOS answers is in the system log, category `notifications`: whether Taillight may notify,
//! its settings at launch, and every notification handed over or refused. macOS does not tell the app
//! when a Focus holds a notification back; its own log says so (`log show --predicate 'subsystem ==
//! "com.apple.donotdisturb"'`).

use std::{ptr::NonNull, sync::LazyLock};

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_user_notifications::{
    UNAlertStyle, UNAuthorizationOptions, UNAuthorizationStatus, UNMutableNotificationContent,
    UNNotificationRequest, UNNotificationSetting, UNNotificationSettings, UNUserNotificationCenter,
};

use crate::os_log::{Level, Logger};

static LOG: LazyLock<Logger> =
    LazyLock::new(|| Logger::new("com.brianmacy.taillight", "notifications"));

/// Asks once, at the first call, to show notifications; macOS remembers the answer. Call at launch,
/// from the app bundle. The answer, and the settings macOS has for Taillight, go to the system log.
pub fn ask_permission() {
    let center = UNUserNotificationCenter::currentNotificationCenter();
    let done = RcBlock::new(|granted: Bool, error: *mut NSError| {
        // SAFETY: macOS passes a valid NSError or null, alive for the call.
        let error = error_text(unsafe { error.as_ref() });
        let (level, line) = authorization_line(granted.as_bool(), error);
        LOG.write(level, &line);
        log_settings();
    });
    center.requestAuthorizationWithOptions_completionHandler(
        UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound,
        &done,
    );
}

/// Writes the notification settings macOS has for Taillight to the system log.
fn log_settings() {
    let center = UNUserNotificationCenter::currentNotificationCenter();
    let done = RcBlock::new(|settings: NonNull<UNNotificationSettings>| {
        // SAFETY: macOS passes a valid settings object, alive for the call.
        let settings = unsafe { settings.as_ref() };
        let line = settings_line(
            settings.authorizationStatus(),
            settings.alertSetting(),
            settings.notificationCenterSetting(),
            settings.alertStyle(),
        );
        LOG.write(Level::Default, &line);
    });
    center.getNotificationSettingsWithCompletionHandler(&done);
}

/// Shows a notification with `title` and `body`. `id` names it: a later one with the same `id`
/// replaces it. Whether macOS took it goes to the system log, with the `id`: it must not name a file.
pub fn post(id: &str, title: &str, body: &str) {
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(title));
    content.setBody(&NSString::from_str(body));
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
        &NSString::from_str(id),
        &content,
        None,
    );
    let center = UNUserNotificationCenter::currentNotificationCenter();
    let id = id.to_string();
    let done = RcBlock::new(move |error: *mut NSError| {
        // SAFETY: macOS passes a valid NSError or null, alive for the call.
        match error_text(unsafe { error.as_ref() }) {
            Some(error) => LOG.write(
                Level::Error,
                &format!("notification {id} was refused: {error}"),
            ),
            None => LOG.write(
                Level::Default,
                &format!("notification {id} handed to macOS"),
            ),
        }
    });
    center.addNotificationRequest_withCompletionHandler(&request, Some(&done));
}

/// An error as the log shows it: its text, domain and code.
fn error_text(error: Option<&NSError>) -> Option<String> {
    let error = error?;
    Some(format!(
        "{} ({} {})",
        error.localizedDescription(),
        error.domain(),
        error.code()
    ))
}

/// The log line for macOS's answer to the request to notify.
fn authorization_line(granted: bool, error: Option<String>) -> (Level, String) {
    match (granted, error) {
        (_, Some(error)) => (
            Level::Error,
            format!("notifications could not be allowed: {error}"),
        ),
        (true, None) => (Level::Default, "notifications are allowed".into()),
        (false, None) => (
            Level::Error,
            "notifications are off for Taillight: turn them on in System Settings > Notifications"
                .into(),
        ),
    }
}

/// The log line for Taillight's notification settings.
fn settings_line(
    status: UNAuthorizationStatus,
    alerts: UNNotificationSetting,
    center: UNNotificationSetting,
    style: UNAlertStyle,
) -> String {
    let status = match status {
        UNAuthorizationStatus::NotDetermined => "not asked yet",
        UNAuthorizationStatus::Denied => "denied",
        UNAuthorizationStatus::Authorized => "allowed",
        UNAuthorizationStatus::Provisional => "provisional",
        UNAuthorizationStatus::Ephemeral => "ephemeral",
        _ => "unknown",
    };
    let setting = |setting| match setting {
        UNNotificationSetting::Enabled => "on",
        UNNotificationSetting::Disabled => "off",
        UNNotificationSetting::NotSupported => "not supported",
        _ => "unknown",
    };
    let style = match style {
        UNAlertStyle::None => "none",
        UNAlertStyle::Banner => "banners",
        UNAlertStyle::Alert => "alerts",
        _ => "unknown",
    };
    format!(
        "notification settings: {status}; on screen {} ({style}); in Notification Center {}",
        setting(alerts),
        setting(center)
    )
}

#[cfg(test)]
mod tests {
    use objc2::runtime::AnyObject;
    use objc2_foundation::NSDictionary;

    use super::*;

    #[test]
    fn an_error_is_logged_with_its_text_domain_and_code() {
        assert_eq!(error_text(None), None);
        // SAFETY: the user info's keys are strings and its values objects, as NSError takes them.
        let error = unsafe {
            NSError::errorWithDomain_code_userInfo(
                &NSString::from_str("UNErrorDomain"),
                1,
                Some(&NSDictionary::<NSString, AnyObject>::from_slices(
                    &[&*NSString::from_str("NSLocalizedDescription")],
                    &[
                        NSString::from_str("Notifications are not allowed for this application")
                            .as_ref(),
                    ],
                )),
            )
        };
        assert_eq!(
            error_text(Some(&error)).as_deref(),
            Some("Notifications are not allowed for this application (UNErrorDomain 1)")
        );
    }

    #[test]
    fn a_refusal_or_an_error_is_logged_as_an_error() {
        assert_eq!(authorization_line(true, None).0, Level::Default);
        let (level, line) = authorization_line(false, None);
        assert_eq!(level, Level::Error);
        assert!(line.contains("System Settings"), "{line}");
        let (level, line) = authorization_line(true, Some("broken (X 3)".into()));
        assert_eq!(level, Level::Error);
        assert!(line.ends_with("broken (X 3)"), "{line}");
    }

    #[test]
    fn the_settings_are_said_in_words() {
        assert_eq!(
            settings_line(
                UNAuthorizationStatus::Authorized,
                UNNotificationSetting::Enabled,
                UNNotificationSetting::Disabled,
                UNAlertStyle::Banner,
            ),
            "notification settings: allowed; on screen on (banners); in Notification Center off"
        );
    }
}
