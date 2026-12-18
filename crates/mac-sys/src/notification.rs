//! Notifications in Notification Center, such as that the internet is blocked.

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotificationRequest,
    UNUserNotificationCenter,
};

/// Asks once, at the first call, to show notifications; macOS remembers the answer. Call at launch,
/// from the app bundle.
pub fn ask_permission() {
    let center = UNUserNotificationCenter::currentNotificationCenter();
    let done = RcBlock::new(|granted: Bool, _error: *mut NSError| {
        if !granted.as_bool() {
            eprintln!("taillight: notifications are off for Taillight");
        }
    });
    center.requestAuthorizationWithOptions_completionHandler(
        UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound,
        &done,
    );
}

/// Shows a notification with `title` and `body`. `id` names it: a later one with the same `id`
/// replaces it.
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
        if !error.is_null() {
            eprintln!("taillight: notification {id} not shown");
        }
    });
    center.addNotificationRequest_withCompletionHandler(&request, Some(&done));
}
