//! What a company's MDM sets for Taillight: a key of the app's preferences, which a configuration profile
//! fills in (docs/adr/0010-company-defaults.md).

use objc2::{AnyThread, rc::Retained, runtime::AnyObject};
use objc2_foundation::{
    NSBundle, NSDictionary, NSJSONSerialization, NSJSONWritingOptions, NSString, NSUserDefaults,
};

/// The app's preferences, also for the command line.
const DOMAIN: &str = "com.brianmacy.taillight";
/// The key that holds the company's defaults.
const KEY: &str = "Defaults";

/// The app's preferences.
fn preferences() -> Result<Retained<NSUserDefaults>, String> {
    let domain = NSString::from_str(DOMAIN);
    // macOS complains about an app that asks for its own preferences by name.
    let own = NSBundle::mainBundle().bundleIdentifier().as_ref() == Some(&domain);
    if own {
        return Ok(NSUserDefaults::standardUserDefaults());
    }
    NSUserDefaults::initWithSuiteName(NSUserDefaults::alloc(), Some(&domain))
        .ok_or_else(|| "macOS has no preferences for Taillight".into())
}

/// What a configuration profile sets the switch `key` to, so that the user can't change it; `None` without one.
pub fn forced(key: &str) -> Result<Option<bool>, String> {
    let (preferences, key) = (preferences()?, NSString::from_str(key));
    let forced = preferences.objectIsForcedForKey(&key);
    Ok(forced.then(|| preferences.boolForKey(&key)))
}

/// The company's defaults as YAML or JSON; `None` if there are none.
pub fn defaults() -> Result<Option<String>, String> {
    preferences()?
        .objectForKey(&NSString::from_str(KEY))
        .map(text)
        .transpose()
}

/// The document that `value` holds: its text, or a dictionary as JSON.
fn text(value: Retained<AnyObject>) -> Result<String, String> {
    let value = match value.downcast::<NSString>() {
        Ok(text) => return Ok(text.to_string()),
        Err(value) => value,
    };
    let dictionary = value
        .downcast::<NSDictionary>()
        .map_err(|_| format!("{KEY} is neither text nor a dictionary"))?;
    // SAFETY: only looks at the object. What is not JSON, such as a date, would raise an exception below.
    if !unsafe { NSJSONSerialization::isValidJSONObject(&dictionary) } {
        return Err(format!("{KEY} holds a value that JSON does not have"));
    }
    // SAFETY: the object was checked just now.
    let json = unsafe {
        NSJSONSerialization::dataWithJSONObject_options_error(
            &dictionary,
            NSJSONWritingOptions::empty(),
        )
    }
    .map_err(|e| e.localizedDescription().to_string())?;
    String::from_utf8(json.to_vec()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use objc2_foundation::{NSArray, NSDate, NSNumber};

    use super::*;

    #[test]
    fn text_and_dictionaries_are_documents() {
        let words = NSString::from_str("bypass: [local]");
        assert_eq!(text(words.into()).unwrap(), "bypass: [local]");
        let list = NSArray::from_retained_slice(&[NSString::from_str("local")]);
        let dictionary = NSDictionary::<NSString, AnyObject>::from_retained_objects(
            &[&*NSString::from_str("bypass")],
            &[list.into()],
        );
        assert_eq!(text(dictionary.into()).unwrap(), r#"{"bypass":["local"]}"#);
    }

    #[test]
    fn without_a_profile_nothing_is_forced() {
        assert_eq!(forced("NoSuchSwitchOfTaillight"), Ok(None));
    }

    #[test]
    fn anything_else_is_refused() {
        assert!(text(NSNumber::new_i32(1).into()).is_err());
        let dictionary = NSDictionary::<NSString, AnyObject>::from_retained_objects(
            &[&*NSString::from_str("bypass")],
            &[NSDate::now().into()],
        );
        assert!(text(dictionary.into()).is_err());
    }
}
