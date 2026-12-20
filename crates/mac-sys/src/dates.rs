//! Dates and times as the user reads them.

use std::time::{SystemTime, UNIX_EPOCH};

use objc2_foundation::{
    NSDate, NSDateFormatter, NSDateFormatterStyle, NSFormattingContext, NSLocale, NSString,
    NSTimeZone,
};

/// `time` in the user's language, region and time zone, for the middle of a sentence: "today at 3:12 PM",
/// "Mar 5, 2026 at 3:12 PM".
pub fn date_and_time(time: SystemTime) -> String {
    format(time, None, None)
}

/// As [`date_and_time`], in another locale and time zone if they are given.
fn format(time: SystemTime, locale: Option<&str>, zone: Option<&str>) -> String {
    let formatter = NSDateFormatter::new();
    formatter.setDateStyle(NSDateFormatterStyle::MediumStyle);
    formatter.setTimeStyle(NSDateFormatterStyle::ShortStyle);
    formatter.setDoesRelativeDateFormatting(true);
    formatter.setFormattingContext(NSFormattingContext::MiddleOfSentence);
    if let Some(locale) = locale {
        let locale = NSLocale::localeWithLocaleIdentifier(&NSString::from_str(locale));
        formatter.setLocale(Some(&locale));
    }
    if let Some(zone) = zone {
        let zone = NSTimeZone::timeZoneWithName(&NSString::from_str(zone));
        formatter.setTimeZone(zone.as_deref());
    }
    let seconds = match time.duration_since(UNIX_EPOCH) {
        Ok(after) => after.as_secs_f64(),
        Err(before) => -before.duration().as_secs_f64(),
    };
    let date = NSDate::dateWithTimeIntervalSince1970(seconds);
    formatter.stringFromDate(&date).to_string()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn times_read_as_people_say_them() {
        // 5 March 2026, 15:12 UTC.
        let then = UNIX_EPOCH + Duration::from_secs(1_772_723_520);
        let text = format(then, Some("en_US"), Some("UTC"));
        assert!(
            text.starts_with("Mar 5, 2026") && text.ends_with("3:12\u{202f}PM"),
            "{text}"
        );
        let text = format(then, Some("en_US"), Some("America/New_York"));
        assert!(text.ends_with("10:12\u{202f}AM"), "{text}");
        let text = format(then, Some("de_DE"), Some("UTC"));
        assert!(
            text.starts_with("05.03.2026") && text.ends_with("15:12"),
            "{text}"
        );
        let now = format(SystemTime::now(), Some("en_US"), None);
        assert!(now.starts_with("today"), "{now}");
        assert!(!date_and_time(SystemTime::now()).is_empty());
    }
}
