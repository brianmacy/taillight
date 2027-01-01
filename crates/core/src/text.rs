//! Text from others, as it is shown: characters that aren't drawn but change how what's around them reads.

/// Whether `c` is a format character (Unicode's category Cf) that isn't drawn but changes how what's around it reads: the
/// marks and overrides of direction, such as U+202E, which reverses the text after it, and the isolates U+2066 to
/// U+2069; zero-width spaces, the byte order mark and the invisible operators; the tags; and the rest of Cf (#44). The
/// zero-width non-joiner and joiner, U+200C and U+200D, stay: some scripts and emoji need them, and they move nothing.
pub fn unseen(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{600}'..='\u{605}'
            | '\u{61c}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{180e}'
            | '\u{200b}'
            | '\u{200e}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overrides_are_unseen_and_joiners_not() {
        assert!(unseen('\u{202e}') && unseen('\u{e0041}') && unseen('\u{200b}'));
        assert!(!unseen('\u{200d}') && !unseen('\u{200c}') && !unseen('a') && !unseen('ש'));
    }
}
