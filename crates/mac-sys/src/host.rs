//! The Mac's name.

/// The Mac's host name up to the first dot (`Brians-MacBook-Pro` of `Brians-MacBook-Pro.local`), the
/// name Tailscale gives the device. `None` if macOS gives none.
pub fn host_name() -> Option<String> {
    let mut buffer = [0u8; 256];
    // SAFETY: the buffer is valid for writes of its length.
    if unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) } != 0 {
        return None;
    }
    // Without a NUL the name was cut short: better none than a wrong one.
    let end = buffer.iter().position(|&byte| byte == 0)?;
    first_label(std::str::from_utf8(&buffer[..end]).ok()?)
}

fn first_label(name: &str) -> Option<String> {
    let label = name.split('.').next()?.trim();
    (!label.is_empty()).then(|| label.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_is_the_first_label() {
        assert_eq!(
            first_label("Brians-MacBook-Pro.local").as_deref(),
            Some("Brians-MacBook-Pro")
        );
        assert_eq!(first_label("mini").as_deref(), Some("mini"));
        assert_eq!(first_label(".local"), None);
        assert_eq!(first_label(""), None);
    }

    #[test]
    fn this_mac_has_a_name() {
        let name = host_name().expect("a host name");
        assert!(!name.is_empty() && !name.contains('.'), "{name}");
    }
}
