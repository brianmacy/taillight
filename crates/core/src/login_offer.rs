//! Whether the menu bar app has turned Open at Login on once, at its first start (as Porthole's
//! ADR 0014): after that only the user changes it, in the menu or with `taillight login-item`.

use serde::Deserialize;

/// The file's name, beside the settings.
pub const FILE: &str = "login-offered.yaml";

#[derive(Deserialize)]
struct Offer {
    login_offered: bool,
}

/// The file's text once Open at Login has been turned on.
pub fn to_yaml() -> String {
    "# Taillight turned Open at Login on at its first start; from now on only the user changes it.\nlogin_offered: true\n"
        .to_string()
}

/// Whether the file's text says it has been offered.
pub fn from_yaml(text: &str) -> Result<bool, String> {
    serde_saphyr::from_str::<Offer>(text)
        .map(|offer| offer.login_offered)
        .map_err(|e| format!("{FILE} can't be read: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        assert_eq!(from_yaml(&to_yaml()), Ok(true));
        assert_eq!(from_yaml("login_offered: false\n"), Ok(false));
        assert!(from_yaml("other: 1\n").is_err());
    }
}
