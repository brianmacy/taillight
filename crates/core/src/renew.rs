//! The node key a node is moving away from, kept beside the keys while it signs in again after its
//! key expired (plan, task 7.3): the next registration names it, so control moves the node to its
//! new key instead of making a new node.

use serde::Deserialize;

/// The file's name, in the extension's state folder.
pub const FILE: &str = "renew.yaml";

#[derive(Deserialize)]
struct Renew {
    old_node_key: String,
}

/// The file's text for the old node key, such as `nodekey:…`.
pub fn to_yaml(old_node_key: &str) -> String {
    format!(
        "# The node key Taillight is moving away from; it goes once signed in again.\nold_node_key: \"{old_node_key}\"\n"
    )
}

/// The old node key in the file's text.
pub fn from_yaml(text: &str) -> Result<String, String> {
    serde_saphyr::from_str::<Renew>(text)
        .map(|renew| renew.old_node_key)
        .map_err(|e| format!("{FILE} can't be read: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let key = format!("nodekey:{}", "ab".repeat(32));
        assert_eq!(from_yaml(&to_yaml(&key)).unwrap(), key);
        assert!(from_yaml("other: 1\n").is_err());
    }
}
