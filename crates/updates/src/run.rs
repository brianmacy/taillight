//! Running macOS's own commands, also as root, for which macOS asks for an administrator's password. Taillight never
//! sees the password.

use std::{
    path::Path,
    process::{Command, Stdio},
};

/// Runs its first argument as root. macOS asks for the password.
const AS_ROOT: &str = "on run argv
    do shell script (item 1 of argv) with prompt (item 2 of argv) with administrator privileges
end run";
/// How `osascript` ends if the user does not want to give the password.
const CANCELLED: &str = "(-128)";

/// Runs `command` with the shell as root, after macOS has shown `prompt` and asked for an administrator's password.
/// Returns whether the user wanted to go on.
pub(crate) fn as_root(command: &str, prompt: &str) -> Result<bool, String> {
    let output = Command::new("/usr/bin/osascript")
        .args(["-e", AS_ROOT, command, prompt])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("osascript: {e}"))?;
    if output.status.success() {
        return Ok(true);
    }
    let error = String::from_utf8_lossy(&output.stderr);
    if error.trim_end().ends_with(CANCELLED) {
        return Ok(false);
    }
    Err(error.trim().to_owned())
}

/// What `program` writes, if it succeeds.
pub(crate) fn output(program: &str, arguments: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{program}: {}", error.trim()));
    }
    String::from_utf8(output.stdout).map_err(|e| format!("{program}: {e}"))
}

/// One word for the shell, whatever is in it.
pub(crate) fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// A path as a command's argument.
pub(crate) fn text(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("a strange folder name: {}", path.display()))
}

/// Says which file or folder an error is about.
pub(crate) fn at(path: &Path) -> impl Fn(std::io::Error) -> String {
    move |e| format!("{}: {e}", path.display())
}
