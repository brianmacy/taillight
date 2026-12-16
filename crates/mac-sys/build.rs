//! Builds the C shim for os_log.

fn main() {
    println!("cargo:rerun-if-changed=c/os_log.c");
    cc::Build::new()
        .file("c/os_log.c")
        .compile("taillight_os_log");
}
