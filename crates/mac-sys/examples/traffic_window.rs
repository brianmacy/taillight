//! Draws the traffic graph for a fixed series into PNGs in light and dark mode, to look at the
//! drawing (plan, task 6.1): `cargo run -p taillight-mac-sys --example traffic_window -- DIR`.
use objc2::MainThreadMarker;
use objc2_foundation::NSSize;
use taillight_core::traffic::Sample;
use taillight_mac_sys::traffic_window::render_png;

fn main() {
    let main = MainThreadMarker::new().unwrap();
    let out = std::env::args().nth(1).unwrap();
    let now = 1_800_000_400u64;
    let samples: Vec<Sample> = (now - 400..=now)
        .filter(|at| !(now - 200..now - 190).contains(at))
        .map(|at| {
            let t = (at % 600) as f64;
            let received = 40.0 + 35.0 * (t / 30.0).sin() + if at % 97 < 20 { 30.0 } else { 0.0 };
            let sent = 3.0 + 2.0 * (t / 11.0).cos();
            Sample {
                at,
                sent_bytes: (sent * 125_000.0) as u64,
                received_bytes: (received * 125_000.0) as u64,
                sent_packets: 0,
                received_packets: 0,
                // About two thirds through the exit node.
                exit_node_bytes: ((sent + received) * 125_000.0 * 0.66) as u64,
            }
        })
        .collect();
    for dark in [false, true] {
        let png = render_png(
            main,
            samples.clone(),
            300,
            Some(500.0),
            NSSize::new(720.0, 400.0),
            dark,
        )
        .unwrap();
        std::fs::write(
            format!("{out}/graph-{}.png", if dark { "dark" } else { "light" }),
            png,
        )
        .unwrap();
    }
}
