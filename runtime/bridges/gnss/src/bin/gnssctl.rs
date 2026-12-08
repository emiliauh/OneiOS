// SPDX-License-Identifier: MIT
//! gnssctl: strictly read-only probe of Android's `android.hardware.gnss.IGnss/default` HAL.
//! Checks binder interface descriptor, Stable AIDL version (v1..v4), hash, and read-only
//! `getExtension*` sub-interface descriptors/versions without registering callbacks, starting the
//! GNSS engine, or reading user coordinates.

#[cfg(any(target_os = "android", target_os = "linux"))]
fn run(args: &[String]) -> i32 {
    use onegnss::ignss::{format_probe_report, probe_readonly};

    match args.first().map(String::as_str) {
        Some("probe") => match probe_readonly(None) {
            Ok(report) => {
                println!("{}", format_probe_report(&report));
                0
            }
            Err(why) => {
                eprintln!("gnss: probe failed: {why}");
                1
            }
        },
        _ => {
            eprintln!("usage: gnssctl probe");
            2
        }
    }
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
fn run(_args: &[String]) -> i32 {
    eprintln!("gnssctl requires Android or Linux /dev/binder");
    2
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rc = run(&args);
    println!("{}", if rc == 0 { "ok" } else { "failed" });
    std::process::exit(rc);
}
