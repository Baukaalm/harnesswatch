//! harnesswatch core: the event model, log adapters and redaction. No output, no network:
//! everything here is pure enough to be shared by `scan` and `watch`.
#![forbid(unsafe_code)]

pub mod adapters;
pub mod detect;
pub mod event;
pub mod inventory;
pub mod redact;
pub mod rules;
pub mod time;

pub use adapters::{read_source, LineStats, Source};
pub use detect::{Class, DeepCase, Detector, Finding, LiveHit, Severity, Verdict};
pub use event::{ErrorClass, Event, Kind};

/// The user's home dir: `HOME`, or `USERPROFILE` where a shell does not set it (Windows).
/// Every path harnesswatch prints has it replaced by `~`, so the user name stays out of the output.
pub fn home_dir() -> Option<std::path::PathBuf> {
    home_from(|k| std::env::var_os(k))
}

fn home_from(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<std::path::PathBuf> {
    ["HOME", "USERPROFILE"]
        .into_iter()
        .filter_map(var)
        .find(|h| !h.is_empty())
        .map(std::path::PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::home_from;
    use std::path::PathBuf;

    #[test]
    fn home_falls_back_to_the_windows_profile() {
        let vars = |pairs: &'static [(&str, &str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.into())
        };
        let home = |pairs| home_from(vars(pairs));
        assert_eq!(
            home(&[("HOME", "/home/me")]),
            Some(PathBuf::from("/home/me"))
        );
        assert_eq!(
            home(&[("USERPROFILE", r"C:\Users\me")]),
            Some(PathBuf::from(r"C:\Users\me"))
        );
        assert_eq!(
            home(&[("HOME", ""), ("USERPROFILE", r"C:\Users\me")]),
            Some(PathBuf::from(r"C:\Users\me")),
            "an empty HOME is no home"
        );
        assert_eq!(home(&[]), None);
    }
}
