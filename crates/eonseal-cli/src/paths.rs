//! The default identity location (INTENT.md K5, PLAN.md §3.6).

use std::ffi::OsString;
use std::path::PathBuf;

const DIR: &str = "eonseal";
const FILE: &str = "identity.eonseal";

/// `%LOCALAPPDATA%\eonseal\identity.eonseal` on Windows; `$XDG_CONFIG_HOME/eonseal/identity.eonseal` on Unix,
/// falling back to `~/.config/eonseal/identity.eonseal`. `None` if the variables are missing.
pub fn default_identity_path() -> Option<PathBuf> {
    default_identity_path_from(|name| std::env::var_os(name))
}

/// [`default_identity_path`] with an injectable environment lookup, for tests.
pub fn default_identity_path_from(var: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let non_empty = |name: &str| var(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let base = if cfg!(windows) {
        non_empty("LOCALAPPDATA")?
    } else {
        // The XDG specification says to ignore a relative XDG_CONFIG_HOME.
        match non_empty("XDG_CONFIG_HOME").filter(|p| p.is_absolute()) {
            Some(config) => config,
            None => non_empty("HOME")?.join(".config"),
        }
    };
    Some(base.join(DIR).join(FILE))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| OsString::from(v))
        }
    }

    #[cfg(windows)]
    #[test]
    fn default_identity_path_windows() {
        let p =
            default_identity_path_from(env(&[("LOCALAPPDATA", r"C:\Users\someone\AppData\Local")]))
                .unwrap();
        assert_eq!(
            p,
            PathBuf::from(r"C:\Users\someone\AppData\Local\eonseal\identity.eonseal")
        );
        assert_eq!(default_identity_path_from(env(&[])), None);
    }

    #[cfg(not(windows))]
    #[test]
    fn default_identity_path_unix() {
        let p =
            default_identity_path_from(env(&[("XDG_CONFIG_HOME", "/cfg"), ("HOME", "/home/u")]));
        assert_eq!(p.unwrap(), PathBuf::from("/cfg/eonseal/identity.eonseal"));
        let p = default_identity_path_from(env(&[
            ("XDG_CONFIG_HOME", "relative"),
            ("HOME", "/home/u"),
        ]));
        assert_eq!(
            p.unwrap(),
            PathBuf::from("/home/u/.config/eonseal/identity.eonseal")
        );
        assert_eq!(default_identity_path_from(env(&[])), None);
    }
}
