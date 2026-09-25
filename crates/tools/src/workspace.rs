//! The workspace boundary.
//!
//! Every path a tool touches goes through [`Workspace::resolve`]. It is a small function and
//! it is the entire filesystem security model, so it is written to be read.
//!
//! Three ways out of a directory, three defences:
//!
//! | escape | defence |
//! |---|---|
//! | `../../etc/passwd` | components are folded lexically and a `..` that would climb above the root is refused *before* the path is ever handed to the OS |
//! | `C:\Users\me\.ssh\id_rsa` | absolute paths are refused outright — tools take workspace-relative paths, full stop |
//! | a symlink inside the workspace pointing out of it | the deepest existing ancestor is canonicalized and must still sit under the canonical root |
//!
//! Refusing absolute paths is a real restriction and a deliberate one. Accepting them would
//! mean comparing an uncanonicalized path against a canonical root, which on Windows means
//! reasoning about `\\?\` prefixes, 8.3 short names, drive-relative paths and case folding —
//! a stack of edge cases where every mistake is a sandbox escape. "Relative to the workspace"
//! has no edge cases.

use std::path::{Component, Path, PathBuf};

/// Why a path was refused. Each variant is phrased so it can be shown to a model verbatim and
/// the model can correct itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Escape {
    Absolute,
    Traversal,
    Symlink,
    NotFound,
    /// The owner listed this path as never to be read, in `.cipher/config.yaml`.
    Denied,
}

impl std::fmt::Display for Escape {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Escape::Absolute => f.write_str(
                "absolute paths are not accepted; give a path relative to the workspace root",
            ),
            Escape::Traversal => {
                f.write_str("that path leads outside the workspace and was refused")
            }
            Escape::Symlink => f.write_str(
                "that path resolves, through a link, to somewhere outside the workspace",
            ),
            Escape::NotFound => f.write_str("no such file in the workspace"),
            Escape::Denied => f.write_str(
                "the owner has marked this path as never to be read; do not try another route \
                 to its contents",
            ),
        }
    }
}

/// A directory a tool may not leave.
#[derive(Clone, Debug)]
pub struct Workspace {
    root: PathBuf,
    /// Paths the owner has declared off-limits, compiled from globs.
    denied: Vec<regex::Regex>,
}

impl Workspace {
    /// Anchor on `root`, which must exist. The stored root is canonical, so every later
    /// comparison is between two canonical paths.
    pub fn new(root: impl AsRef<Path>) -> std::io::Result<Self> {
        Ok(Self { root: root.as_ref().canonicalize()?, denied: Vec::new() })
    }

    /// Declare paths that must never be resolved, as globs relative to the root.
    ///
    /// * `*.pem` — a pattern with no `/` matches a file or directory name at any depth.
    /// * `config/prod.yaml` — a pattern with a `/` is anchored at the root.
    /// * `secrets/` — a trailing `/` covers everything under that directory.
    /// * `*` stays within one path segment, `**` crosses them, `?` is one character.
    ///
    /// This sits *in front of* secret detection rather than instead of it. Detection finds the
    /// shapes it knows; a denied path is never read at all, so a secret with no recognisable
    /// shape inside it is protected anyway.
    pub fn deny(mut self, globs: &[String]) -> Result<Self, String> {
        for glob in globs {
            self.denied.push(glob_to_regex(glob)?);
        }
        Ok(self)
    }

    /// Whether a workspace-relative, `/`-separated path is off-limits. A path is denied when it
    /// or any of its parent directories matches.
    pub fn is_denied(&self, relative: &str) -> bool {
        if self.denied.is_empty() {
            return false;
        }
        let mut prefix = String::new();
        for segment in relative.split('/').filter(|s| !s.is_empty() && *s != ".") {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(segment);
            if self.denied.iter().any(|re| re.is_match(&prefix)) {
                return true;
            }
        }
        false
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The root as a person should read it. `canonicalize` on Windows returns a verbatim
    /// path (`\\?\D:\project`), which is correct to compare against and wrong to show anyone.
    pub fn display_root(&self) -> String {
        let shown = self.root.to_string_lossy();
        shown.strip_prefix(r"\\?\").unwrap_or(&shown).to_string()
    }

    /// Turn a workspace-relative path into an absolute one, or refuse.
    ///
    /// Succeeds for paths that do not exist yet — writing a new file is ordinary — so callers
    /// that need existence check it themselves.
    pub fn resolve(&self, requested: &str) -> Result<PathBuf, Escape> {
        let requested = Path::new(requested);
        if requested.is_absolute() || requested.components().any(|c| matches!(c, Component::Prefix(_)))
        {
            return Err(Escape::Absolute);
        }

        // Fold `.` and `..` against the root. `pop()` returning false means the path tried to
        // climb past the root, which is refused here rather than being sent to the OS.
        let mut out = self.root.clone();
        for component in requested.components() {
            match component {
                Component::CurDir => {}
                Component::ParentDir => {
                    if out == self.root || !out.pop() {
                        return Err(Escape::Traversal);
                    }
                }
                Component::Normal(part) => out.push(part),
                // A rooted component (`/x`) inside an otherwise relative path restarts at the
                // filesystem root on Unix; treat it as the absolute path it effectively is.
                Component::RootDir | Component::Prefix(_) => return Err(Escape::Absolute),
            }
        }

        if !out.starts_with(&self.root) {
            return Err(Escape::Traversal);
        }

        // Lexical folding cannot see a symlink. Canonicalize the deepest part of the path that
        // exists and confirm the real location is still inside.
        let mut probe = out.clone();
        loop {
            if probe.exists() {
                let real = probe.canonicalize().map_err(|_| Escape::Symlink)?;
                if !real.starts_with(&self.root) {
                    return Err(Escape::Symlink);
                }
                break;
            }
            if !probe.pop() {
                break;
            }
        }

        if self.is_denied(&self.display(&out)) {
            return Err(Escape::Denied);
        }

        Ok(out)
    }

    /// The path as the owner should read it: relative to the root, with forward slashes, so
    /// output is identical on every platform.
    pub fn display(&self, path: &Path) -> String {
        path.strip_prefix(&self.root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/")
    }
}

/// Translate one glob into an anchored regex over `/`-separated relative paths.
fn glob_to_regex(glob: &str) -> Result<regex::Regex, String> {
    let glob = glob.trim().trim_start_matches("./");
    if glob.is_empty() {
        return Err("an empty deny pattern would match nothing useful".into());
    }
    let dir = glob.ends_with('/');
    let body = glob.trim_end_matches('/');
    // A bare name matches at any depth; a path is anchored at the root.
    let anchored = body.contains('/');

    let mut re = String::new();
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' if chars.get(i + 1) == Some(&'*') => {
                re.push_str(".*");
                i += 1;
            }
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    let _ = dir; // a directory pattern needs nothing extra: is_denied checks every parent
    let prefix = if anchored { "^" } else { "^(?:.*/)?" };
    // Windows file systems are case-insensitive, so `.ENV` is the same file as `.env`.
    let flags = if cfg!(windows) { "(?i)" } else { "" };
    regex::Regex::new(&format!("{flags}{prefix}{re}$")).map_err(|e| format!("deny '{glob}': {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn workspace() -> (tempfile::TempDir, Workspace) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/main.rs"), "fn main() {}").unwrap();
        let ws = Workspace::new(dir.path()).unwrap();
        (dir, ws)
    }

    #[test]
    fn an_ordinary_relative_path_resolves() {
        let (_guard, ws) = workspace();
        let path = ws.resolve("src/main.rs").unwrap();
        assert!(path.ends_with("main.rs"));
        assert_eq!(ws.display(&path), "src/main.rs");
    }

    #[test]
    fn a_path_that_does_not_exist_yet_still_resolves() {
        let (_guard, ws) = workspace();
        assert!(ws.resolve("src/new/deep/file.rs").is_ok(), "writing a new file is ordinary");
    }

    #[test]
    fn traversal_above_the_root_is_refused() {
        let (_guard, ws) = workspace();
        for attempt in ["../outside.txt", "src/../../outside.txt", "..", "a/b/../../../x"] {
            assert_eq!(ws.resolve(attempt), Err(Escape::Traversal), "allowed {attempt}");
        }
    }

    #[test]
    fn traversal_that_stays_inside_is_allowed() {
        let (_guard, ws) = workspace();
        assert!(ws.resolve("src/../src/main.rs").is_ok());
    }

    #[test]
    fn absolute_paths_are_refused() {
        let (_guard, ws) = workspace();
        let attempts =
            if cfg!(windows) { ["C:\\Windows\\win.ini", "\\\\?\\C:\\x"] } else { ["/etc/passwd", "//x"] };
        for attempt in attempts {
            assert_eq!(ws.resolve(attempt), Err(Escape::Absolute), "allowed {attempt}");
        }
    }

    fn denying(globs: &[&str]) -> (tempfile::TempDir, Workspace) {
        let (guard, ws) = workspace();
        let globs: Vec<String> = globs.iter().map(|g| g.to_string()).collect();
        (guard, ws.deny(&globs).unwrap())
    }

    #[test]
    fn a_denied_name_is_refused_at_any_depth() {
        let (_g, ws) = denying(&["*.pem", ".env"]);
        for path in ["server.pem", "deploy/keys/server.pem", ".env", "app/.env"] {
            assert_eq!(ws.resolve(path), Err(Escape::Denied), "allowed {path}");
        }
        assert!(ws.resolve("src/main.rs").is_ok());
        assert!(ws.resolve(".env.example").is_ok(), "an exact name must not over-match");
    }

    #[test]
    fn a_denied_directory_covers_everything_under_it() {
        let (_g, ws) = denying(&["secrets/"]);
        assert_eq!(ws.resolve("secrets/prod/db.yaml"), Err(Escape::Denied));
        assert_eq!(ws.resolve("secrets"), Err(Escape::Denied));
        assert!(ws.resolve("src/secrets_helper.rs").is_ok());
    }

    #[test]
    fn an_anchored_pattern_only_matches_from_the_root() {
        let (_g, ws) = denying(&["config/prod.yaml"]);
        assert_eq!(ws.resolve("config/prod.yaml"), Err(Escape::Denied));
        assert!(ws.resolve("vendor/config/prod.yaml").is_ok());
    }

    #[test]
    fn traversal_cannot_route_around_a_denied_path() {
        let (_g, ws) = denying(&["secrets/"]);
        assert_eq!(ws.resolve("src/../secrets/key.txt"), Err(Escape::Denied));
        assert_eq!(ws.resolve("./secrets/key.txt"), Err(Escape::Denied));
    }

    #[test]
    fn an_empty_deny_pattern_is_rejected() {
        let (_g, ws) = workspace();
        assert!(ws.deny(&["  ".to_string()]).is_err());
    }

    #[test]
    fn display_is_platform_independent() {
        let (_guard, ws) = workspace();
        let path = ws.resolve("src/main.rs").unwrap();
        assert!(!ws.display(&path).contains('\\'));
    }

    #[test]
    fn the_root_is_shown_without_the_windows_verbatim_prefix() {
        let (_guard, ws) = workspace();
        assert!(!ws.display_root().starts_with(r"\\?\"), "{}", ws.display_root());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_pointing_out_of_the_workspace_is_refused() {
        let (guard, ws) = workspace();
        let outside = guard.path().parent().unwrap().join("cipher-escape-target");
        fs::write(&outside, "secret").unwrap();
        std::os::unix::fs::symlink(&outside, guard.path().join("link")).unwrap();
        assert_eq!(ws.resolve("link"), Err(Escape::Symlink));
        fs::remove_file(outside).ok();
    }
}
