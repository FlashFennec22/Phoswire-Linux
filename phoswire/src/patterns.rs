//! Version patterns: rules that keep trusting a program across updates
//! that install each version under a new name.
//!
//! Ported from the Windows version's `config.rs`, with the same names and
//! the same idea of a version number (three or more dotted numbers,
//! optionally with a `-N` build suffix). Differences, all because of how
//! Linux programs are laid out:
//!
//! - A file name that is *entirely* a version number qualifies too, not
//!   just folder names: Claude Code installs itself as
//!   `~/.local/share/claude/versions/2.1.337`.
//! - Paths are case-sensitive and `/`-separated.
//! - Versions are ordered by number, so 2.1.337 comes after 2.1.99.

use std::cmp::Ordering;
use std::{fs, io};

/// Most versions of one program a pattern is expanded to; anything beyond
/// this is left out rather than turned into ever more kernel entries.
pub const MAX_VERSIONS: usize = 16;

/// True for a rule path with a version wildcard (see [`version_pattern`]).
pub fn is_pattern(path: &str) -> bool {
    path.contains('*')
}

/// True when `s` is a version number of at least three parts, optionally
/// followed by a build suffix: `2.1.337`, `157.0.4341.60`, `4.18.26080.4-0`.
pub fn is_version(s: &str) -> bool {
    let (main, suffix) = match s.split_once('-') {
        Some((m, b)) => (m, Some(b)),
        None => (s, None),
    };
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    main.split('.').count() >= 3 && main.split('.').all(digits) && suffix.is_none_or(digits)
}

/// Byte range of the last version number in one path segment.
fn version_span(seg: &str) -> Option<(usize, usize)> {
    let b = seg.as_bytes();
    let mut found = None;
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let mut end = i;
        while end < b.len() && (b[end].is_ascii_digit() || b[end] == b'.') {
            end += 1;
        }
        let mut stop = end;
        while stop > i && b[stop - 1] == b'.' {
            stop -= 1;
        }
        // A build suffix such as `-0`.
        let mut with_suffix = stop;
        if stop == end && end + 1 < b.len() && b[end] == b'-' && b[end + 1].is_ascii_digit() {
            with_suffix = end + 1;
            while with_suffix < b.len() && b[with_suffix].is_ascii_digit() {
                with_suffix += 1;
            }
        }
        if is_version(&seg[i..with_suffix]) {
            found = Some((i, with_suffix));
        } else if is_version(&seg[i..stop]) {
            found = Some((i, stop));
        }
        i = end.max(with_suffix);
    }
    found
}

/// The rule path that keeps trusting a program across updates that install
/// each version under a name of its own:
///
/// - a file whose whole name is a version number becomes `*`:
///   `/home/a/.local/share/claude/versions/2.1.337` becomes `.../versions/*`;
/// - otherwise the deepest folder whose name contains a version number has
///   that number replaced by `*`: `/opt/app/app-1.2.3/bin/app` becomes
///   `/opt/app/app-*/bin/app`.
///
/// A file name with a version in it among other things (`tool-1.2.3`) is
/// left alone, as on Windows. Whether the pattern is safe to trust depends
/// on who may add versions where the wildcard is, which `list` reports.
pub fn version_pattern(path: &str) -> Option<String> {
    if is_pattern(path) || !path.starts_with('/') {
        return None;
    }
    let mut segs: Vec<String> = path.split('/').map(String::from).collect();
    let last = segs.len() - 1;
    if last >= 2 && is_version(&segs[last]) {
        segs[last] = "*".into();
        return Some(segs.join("/"));
    }
    for i in (1..last).rev() {
        if let Some((start, end)) = version_span(&segs[i]) {
            segs[i] = format!("{}*{}", &segs[i][..start], &segs[i][end..]);
            return Some(segs.join("/"));
        }
    }
    None
}

/// Whether one path segment matches a pattern segment, where `*` stands for
/// a version number.
fn segment_matches(pattern: &str, seg: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == seg,
        Some((pre, suf)) => {
            seg.len() >= pre.len() + suf.len()
                && seg.starts_with(pre)
                && seg.ends_with(suf)
                && is_version(&seg[pre.len()..seg.len() - suf.len()])
        }
    }
}

/// True when `path` is the rule path itself or, for a version pattern, any
/// version of it.
pub fn path_matches(rule_path: &str, path: &str) -> bool {
    if !is_pattern(rule_path) {
        return rule_path == path;
    }
    let (mut ps, mut ss) = (rule_path.split('/'), path.split('/'));
    loop {
        match (ps.next(), ss.next()) {
            (None, None) => return true,
            (Some(p), Some(s)) if segment_matches(p, s) => {}
            _ => return false,
        }
    }
}

/// A version pattern split at its wildcard into the folder that holds the
/// versions, the pattern for their names, and the rest of the path (empty
/// when the versions are the files themselves).
pub fn split_pattern(pattern: &str) -> Option<(&str, &str, &str)> {
    let star = pattern.find('*')?;
    let dir_end = pattern[..star].rfind('/')?;
    let (name_end, rest) = match pattern[star..].find('/') {
        Some(n) => (star + n, &pattern[star + n + 1..]),
        None => (pattern.len(), ""),
    };
    Some((&pattern[..dir_end], &pattern[dir_end + 1..name_end], rest))
}

/// Orders version numbers by value: 2.1.337 after 2.1.99, 1.2.3-10 after 1.2.3-9.
fn compare_versions(a: &str, b: &str) -> Ordering {
    let parts = |s: &str| -> Vec<u64> { s.split(['.', '-']).map(|p| p.parse().unwrap_or(0)).collect() };
    parts(a).cmp(&parts(b))
}

/// The files on disk that a version pattern matches (highest version
/// first), and whether more than [`MAX_VERSIONS`] were found.
pub fn expand_pattern(pattern: &str) -> io::Result<(Vec<String>, bool)> {
    let (dir, name, rest) = split_pattern(pattern)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("not a version pattern: {pattern}")))?;
    let (pre, suf) = name.split_once('*').unwrap_or((name, ""));
    let mut found: Vec<(String, String)> = Vec::new();
    for entry in fs::read_dir(dir)?.flatten() {
        let Some(entry_name) = entry.file_name().to_str().map(String::from) else { continue };
        if !segment_matches(name, &entry_name) {
            continue;
        }
        // `file_type` does not follow links: a link is never a version, so
        // a link someone adds cannot point the rule somewhere else.
        let Ok(kind) = entry.file_type() else { continue };
        let path = if rest.is_empty() {
            if !kind.is_file() {
                continue;
            }
            format!("{dir}/{entry_name}")
        } else {
            if !kind.is_dir() {
                continue;
            }
            let path = format!("{dir}/{entry_name}/{rest}");
            if !fs::metadata(&path).is_ok_and(|m| m.is_file()) {
                continue;
            }
            path
        };
        let version = entry_name[pre.len()..entry_name.len() - suf.len()].to_string();
        found.push((version, path));
    }
    found.sort_by(|(a, _), (b, _)| compare_versions(b, a));
    let more = found.len() > MAX_VERSIONS;
    found.truncate(MAX_VERSIONS);
    Ok((found.into_iter().map(|(_, p)| p).collect(), more))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versioned_names_become_patterns() {
        let cases = [
            // Claude Code: the versions are the files themselves.
            ("/home/a/.local/share/claude/versions/2.1.337", Some("/home/a/.local/share/claude/versions/*")),
            // Versioned folders, deepest first.
            ("/opt/app/app-1.2.3/bin/app", Some("/opt/app/app-*/bin/app")),
            ("/opt/tools/1.0.0/bin/2.0.0/x", Some("/opt/tools/1.0.0/bin/*/x")),
            ("/opt/jdk/jdk-21.0.2-13/bin/java", Some("/opt/jdk/jdk-*/bin/java")),
            ("/home/a/.vscode/extensions/ms-python.python-2024.2.1/bin/x", Some("/home/a/.vscode/extensions/ms-python.python-*/bin/x")),
            // Not versions: too few parts, versions among other things in
            // the file name, relative paths, names at the root.
            ("/usr/bin/python3.14", None),
            ("/usr/lib/jvm/java-21/bin/java", None),
            ("/opt/tool/tool-1.2.3", None),
            ("relative/1.2.3/x", None),
            ("/1.2.3", None),
            ("/usr/bin/curl", None),
        ];
        for (path, want) in cases {
            assert_eq!(version_pattern(path).as_deref(), want, "{path}");
        }
    }

    #[test]
    fn patterns_match_only_versions_of_the_same_program() {
        let p = "/home/a/.local/share/claude/versions/*";
        assert!(path_matches(p, "/home/a/.local/share/claude/versions/2.1.338"));
        assert!(path_matches(p, "/home/a/.local/share/claude/versions/3.0.0"));
        for other in [
            "/home/a/.local/share/claude/versions/evil",
            "/home/a/.local/share/claude/versions/2.1",
            "/home/a/.local/share/claude/versions/2.1.338/x",
            "/home/a/.local/share/claude/2.1.338",
            "/home/a/.local/share/Claude/versions/2.1.338",
            p,
        ] {
            assert!(!path_matches(p, other), "{other}");
        }
        let d = "/opt/app/app-*/bin/app";
        assert!(path_matches(d, "/opt/app/app-1.2.4/bin/app"));
        assert!(!path_matches(d, "/opt/app/app-1.2.4/bin/other"));
        assert!(!path_matches(d, "/opt/app/app-x/bin/app"));
        assert!(path_matches("/usr/bin/curl", "/usr/bin/curl"));
        assert!(!path_matches("/usr/bin/curl", "/usr/bin/CURL"));
    }

    #[test]
    fn patterns_split_at_the_wildcard() {
        assert_eq!(split_pattern("/a/versions/*"), Some(("/a/versions", "*", "")));
        assert_eq!(split_pattern("/opt/app/app-*/bin/app"), Some(("/opt/app", "app-*", "bin/app")));
        assert_eq!(split_pattern("/usr/bin/curl"), None);
    }

    #[test]
    fn versions_are_ordered_by_number() {
        assert_eq!(compare_versions("2.1.337", "2.1.99"), Ordering::Greater);
        assert_eq!(compare_versions("1.2.3-10", "1.2.3-9"), Ordering::Greater);
        assert_eq!(compare_versions("1.2.3", "1.2.3"), Ordering::Equal);
    }

    #[test]
    fn patterns_expand_to_the_versions_on_disk() {
        let root = std::env::temp_dir().join(format!("phoswire-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        // Versions as folders.
        let folders = root.join("folders");
        for (dir, file) in [("1.2.3", true), ("1.2.10", true), ("1.2.5", false), ("evil", true), ("2.0.0.1-0", true)] {
            fs::create_dir_all(folders.join(dir)).unwrap();
            if file {
                fs::write(folders.join(dir).join("app"), b"").unwrap();
            }
        }
        std::os::unix::fs::symlink(folders.join("1.2.3"), folders.join("9.9.9")).unwrap();
        let pattern = format!("{}/*/app", folders.display());
        let (found, more) = expand_pattern(&pattern).unwrap();
        let names: Vec<_> = found.iter().map(|p| p.rsplit('/').nth(1).unwrap().to_string()).collect();
        assert_eq!(names, ["2.0.0.1-0", "1.2.10", "1.2.3"], "links and folders without the file are skipped");
        assert!(!more);
        assert!(found.iter().all(|p| path_matches(&pattern, p)));

        // Versions as files, as Claude Code keeps them.
        let files = root.join("versions");
        fs::create_dir_all(&files).unwrap();
        for f in ["2.1.99", "2.1.337", "notes.txt"] {
            fs::write(files.join(f), b"").unwrap();
        }
        fs::create_dir(files.join("3.0.0")).unwrap();
        let (found, _) = expand_pattern(&format!("{}/*", files.display())).unwrap();
        let names: Vec<_> = found.iter().map(|p| p.rsplit('/').next().unwrap()).collect();
        assert_eq!(names, ["2.1.337", "2.1.99"], "folders are not versions of a file");

        fs::remove_dir_all(&root).unwrap();
        assert!(expand_pattern("/no/such/phoswire/*/x").is_err());
    }
}
