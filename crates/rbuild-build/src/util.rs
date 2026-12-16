use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Context, Result};

/// Collapse `.`, `..` and repeated slashes; the result is always absolute.
pub fn normalize_posix(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Resolve `path` against `base` (WORKDIR semantics).
pub fn join_posix(base: &str, path: &str) -> String {
    if path.starts_with('/') {
        normalize_posix(path)
    } else {
        normalize_posix(&format!("{base}/{path}"))
    }
}

/// Go-style duration (`30s`, `1m30s`, `500ms`, `1.5h`) to nanoseconds.
pub fn parse_duration_ns(s: &str) -> Result<u64> {
    let s = s.trim();
    if s == "0" {
        return Ok(0);
    }
    if s.is_empty() {
        bail!("empty duration");
    }
    let mut total = 0f64;
    let mut rest = s;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let (num, tail) = rest.split_at(num_end);
        let unit_end = tail
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(tail.len());
        let (unit, next) = tail.split_at(unit_end);
        let n: f64 = num
            .parse()
            .with_context(|| format!("invalid duration {s:?}"))?;
        let factor = match unit {
            "ns" => 1.0,
            "us" | "µs" => 1e3,
            "ms" => 1e6,
            "s" => 1e9,
            "m" => 60e9,
            "h" => 3600e9,
            _ => bail!("invalid duration {s:?}: unknown unit {unit:?}"),
        };
        total += n * factor;
        rest = next;
    }
    Ok(total as u64)
}

/// (uid, primary gid) of the passwd entry matching a name or a numeric uid.
fn passwd_entry(rootfs: &Path, user: &str) -> Option<(u32, u32)> {
    let passwd = fs::read_to_string(rootfs.join("etc/passwd")).unwrap_or_default();
    passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        let uid = f.get(2)?.parse::<u32>().ok()?;
        let gid = f.get(3)?.parse::<u32>().ok()?;
        (f[0] == user || user.parse::<u32>().ok() == Some(uid)).then_some((uid, gid))
    })
}

/// A numeric gid, or the gid of a group name found in /etc/group.
fn group_id(rootfs: &Path, group: &str) -> Result<u32> {
    if let Ok(gid) = group.parse::<u32>() {
        return Ok(gid);
    }
    let groups = fs::read_to_string(rootfs.join("etc/group")).unwrap_or_default();
    groups
        .lines()
        .find_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.first() != Some(&group) {
                return None;
            }
            f.get(2)?.parse::<u32>().ok()
        })
        .ok_or_else(|| anyhow!("unable to find group {group:?} in the image"))
}

fn split_user(spec: &str) -> (&str, Option<&str>) {
    match spec.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (spec, None),
    }
}

/// Resolve `name`, `uid`, `name:group` or `uid:gid` against the image's
/// /etc/passwd and /etc/group (USER semantics).
pub fn resolve_user(rootfs: &Path, spec: &str) -> Result<(u32, u32)> {
    let (user, group) = split_user(spec);
    let (uid, default_gid) = match (passwd_entry(rootfs, user), user.parse::<u32>()) {
        (Some(found), _) => found,
        (None, Ok(uid)) => (uid, 0),
        (None, Err(_)) => bail!("unable to find user {user:?} in the image"),
    };
    let gid = match group {
        None => default_gid,
        Some(g) => group_id(rootfs, g)?,
    };
    Ok((uid, gid))
}

/// `--chown` semantics: like USER, except that a numeric user without a group
/// gets the same number as gid.
pub fn resolve_chown(rootfs: &Path, spec: &str) -> Result<(u32, u32)> {
    let (user, group) = split_user(spec);
    let entry = passwd_entry(rootfs, user);
    let uid = match user.parse::<u32>() {
        Ok(n) => n,
        Err(_) => entry
            .map(|e| e.0)
            .ok_or_else(|| anyhow!("unable to find user {user:?} in the image"))?,
    };
    let gid = match group {
        Some(g) => group_id(rootfs, g)?,
        None => match user.parse::<u32>() {
            Ok(n) => n,
            Err(_) => entry.map_or(uid, |e| e.1),
        },
    };
    Ok((uid, gid))
}

/// Current UTC time as RFC 3339, or `SOURCE_DATE_EPOCH` when set.
pub fn now_rfc3339() -> String {
    let secs = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });
    rfc3339(secs)
}

fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (mp * 153 + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (
        if m <= 2 {
            yoe + era * 400 + 1
        } else {
            yoe + era * 400
        },
        m,
        d,
    )
}

/// `<<EOF`, `<<-EOF`, `<<"EOF"`: the whole command is just the heredoc marker.
pub fn is_lone_heredoc(text: &str, delimiter: &str) -> bool {
    let Some(t) = text.trim().strip_prefix("<<") else {
        return false;
    };
    let t = t.strip_prefix('-').unwrap_or(t);
    t.trim_matches(['"', '\'']) == delimiter
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_paths() {
        assert_eq!(normalize_posix("/a//b/./c/../d"), "/a/b/d");
        assert_eq!(normalize_posix("/.."), "/");
        assert_eq!(join_posix("/app", "src"), "/app/src");
        assert_eq!(join_posix("/app", "../etc"), "/etc");
        assert_eq!(join_posix("/app", "/abs/"), "/abs");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration_ns("30s").unwrap(), 30_000_000_000);
        assert_eq!(parse_duration_ns("1m30s").unwrap(), 90_000_000_000);
        assert_eq!(parse_duration_ns("500ms").unwrap(), 500_000_000);
        assert_eq!(parse_duration_ns("1.5s").unwrap(), 1_500_000_000);
        assert_eq!(parse_duration_ns("0").unwrap(), 0);
        assert!(parse_duration_ns("").is_err());
        assert!(parse_duration_ns("5").is_err());
        assert!(parse_duration_ns("5x").is_err());
    }

    #[test]
    fn timestamps() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn lone_heredoc() {
        assert!(is_lone_heredoc("<<EOF", "EOF"));
        assert!(is_lone_heredoc(" <<-\"EOF\" ", "EOF"));
        assert!(!is_lone_heredoc("cat <<EOF", "EOF"));
        assert!(!is_lone_heredoc("<<EOF > /f", "EOF"));
    }

    #[test]
    fn chown_defaults() {
        let dir = std::env::temp_dir().join(format!("rbuild-chown-test-{}", std::process::id()));
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(
            dir.join("etc/passwd"),
            "app:x:1000:1001::/home/app:/bin/sh\n",
        )
        .unwrap();
        fs::write(dir.join("etc/group"), "staff:x:50:\n").unwrap();

        assert_eq!(resolve_chown(&dir, "5").unwrap(), (5, 5));
        assert_eq!(resolve_chown(&dir, "5:6").unwrap(), (5, 6));
        assert_eq!(resolve_chown(&dir, "app").unwrap(), (1000, 1001));
        assert_eq!(resolve_chown(&dir, "app:staff").unwrap(), (1000, 50));
        assert!(resolve_chown(&dir, "ghost").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn users_and_groups() {
        let dir = std::env::temp_dir().join(format!("rbuild-user-test-{}", std::process::id()));
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(
            dir.join("etc/passwd"),
            "root:x:0:0::/root:/bin/sh\napp:x:1000:1001::/home/app:/bin/sh\n",
        )
        .unwrap();
        fs::write(dir.join("etc/group"), "root:x:0:\nstaff:x:50:\n").unwrap();

        assert_eq!(resolve_user(&dir, "app").unwrap(), (1000, 1001));
        assert_eq!(resolve_user(&dir, "1000").unwrap(), (1000, 1001));
        assert_eq!(resolve_user(&dir, "app:staff").unwrap(), (1000, 50));
        assert_eq!(resolve_user(&dir, "app:7").unwrap(), (1000, 7));
        assert_eq!(resolve_user(&dir, "4242").unwrap(), (4242, 0));
        assert!(resolve_user(&dir, "nobody-here").is_err());
        assert!(resolve_user(&dir, "app:nogroup").is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
