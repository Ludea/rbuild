//! `/etc/hosts`, `/etc/hostname` and `HOSTNAME`, as Docker sets them up.

use std::{fs, net::IpAddr, path::Path};

use anyhow::{bail, Context, Result};
use rbuild_exec::{net::GATEWAY, step::MountSpec};

const LOCAL_HOSTS: &str = "127.0.0.1\tlocalhost
::1\tlocalhost ip6-localhost ip6-loopback
fe00::0\tip6-localnet
ff00::0\tip6-mcastprefix
ff02::1\tip6-allnodes
ff02::2\tip6-allrouters
";

pub(crate) fn check_hostname(name: &str) -> Result<()> {
    let valid = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.';
    if name.is_empty() || name.len() > 64 || !name.chars().all(valid) {
        bail!("invalid hostname {name:?}");
    }
    Ok(())
}

/// `NAME:IP` or `NAME=IP`; `host-gateway` is the host, as seen from the bridge.
pub(crate) fn parse_extra_host(entry: &str) -> Result<(String, String)> {
    let (name, ip) = entry
        .split_once('=')
        .or_else(|| entry.split_once(':'))
        .with_context(|| format!("invalid --add-host {entry:?}"))?;
    check_hostname(name)?;
    let ip = if ip == "host-gateway" {
        GATEWAY
    } else {
        ip.trim_start_matches('[').trim_end_matches(']')
    };
    if ip.parse::<IpAddr>().is_err() {
        bail!("invalid address in --add-host {entry:?}");
    }
    Ok((name.to_owned(), ip.to_owned()))
}

/// `base` followed by the extra hosts and the container's own address.
fn hosts_file(
    base: &str,
    extra: &[String],
    own: Option<&str>,
    hostname: &str,
) -> Result<String> {
    let mut text = base.to_owned();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    for entry in extra {
        let (name, ip) = parse_extra_host(entry)?;
        text.push_str(&format!("{ip}\t{name}\n"));
    }
    if let Some(address) = own {
        text.push_str(&format!("{address}\t{hostname}\n"));
    }
    Ok(text)
}

/// Write the two files under `dir` and return their mounts. With the host's
/// network, `/etc/hosts` starts from the host's.
pub(crate) fn mounts(
    dir: &Path,
    host_network: bool,
    hostname: &str,
    address: Option<&str>,
    extra: &[String],
) -> Result<Vec<MountSpec>> {
    let base = if host_network {
        fs::read_to_string("/etc/hosts").unwrap_or_else(|_| LOCAL_HOSTS.to_owned())
    } else {
        LOCAL_HOSTS.to_owned()
    };
    let files = [
        ("hosts", hosts_file(&base, extra, address, hostname)?),
        ("hostname", format!("{hostname}\n")),
    ];
    files
        .into_iter()
        .map(|(name, content)| {
            let path = dir.join(name);
            fs::write(&path, content)?;
            Ok(MountSpec {
                source: path.to_string_lossy().into_owned(),
                target: format!("/etc/{name}"),
                kind: "bind".to_owned(),
                options: vec!["rbind".to_owned(), "rw".to_owned()],
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_entries() {
        let extra = ["db:10.0.0.2".to_owned(), "v6=::1".to_owned()];
        let text = hosts_file("a", &extra, Some("10.88.0.5"), "box").unwrap();
        assert_eq!(text, "a\n10.0.0.2\tdb\n::1\tv6\n10.88.0.5\tbox\n");
        assert_eq!(parse_extra_host("h:host-gateway").unwrap().1, GATEWAY);
        for bad in ["db", "db:nope", "a b:10.0.0.1"] {
            assert!(parse_extra_host(bad).is_err(), "{bad}");
        }
    }
}
