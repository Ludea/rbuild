//! Private bridge network for RUN steps (what Docker calls the default network).
//!
//! Each RUN gets its own network namespace, connected by a veth pair to the bridge
//! `rbuild0` (10.88.0.0/16). The host forwards and masquerades its traffic.
//! Links, addresses and routes are configured with `ip` (iproute2); forwarding and
//! NAT rules with `iptables`, or `nft` when iptables is missing. IPv4 only.
//! Everything created for a RUN is removed when the [`BridgeNet`] is dropped.

use std::{
    env, fs,
    io::Write,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicU32, Ordering},
        Once,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};

const BRIDGE: &str = "rbuild0";
/// The host's address on the bridge.
pub const GATEWAY: &str = "10.88.0.1";
const BRIDGE_ADDRESS: &str = "10.88.0.1/16";
const SUBNET: &str = "10.88.0.0/16";
const PREFIX_LEN: &str = "16";

static COUNTER: AtomicU32 = AtomicU32::new(0);
static CLEANUP: Once = Once::new();

/// `rbuild-<pid>-<n>` gives back (pid, n).
fn parse_name(name: &str) -> Option<(u32, u32)> {
    let (pid, n) = name.strip_prefix("rbuild-")?.split_once('-')?;
    Some((pid.parse().ok()?, n.parse().ok()?))
}

/// Delete the namespaces (and veth pairs) of builds that were killed: their
/// process no longer exists. Namespaces of running builds are left alone.
fn remove_stale(ip: &Path) {
    let Ok(entries) = fs::read_dir("/run/netns") else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some((pid, n)) = parse_name(&name) else {
            continue;
        };
        if Path::new(&format!("/proc/{pid}")).exists() {
            continue;
        }
        let _ = Command::new(ip).args(["netns", "del", &name]).output();
        let _ = Command::new(ip)
            .args(["link", "del", &format!("vb{pid:x}{n:x}")])
            .output();
    }
}

/// A command-line tool, looked up in PATH and in the usual system directories
/// (sudo often drops the sbin ones).
fn tool(name: &str) -> Option<PathBuf> {
    let from_path = env::var_os("PATH")
        .map(|path| env::split_paths(&path).collect::<Vec<_>>())
        .unwrap_or_default();
    let system = ["/usr/sbin", "/sbin", "/usr/bin", "/bin"].map(PathBuf::from);
    from_path
        .into_iter()
        .chain(system)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// Whether bridge networking can be set up on this machine.
pub fn available() -> bool {
    tool("ip").is_some() && (tool("iptables").is_some() || tool("nft").is_some())
}

fn run(program: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("cannot run {}", program.display()))?;
    if !output.status.success() {
        bail!(
            "{} {} failed: {}",
            program.display(),
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// `10.88.x.y` for a seed; never the network, gateway or broadcast address.
fn host_address(seed: u64) -> String {
    let host = 2 + (seed % 65_533) as u32;
    format!("10.88.{}.{}", host / 256, host % 256)
}

fn ensure_bridge(ip: &Path) -> Result<()> {
    if run(ip, &["link", "show", BRIDGE]).is_err() {
        let created = run(ip, &["link", "add", BRIDGE, "type", "bridge"]);
        // Another build may have created it in the meantime.
        if created.is_err() && run(ip, &["link", "show", BRIDGE]).is_err() {
            return created.map(|_| ());
        }
    }
    // Already present when the bridge existed: not an error.
    let _ = run(ip, &["addr", "add", BRIDGE_ADDRESS, "dev", BRIDGE]);
    run(ip, &["link", "set", BRIDGE, "up"])?;
    Ok(())
}

fn ensure_iptables_rule(
    iptables: &Path,
    table: Option<&str>,
    chain: &str,
    rule: &[&str],
    insert: bool,
) -> Result<()> {
    let mut base: Vec<&str> = vec!["-w"];
    if let Some(table) = table {
        base.extend(["-t", table]);
    }

    let mut check = base.clone();
    check.extend(["-C", chain]);
    check.extend_from_slice(rule);
    if run(iptables, &check).is_ok() {
        return Ok(());
    }

    let mut add = base;
    add.extend([if insert { "-I" } else { "-A" }, chain]);
    add.extend_from_slice(rule);
    run(iptables, &add).map(|_| ())
}

fn nft_script() -> String {
    format!(
        "table ip rbuild\n\
         delete table ip rbuild\n\
         table ip rbuild {{\n\
         \x20 chain postrouting {{\n\
         \x20   type nat hook postrouting priority 100; policy accept;\n\
         \x20   ip saddr {SUBNET} oifname != \"{BRIDGE}\" masquerade\n\
         \x20 }}\n\
         \x20 chain forward {{\n\
         \x20   type filter hook forward priority -1; policy accept;\n\
         \x20   iifname \"{BRIDGE}\" accept\n\
         \x20   oifname \"{BRIDGE}\" ct state established,related accept\n\
         \x20 }}\n\
         }}\n"
    )
}

fn ensure_nat() -> Result<()> {
    if let Some(iptables) = tool("iptables") {
        ensure_iptables_rule(
            &iptables,
            Some("nat"),
            "POSTROUTING",
            &["-s", SUBNET, "!", "-o", BRIDGE, "-j", "MASQUERADE"],
            false,
        )?;
        // Inserted first: Docker leaves the FORWARD policy at DROP.
        ensure_iptables_rule(
            &iptables,
            None,
            "FORWARD",
            &["-i", BRIDGE, "-j", "ACCEPT"],
            true,
        )?;
        ensure_iptables_rule(
            &iptables,
            None,
            "FORWARD",
            &[
                "-o",
                BRIDGE,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ],
            true,
        )?;
        return Ok(());
    }

    let nft = tool("nft").context("neither iptables nor nft was found")?;
    nft_apply(&nft, &nft_script())
}

fn nft_apply(nft: &Path, script: &str) -> Result<()> {
    let mut child = Command::new(nft)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot run {}", nft.display()))?;
    child
        .stdin
        .take()
        .context("nft has no stdin")?
        .write_all(script.as_bytes())?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "nft failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

fn nft_table(id: &str) -> String {
    format!("rbuild_p_{id}")
}

/// The `-D` arguments deleting the rules of `listing` (`iptables -S`) that match.
fn deletions(listing: &str, matches: impl Fn(&[&str]) -> bool) -> Vec<Vec<&str>> {
    listing
        .lines()
        .map(|line| {
            line.split_whitespace()
                .map(|t| t.trim_matches('"'))
                .collect::<Vec<_>>()
        })
        .filter(|rule| rule.first() == Some(&"-A") && matches(rule))
        .map(|mut rule| {
            rule[0] = "-D";
            rule
        })
        .collect()
}

fn delete_rules(iptables: &Path, table: &str, chain: &str, matches: impl Fn(&[&str]) -> bool) {
    let Ok(listing) = run(iptables, &["-w", "-t", table, "-S", chain]) else {
        return;
    };
    for rule in deletions(&listing, matches) {
        let mut args = vec!["-w", "-t", table];
        args.extend(rule);
        let _ = run(iptables, &args);
    }
}

fn has_pair(rule: &[&str], flag: &str, value: &str) -> bool {
    rule.windows(2).any(|w| w[0] == flag && w[1] == value)
}

/// Forward external connections to `host_ip:host_port` to the container, keeping
/// the client's address. Local connections are left to the userland proxy.
pub fn publish(
    id: &str,
    host_ip: Ipv4Addr,
    host_port: u16,
    address: Ipv4Addr,
    port: u16,
    protocol: &str,
) -> Result<()> {
    if host_ip.is_loopback() {
        return Ok(());
    }
    let destination = format!("{address}:{port}");
    let (host_ip_text, host_port) = (host_ip.to_string(), host_port.to_string());
    let port = port.to_string();

    let Some(iptables) = tool("iptables") else {
        let nft = tool("nft").context("neither iptables nor nft was found")?;
        let daddr = if host_ip.is_unspecified() {
            String::new()
        } else {
            format!("ip daddr {host_ip} ")
        };
        let table = nft_table(id);
        let script = format!(
            "table ip {table} {{\n\
             chain prerouting {{\n\
             type nat hook prerouting priority -100; policy accept;\n\
             iifname != \"{BRIDGE}\" {daddr}fib daddr type local \
             {protocol} dport {host_port} dnat to {destination}\n\
             }}\n}}\n"
        );
        return nft_apply(&nft, &script);
    };

    // The port is ours now: any other rule for it was left by a killed process.
    delete_rules(&iptables, "nat", "PREROUTING", |rule| {
        rule.iter().any(|t| t.starts_with("rbuild:"))
            && has_pair(rule, "-p", protocol)
            && has_pair(rule, "--dport", &host_port)
    });

    let comment = format!("rbuild:{id}");
    let mut dnat = vec!["!", "-i", BRIDGE, "-p", protocol];
    if !host_ip.is_unspecified() {
        dnat.extend(["-d", &host_ip_text]);
    }
    dnat.extend(["-m", "addrtype", "--dst-type", "LOCAL"]);
    dnat.extend(["-m", protocol, "--dport", &host_port]);
    dnat.extend(["-m", "comment", "--comment", &comment]);
    dnat.extend(["-j", "DNAT", "--to-destination", &destination]);
    ensure_iptables_rule(&iptables, Some("nat"), "PREROUTING", &dnat, false)?;

    let address = address.to_string();
    let mut accept = vec!["-o", BRIDGE, "-d", &address, "-p", protocol];
    accept.extend(["-m", protocol, "--dport", &port]);
    accept.extend(["-m", "comment", "--comment", &comment]);
    accept.extend(["-j", "ACCEPT"]);
    ensure_iptables_rule(&iptables, None, "FORWARD", &accept, true)
}

/// Remove the rules [`publish`] added for `id`. Missing rules are not an error.
pub fn unpublish(id: &str) {
    if let Some(iptables) = tool("iptables") {
        let comment = format!("rbuild:{id}");
        for (table, chain) in [("nat", "PREROUTING"), ("filter", "FORWARD")] {
            delete_rules(&iptables, table, chain, |rule| {
                rule.contains(&comment.as_str())
            });
        }
    } else if let Some(nft) = tool("nft") {
        let _ = run(&nft, &["delete", "table", "ip", &nft_table(id)]);
    }
}

/// A network namespace wired to the bridge. Dropping it deletes the namespace
/// (and with it the veth pair).
pub struct BridgeNet {
    name: String,
    host_if: String,
    address: String,
}

impl BridgeNet {
    pub fn setup() -> Result<Self> {
        let ip = tool("ip").context("`ip` (iproute2) was not found")?;
        CLEANUP.call_once(|| remove_stale(&ip));
        ensure_bridge(&ip).context("cannot set up the bridge")?;
        fs::write("/proc/sys/net/ipv4/ip_forward", "1").context("cannot enable IPv4 forwarding")?;
        ensure_nat().context("cannot set up NAT")?;

        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let seed =
            u64::from(pid).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ nanos ^ (u64::from(n) << 17);

        let id = format!("{pid:x}{n:x}");
        let ip_address = host_address(seed);
        let net = Self {
            name: format!("rbuild-{pid}-{n}"),
            host_if: format!("vb{id}"),
            address: ip_address,
        };
        let peer_if = format!("vp{id}");

        let address = format!("{}/{PREFIX_LEN}", net.address);

        // From here on, `net` cleans up after a failure.
        run(&ip, &["netns", "add", &net.name])?;
        run(
            &ip,
            &[
                "link",
                "add",
                &net.host_if,
                "type",
                "veth",
                "peer",
                "name",
                &peer_if,
            ],
        )?;
        run(&ip, &["link", "set", &peer_if, "netns", &net.name])?;
        run(&ip, &["link", "set", &net.host_if, "master", BRIDGE])?;
        run(&ip, &["link", "set", &net.host_if, "up"])?;
        run(&ip, &["-n", &net.name, "link", "set", "lo", "up"])?;
        run(
            &ip,
            &["-n", &net.name, "link", "set", &peer_if, "name", "eth0"],
        )?;
        run(
            &ip,
            &["-n", &net.name, "addr", "add", &address, "dev", "eth0"],
        )?;
        run(&ip, &["-n", &net.name, "link", "set", "eth0", "up"])?;
        run(
            &ip,
            &["-n", &net.name, "route", "add", "default", "via", GATEWAY],
        )?;
        Ok(net)
    }

    /// IPv4 address of the namespace on the bridge.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Path to join the namespace by (an `ip netns` bind mount).
    pub fn netns_path(&self) -> PathBuf {
        Path::new("/run/netns").join(&self.name)
    }
}

impl Drop for BridgeNet {
    fn drop(&mut self) {
        if let Some(ip) = tool("ip") {
            let _ = Command::new(&ip)
                .args(["netns", "del", &self.name])
                .output();
            // Normally gone with the namespace; harmless when it is.
            let _ = Command::new(&ip)
                .args(["link", "del", &self.host_if])
                .output();
        }
    }
}

fn nameservers(resolv_conf: &str) -> Vec<&str> {
    resolv_conf
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .map(str::trim)
        .filter(|ns| !ns.is_empty())
        .collect()
}

fn is_loopback(nameserver: &str) -> bool {
    nameserver.starts_with("127.") || nameserver == "::1" || nameserver == "0.0.0.0"
}

/// A usable resolv.conf for a container that is not on the host network. The host's
/// own is usable unless it only lists a loopback stub resolver (systemd-resolved);
/// then the real upstream list, else public resolvers, written under `dir`.
pub fn container_resolv_conf(dir: &Path) -> Result<PathBuf> {
    let usable = |text: &str| {
        let list = nameservers(text);
        !list.is_empty() && !list.iter().any(|ns| is_loopback(ns))
    };

    let host = Path::new("/etc/resolv.conf");
    if fs::read_to_string(host).is_ok_and(|text| usable(&text)) {
        return Ok(host.to_owned());
    }
    let upstream = Path::new("/run/systemd/resolve/resolv.conf");
    if fs::read_to_string(upstream).is_ok_and(|text| usable(&text)) {
        return Ok(upstream.to_owned());
    }

    fs::create_dir_all(dir)?;
    let file = dir.join("resolv.conf");
    fs::write(&file, "nameserver 1.1.1.1\nnameserver 8.8.8.8\n")?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_stay_inside_the_subnet_and_avoid_the_gateway() {
        for seed in [
            0u64,
            1,
            2,
            255,
            256,
            65_532,
            65_533,
            65_534,
            u64::MAX,
            123_456_789,
        ] {
            let address = host_address(seed);
            let octets: Vec<u32> = address.split('.').map(|o| o.parse().unwrap()).collect();
            assert_eq!(octets.len(), 4);
            assert_eq!((octets[0], octets[1]), (10, 88));
            assert!(octets[2] <= 255 && octets[3] <= 255);
            let host = octets[2] * 256 + octets[3];
            assert!((2..=65_534).contains(&host), "{address}");
        }
    }

    #[test]
    fn namespace_names_round_trip() {
        assert_eq!(parse_name("rbuild-1234-5"), Some((1234, 5)));
        assert_eq!(parse_name("rbuild-x-5"), None);
        assert_eq!(parse_name("other-1-2"), None);
        assert_eq!(parse_name("rbuild-12"), None);
    }

    #[test]
    fn nft_script_covers_nat_and_forwarding() {
        let script = nft_script();
        assert!(script.contains("masquerade"));
        assert!(script.contains(SUBNET));
        assert!(script.contains("hook forward"));
        assert!(script.contains(&format!("iifname \"{BRIDGE}\" accept")));
        assert!(script.starts_with("table ip rbuild\ndelete table ip rbuild\n"));
    }

    #[test]
    fn only_matching_rules_are_deleted() {
        let listing = "-P FORWARD DROP\n\
            -A FORWARD -m comment --comment \"rbuild:abc\" -j ACCEPT\n\
            -A FORWARD -m comment --comment rbuild:abcd -j ACCEPT\n";
        let found = deletions(listing, |rule| rule.contains(&"rbuild:abc"));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0][..2], ["-D", "FORWARD"]);
    }

    #[test]
    fn resolv_conf_parsing() {
        assert_eq!(
            nameservers("# c\nnameserver 1.1.1.1\nnameserver  8.8.8.8 \nsearch x"),
            ["1.1.1.1", "8.8.8.8"]
        );
        assert!(nameservers("search x").is_empty());
        assert!(is_loopback("127.0.0.53") && is_loopback("::1") && !is_loopback("10.0.0.1"));
    }

    #[test]
    fn interface_names_fit_the_kernel_limit() {
        let id = format!("{:x}{:x}", 4_194_304u32, 255u32);
        assert!(format!("vb{id}").len() <= 15 && format!("vp{id}").len() <= 15);
    }
}
