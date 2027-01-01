//! User-defined networks (`network create`): a bridge each, and an embedded DNS
//! server at 127.0.0.11 that knows the containers by name, as with Docker.

use std::{
    fs,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use rbuild_exec::net::{self, Subnet};

use crate::state::{Status, Store};

/// Where containers of a user-defined network send their queries.
pub(crate) const DNS_ADDRESS: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 11);

impl Store {
    fn network_file(&self, name: &str) -> Result<PathBuf> {
        let reserved = ["bridge", "host", "none", "default"];
        if !crate::valid_name(name) || reserved.contains(&name) {
            bail!("invalid network name {name:?}");
        }
        Ok(self.root().join("networks").join(name))
    }

    pub fn network_subnet(&self, name: &str) -> Result<Subnet> {
        let text = fs::read_to_string(self.network_file(name)?)
            .with_context(|| format!("no such network: {name}"))?;
        Ok(Subnet(text.trim().parse().context("corrupt network file")?))
    }

    /// The names and subnets of the user-defined networks.
    pub fn networks(&self) -> Result<Vec<(String, Subnet)>> {
        let mut networks = Vec::new();
        for entry in fs::read_dir(self.root().join("networks"))? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            let subnet = self.network_subnet(&name)?;
            networks.push((name, subnet));
        }
        networks.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(networks)
    }

    pub fn create_network(&self, name: &str) -> Result<()> {
        let path = self.network_file(name)?;
        let used = self.networks()?;
        let octet = (Subnet::DEFAULT.0 + 1..=254)
            .find(|octet| used.iter().all(|(_, s)| s.0 != *octet))
            .context("no subnet left")?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .with_context(|| format!("cannot create network {name}"))?;
        write!(file, "{octet}")?;
        Ok(())
    }

    pub fn remove_network(&self, name: &str) -> Result<()> {
        let subnet = self.network_subnet(name)?;
        if self
            .list()?
            .iter()
            .any(|c| c.config.network_name.as_deref() == Some(name))
        {
            bail!("network {name} is used by a container");
        }
        fs::remove_file(self.network_file(name)?)?;
        net::delete_bridge(subnet);
        Ok(())
    }
}

/// The address of the running container of `network` that answers to `name`.
fn lookup(root: &Path, network: &str, name: &str) -> Option<Ipv4Addr> {
    let containers = Store::open(root).ok()?.list().ok()?;
    containers
        .into_iter()
        .filter(|c| c.state.status == Status::Running)
        .filter(|c| c.config.network_name.as_deref() == Some(network))
        .find(|c| {
            let config = &c.config;
            [
                Some(&config.name),
                Some(&config.id),
                config.hostname.as_ref(),
            ]
            .into_iter()
            .flatten()
            .chain(&config.network_aliases)
            .any(|n| n.eq_ignore_ascii_case(name))
        })?
        .state
        .ip?
        .parse()
        .ok()
}

/// The name asked for, the query type and the length of the question section.
fn question(query: &[u8]) -> Option<(String, u16, usize)> {
    // One question, in a query (not a response).
    if query.len() < 12 || query[2] & 0x80 != 0 || query[4..6] != [0, 1] {
        return None;
    }
    let mut name = String::new();
    let mut at = 12;
    loop {
        let length = usize::from(*query.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(query.get(at..at + length)?).ok()?);
        at += length;
    }
    let kind = u16::from_be_bytes([*query.get(at)?, *query.get(at + 1)?]);
    query.get(at + 2..at + 4)?;
    Some((name, kind, at + 4 - 12))
}

/// The reply for a name found by `find`; `None` when the query must be forwarded.
fn answer(query: &[u8], find: impl Fn(&str) -> Option<Ipv4Addr>) -> Option<Vec<u8>> {
    let (name, kind, length) = question(query)?;
    let address = find(&name)?;
    // Only A records: other types of a known name get an empty answer.
    let count = u8::from(kind == 1);
    let mut reply = query[..2].to_vec();
    reply.extend([0x81, 0x80, 0, 1, 0, count, 0, 0, 0, 0]);
    reply.extend(&query[12..12 + length]);
    if count == 1 {
        // Name pointer to the question, type A, class IN, TTL 600.
        reply.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 2, 88, 0, 4]);
        reply.extend(address.octets());
    }
    Some(reply)
}

fn forward(query: &[u8], upstream: &[IpAddr]) -> Option<Vec<u8>> {
    upstream.iter().find_map(|server| {
        let local: SocketAddr = match server {
            IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            IpAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let socket = UdpSocket::bind(local).ok()?;
        socket.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
        socket.connect((*server, 53)).ok()?;
        socket.send(query).ok()?;
        let mut reply = vec![0; 4096];
        let length = socket.recv(&mut reply).ok()?;
        reply.truncate(length);
        Some(reply)
    })
}

/// Answer the queries received on `socket`, until the process exits.
pub(crate) fn serve(socket: UdpSocket, root: PathBuf, network: String, upstream: Vec<IpAddr>) {
    thread::spawn(move || {
        let mut buffer = [0; 4096];
        loop {
            let Ok((length, client)) = socket.recv_from(&mut buffer) else {
                thread::sleep(Duration::from_millis(50));
                continue;
            };
            let query = buffer[..length].to_vec();
            if let Some(reply) = answer(&query, |name| lookup(&root, &network, name)) {
                let _ = socket.send_to(&reply, client);
                continue;
            }
            let Ok(socket) = socket.try_clone() else {
                continue;
            };
            let upstream = upstream.clone();
            thread::spawn(move || {
                if let Some(reply) = forward(&query, &upstream) {
                    let _ = socket.send_to(&reply, client);
                }
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_known_names() {
        let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend(b"\x02db\x00\x00\x01\x00\x01");
        let find = |name: &str| (name == "db").then_some(Ipv4Addr::new(10, 89, 0, 2));
        let reply = answer(&query, find).unwrap();
        assert_eq!(reply[..2], [0x12, 0x34]);
        assert_eq!(reply[reply.len() - 4..], [10, 89, 0, 2]);
        assert!(answer(&query, |_| None).is_none());
        assert!(answer(&query[..10], find).is_none());
    }
}
