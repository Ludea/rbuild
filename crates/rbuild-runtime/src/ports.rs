//! `-p` / `-P`, like Docker: a userland proxy holds each host port (and serves
//! local clients), firewall rules forward external clients with their address.

use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use rbuild_exec::net;

use crate::state::{PortBinding, Protocol};

/// How long a silent UDP client keeps its return path.
const UDP_IDLE: Duration = Duration::from_secs(90);

fn port_range(text: &str) -> Result<(u16, u16)> {
    let (first, last) = text.split_once('-').unwrap_or((text, text));
    let parse = |p: &str| {
        p.parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .with_context(|| format!("invalid port {p:?}"))
    };
    let (first, last) = (parse(first)?, parse(last)?);
    if first > last {
        bail!("invalid port range {text:?}");
    }
    Ok((first, last))
}

/// `[[IP:][HOST_PORT]:]CONTAINER_PORT[/tcp|udp]`, ports may be ranges.
/// A host port of 0 means a random one, chosen at each start.
pub(crate) fn parse(spec: &str) -> Result<Vec<PortBinding>> {
    let (ports, protocol) = match spec.split_once('/') {
        Some((ports, "tcp")) => (ports, Protocol::Tcp),
        Some((ports, "udp")) => (ports, Protocol::Udp),
        Some((_, other)) => bail!("unsupported protocol {other:?} in {spec:?}"),
        None => (spec, Protocol::Tcp),
    };
    let parts: Vec<&str> = ports.split(':').collect();
    let (ip, host, container) = match parts.as_slice() {
        [container] => ("", "", *container),
        [host, container] => ("", *host, *container),
        [ip, host, container] => (*ip, *host, *container),
        _ => bail!("invalid published port {spec:?}"),
    };
    let host_ip = if ip.is_empty() {
        Ipv4Addr::UNSPECIFIED
    } else {
        ip.parse()
            .with_context(|| format!("invalid IPv4 address {ip:?}"))?
    };
    let (first, last) = port_range(container)?;
    let host_first = if host.is_empty() {
        None
    } else {
        let (host_first, host_last) = port_range(host)?;
        if host_last - host_first != last - first {
            bail!("the port ranges of {spec:?} differ in size");
        }
        Some(host_first)
    };
    Ok((first..=last)
        .map(|container_port| PortBinding {
            host_ip,
            host_port: host_first.map_or(0, |h| h + (container_port - first)),
            container_port,
            protocol,
        })
        .collect())
}

pub(crate) enum Listener {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

/// Reserve the host ports. Returns them with random ports resolved.
pub(crate) fn bind(ports: &[PortBinding]) -> Result<Vec<(PortBinding, Listener)>> {
    ports
        .iter()
        .map(|port| {
            let address = (port.host_ip, port.host_port);
            let context = || {
                format!(
                    "port {}:{} is already allocated or cannot be used",
                    port.host_ip, port.host_port
                )
            };
            let (listener, local) = match port.protocol {
                Protocol::Tcp => {
                    let socket = TcpListener::bind(address).with_context(context)?;
                    let local = socket.local_addr()?;
                    (Listener::Tcp(socket), local)
                }
                Protocol::Udp => {
                    let socket = UdpSocket::bind(address).with_context(context)?;
                    let local = socket.local_addr()?;
                    (Listener::Udp(socket), local)
                }
            };
            let bound = PortBinding {
                host_port: local.port(),
                ..*port
            };
            Ok((bound, listener))
        })
        .collect()
}

fn pipe(mut from: TcpStream, mut to: TcpStream) {
    let _ = io::copy(&mut from, &mut to);
    let _ = to.shutdown(Shutdown::Write);
}

fn proxy_tcp(listener: TcpListener, target: SocketAddr) {
    for client in listener.incoming() {
        let Ok(client) = client else {
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        thread::spawn(move || {
            let Ok(server) = TcpStream::connect(target) else {
                return;
            };
            let Ok(client_read) = client.try_clone() else {
                return;
            };
            let Ok(server_read) = server.try_clone() else {
                return;
            };
            thread::spawn(move || pipe(client_read, server));
            pipe(server_read, client);
        });
    }
}

fn proxy_udp(socket: UdpSocket, target: SocketAddr) {
    let socket = Arc::new(socket);
    let clients: Arc<Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>> = Arc::default();
    let mut buffer = vec![0; 65_536];
    loop {
        let Ok((length, client)) = socket.recv_from(&mut buffer) else {
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        let Ok(mut map) = clients.lock() else {
            return;
        };
        let upstream = match map.get(&client) {
            Some(upstream) => upstream.clone(),
            None => {
                let Ok(upstream) = udp_upstream(target) else {
                    continue;
                };
                let upstream = Arc::new(upstream);
                map.insert(client, upstream.clone());
                let (socket, clients, replies) =
                    (socket.clone(), clients.clone(), upstream.clone());
                thread::spawn(move || {
                    let mut buffer = vec![0; 65_536];
                    while let Ok(length) = replies.recv(&mut buffer) {
                        let _ = socket.send_to(&buffer[..length], client);
                    }
                    if let Ok(mut map) = clients.lock() {
                        map.remove(&client);
                    }
                });
                upstream
            }
        };
        let _ = upstream.send(&buffer[..length]);
    }
}

fn udp_upstream(target: SocketAddr) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect(target)?;
    socket.set_read_timeout(Some(UDP_IDLE))?;
    Ok(socket)
}

/// The firewall rules of a running container, removed when dropped.
pub(crate) struct Published(String);

impl Drop for Published {
    fn drop(&mut self) {
        net::unpublish(&self.0);
    }
}

/// Forward the reserved ports to the container at `address`.
pub(crate) fn forward(
    id: &str,
    listeners: Vec<(PortBinding, Listener)>,
    address: &str,
    bridge: &str,
) -> Result<Published> {
    let ip: Ipv4Addr = address.parse().context("invalid container address")?;
    net::unpublish(id);
    let published = Published(id.to_owned());
    for (port, listener) in listeners {
        net::publish(
            id,
            port.host_ip,
            port.host_port,
            ip,
            port.container_port,
            port.protocol.name(),
            bridge,
        )?;
        let target = SocketAddr::from((ip, port.container_port));
        match listener {
            Listener::Tcp(socket) => thread::spawn(move || proxy_tcp(socket, target)),
            Listener::Udp(socket) => thread::spawn(move || proxy_udp(socket, target)),
        };
    }
    Ok(published)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    #[test]
    fn parses_docker_forms() {
        let one = |s: &str| parse(s).unwrap()[0];
        assert_eq!(one("80").host_port, 0);
        assert_eq!(one("8080:80").host_port, 8080);
        assert_eq!(one("127.0.0.1::53/udp").host_ip, Ipv4Addr::LOCALHOST);
        assert_eq!(one("127.0.0.1::53/udp").protocol, Protocol::Udp);
        let range = parse("9000-9002:80-82").unwrap();
        assert_eq!((range[2].host_port, range[2].container_port), (9002, 82));
        for bad in ["", "0", "1:2:3:4", "80/sctp", "1-3:1-2", "x:80"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_tcp_proxy_forwards_both_ways() {
        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target = server.local_addr().unwrap();
        thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            let mut request = String::new();
            stream.read_to_string(&mut request).unwrap();
            stream.write_all(request.to_uppercase().as_bytes()).unwrap();
        });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || proxy_tcp(listener, target));

        let mut client = TcpStream::connect(address).unwrap();
        client.write_all(b"ping").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert_eq!(reply, "PING");
    }
}
