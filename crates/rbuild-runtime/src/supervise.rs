//! Run a container to completion in the current process: mount its filesystem,
//! connect its network, start it, wait, record the result and clean up.

use std::{
    fs,
    net::{IpAddr, SocketAddr},
};

use anyhow::{bail, Result};
use rbuild_build::resolve_user;
use rbuild_exec::{
    net::{self, BridgeNet, Subnet},
    overlay::{self, Overlay},
    run::{capabilities, forward_signals, send_signal, start_in_bundle, Io, Sandbox},
    step::{MountSpec, NetworkMode, RunSpec},
    tty,
};

use crate::{
    hosts,
    network::{self, DNS_ADDRESS},
    ports,
    state::{now, start_time, ContainerConfig, Network, RunState, Status, Store},
    volume::resolve_in_root,
};

/// Run the container `id`. Returns the exit code of its init process.
pub fn supervise(store: &Store, id: &str) -> Result<i32> {
    let config = store.load(id)?.config;
    let pid = std::process::id();
    let mut state = RunState {
        supervisor: start_time(pid).map(|start| (pid, start)),
        ..RunState::default()
    };
    store.save_state(id, &state)?;

    let result = run_container(store, &config, &mut state);

    state.status = Status::Exited;
    state.pid = None;
    state.ip = None;
    state.ports = Vec::new();
    state.finished = Some(now());
    match &result {
        Ok(code) => state.exit_code = Some(*code),
        Err(e) => {
            state.exit_code = Some(125);
            state.error = Some(format!("{e:#}"));
        }
    }
    store.save_state(id, &state)?;
    if config.auto_remove {
        store.delete(id)?;
        crate::remove_anonymous_volumes(store, &config);
    }
    result
}

fn run_container(store: &Store, config: &ContainerConfig, state: &mut RunState) -> Result<i32> {
    let dir = store.container_dir(&config.id);
    let lower = store.image_dir(&config.image_id).join("rootfs");
    if !lower.is_dir() {
        bail!("the image of this container is missing");
    }
    let (upper, work, bundle) = (dir.join("upper"), dir.join("work"), dir.join("bundle"));
    let merged = bundle.join("rootfs");
    for d in [&upper, &work, &merged] {
        fs::create_dir_all(d)?;
    }

    // The writable layer stays in `upper`, so a stopped container can be restarted.
    overlay::detach(&merged);
    let mut overlay = Overlay::mount(&lower, &upper, &work, &merged)?;
    fs::create_dir_all(resolve_in_root(&merged, &config.cwd)?)?;

    let subnet = match &config.network_name {
        Some(name) => store.network_subnet(name)?,
        None => Subnet::DEFAULT,
    };
    // `bridge` owns the network namespace until the container has exited.
    let (network, bridge) = match config.network {
        Network::Bridge if net::available() => {
            let bridge = BridgeNet::setup_on(subnet)?;
            (NetworkMode::Netns(bridge.netns_path()), Some(bridge))
        }
        Network::Bridge if config.network_name.is_some() => {
            bail!("user-defined networks need ip, and iptables or nft")
        }
        Network::Bridge => {
            eprintln!("warning: bridge networking is unavailable, using the host network");
            (NetworkMode::Host, None)
        }
        Network::Host => (NetworkMode::Host, None),
        Network::None => (NetworkMode::None, None),
    };
    // Reserved before the container starts, so a taken port fails early.
    let listeners = match (&bridge, config.network) {
        (Some(_), _) => ports::bind(&config.ports)?,
        (None, Network::Bridge) if !config.ports.is_empty() => {
            bail!("publishing ports needs bridge networking (ip, and iptables or nft)")
        }
        _ => {
            if !config.ports.is_empty() {
                eprintln!("warning: published ports are discarded with this network");
            }
            Vec::new()
        }
    };
    let mut resolv_conf = match bridge {
        Some(_) => Some(net::container_resolv_conf(&dir)?),
        None => None,
    };
    // On a user-defined network, names are resolved by the embedded server. It is
    // bound now and started once libcontainer has forked.
    let mut dns = None;
    if let (Some(bridge), Some(_), Some(upstream)) =
        (&bridge, &config.network_name, resolv_conf.clone())
    {
        let upstream: Vec<IpAddr> = net::nameservers(&fs::read_to_string(&upstream)?)
            .into_iter()
            .filter_map(|server| server.parse().ok())
            .collect();
        let address = SocketAddr::from((DNS_ADDRESS, 53));
        let socket = net::udp_socket_in(&bridge.netns_path(), address)?;
        dns = Some((socket, upstream));
        let path = dir.join("resolv.conf-embedded");
        fs::write(
            &path,
            format!("nameserver {DNS_ADDRESS}\noptions ndots:0\n"),
        )?;
        resolv_conf = Some(path);
    }

    let user = match config.user.as_str() {
        "" => None,
        user => Some(resolve_user(&merged, user)?),
    };
    let host_network = matches!(network, NetworkMode::Host);
    // Like Docker: the host's name on its network, else the container id.
    let hostname = match &config.hostname {
        Some(hostname) => hostname.clone(),
        None if host_network => fs::read_to_string("/proc/sys/kernel/hostname")?
            .trim()
            .to_owned(),
        None => config.id.clone(),
    };
    let mut env = config.env.clone();
    if !env.iter().any(|e| e.starts_with("HOSTNAME=")) {
        env.push(format!("HOSTNAME={hostname}"));
    }
    let mut mounts: Vec<MountSpec> = config
        .volumes
        .iter()
        .map(|v| MountSpec {
            source: v.source.to_string_lossy().into_owned(),
            target: v.target.clone(),
            kind: "bind".to_owned(),
            options: vec![
                "rbind".to_owned(),
                if v.readonly { "ro" } else { "rw" }.to_owned(),
            ],
        })
        .collect();
    let address = bridge.as_ref().map(|b| b.address());
    for mount in hosts::mounts(&dir, host_network, &hostname, address, &config.extra_hosts)? {
        // A `-v` on the same file wins.
        if !config.volumes.iter().any(|v| v.target == mount.target) {
            mounts.push(mount);
        }
    }
    let spec = RunSpec {
        args: config.args.clone(),
        env,
        cwd: config.cwd.clone(),
        user,
        mounts,
        network,
        resolv_conf,
        insecure: false,
    };

    let runtime = store.runtime_dir();
    let _ = fs::remove_dir_all(runtime.join(&config.id));
    forward_signals()?;
    let io = Io {
        terminal: config.tty,
        stdin: config.interactive,
    };
    let resources = config.limits.resources();
    let capabilities = capabilities(&config.cap_add, &config.cap_drop)?;
    let sandbox = Sandbox {
        resources: &resources,
        capabilities: &capabilities,
        privileged: config.privileged,
        unconfined: config.unconfined,
        hostname: &hostname,
    };
    let mut running = start_in_bundle(&bundle, &runtime, &config.id, &spec, io, Some(&sandbox))?;

    // The proxy threads start after libcontainer has forked.
    state.ports = listeners.iter().map(|(port, _)| *port).collect();
    let _published = match &bridge {
        Some(bridge) if !listeners.is_empty() => {
            match ports::forward(&config.id, listeners, bridge.address(), &subnet.bridge()) {
                Ok(published) => Some(published),
                Err(e) => {
                    send_signal(running.pid(), true)?;
                    running.wait()?;
                    return Err(e);
                }
            }
        }
        _ => None,
    };

    if let (Some((socket, upstream)), Some(name)) = (dns, &config.network_name) {
        network::serve(socket, store.root().to_owned(), name.clone(), upstream);
    }

    let session = running
        .take_terminal()
        .map(|master| tty::attach(master, config.interactive))
        .transpose()?;

    state.status = Status::Running;
    state.pid = Some(running.pid());
    state.ip = bridge.as_ref().map(|b| b.address().to_owned());
    state.started = Some(now());
    store.save_state(&config.id, state)?;

    let code = running.wait()?;
    if let Some(session) = session {
        session.finish();
    }
    overlay.unmount()?;
    Ok(code)
}
