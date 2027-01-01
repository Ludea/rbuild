//! `inspect`: containers and images in the shape of Docker's JSON.

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};

use crate::state::{Container, Status, Store, Volume};

/// Docker's timestamps; its zero value for "never".
fn rfc3339(seconds: Option<u64>) -> String {
    let Some(seconds) = seconds else {
        return "0001-01-01T00:00:00Z".to_owned();
    };
    let (days, time) = (seconds / 86_400, seconds % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        time / 3600,
        time % 3600 / 60,
        time % 60
    )
}

fn mount(volume: &Volume) -> Value {
    json!({
        "Type": if volume.name.is_some() { "volume" } else { "bind" },
        "Name": volume.name,
        "Source": volume.source,
        "Destination": volume.target,
        "RW": !volume.readonly,
    })
}

fn container_json(container: &Container) -> Value {
    let (config, state) = (&container.config, &container.state);
    let mut ports = Map::new();
    for port in &state.ports {
        let key = format!("{}/{}", port.container_port, port.protocol.name());
        let binding = json!({
            "HostIp": port.host_ip.to_string(),
            "HostPort": port.host_port.to_string(),
        });
        if let Some(bindings) = ports.entry(key).or_insert_with(|| json!([])).as_array_mut() {
            bindings.push(binding);
        }
    }
    let running = matches!(state.status, Status::Running);
    json!({
        "Id": config.id,
        "Name": format!("/{}", config.name),
        "Created": rfc3339(Some(config.created)),
        "Path": config.args.first(),
        "Args": config.args.get(1..).unwrap_or_default(),
        "Image": format!("sha256:{}", config.image_id),
        "State": {
            "Status": format!("{:?}", state.status).to_lowercase(),
            "Running": running,
            "Pid": state.pid.unwrap_or(0),
            "ExitCode": state.exit_code.unwrap_or(0),
            "Error": state.error.as_deref().unwrap_or(""),
            "StartedAt": rfc3339(state.started),
            "FinishedAt": rfc3339(state.finished),
        },
        "Config": {
            "Hostname": config.hostname.as_deref().unwrap_or(&config.id),
            "Image": config.image,
            "Env": config.env,
            "User": config.user,
            "WorkingDir": config.cwd,
            "Tty": config.tty,
            "OpenStdin": config.interactive,
        },
        "HostConfig": {
            "AutoRemove": config.auto_remove,
            "Privileged": config.privileged,
            "CapAdd": config.cap_add,
            "CapDrop": config.cap_drop,
            "NetworkMode": config
                .network_name
                .clone()
                .unwrap_or_else(|| format!("{:?}", config.network).to_lowercase()),
            "Memory": config.limits.memory.unwrap_or(0),
            "MemorySwap": config.limits.memory_swap.unwrap_or(0),
            "MemoryReservation": config.limits.memory_reservation.unwrap_or(0),
            "NanoCpus": config.limits.cpu_quota.unwrap_or(0).saturating_mul(10_000),
            "CpuShares": config.limits.cpu_shares.unwrap_or(0),
            "CpusetCpus": config.limits.cpuset_cpus.as_deref().unwrap_or(""),
            "PidsLimit": config.limits.pids,
        },
        "Mounts": config.volumes.iter().map(mount).collect::<Vec<_>>(),
        "NetworkSettings": {
            "IPAddress": state.ip.as_deref().unwrap_or(""),
            "Ports": ports,
        },
    })
}

impl Store {
    /// The container, else the image, called `reference`.
    pub fn inspect(&self, reference: &str) -> Result<Value> {
        let container = self.find(reference);
        if let Ok(container) = &container {
            return Ok(container_json(container));
        }
        let Some(id) = self.resolve_image(reference)? else {
            bail!("no such object: {reference}");
        };
        let config = self.image_config(&id)?;
        let image = self
            .images()?
            .into_iter()
            .find(|i| i.id == id)
            .context("the image was removed")?;
        Ok(json!({
            "Id": format!("sha256:{id}"),
            "RepoTags": image.tags,
            "Created": config["created"],
            "Size": image.size,
            "Os": config["os"],
            "Architecture": config["architecture"],
            "Config": config["config"],
            "RootFS": {
                "Type": config["rootfs"]["type"],
                "Layers": config["rootfs"]["diff_ids"],
            },
        }))
    }
}

/// The `{{.Field}}` and `{{json .Field}}` subset of Docker's templates.
fn apply(template: &str, value: &Value) -> Result<String> {
    let mut output = String::new();
    let mut rest = template;
    while let Some((text, tail)) = rest.split_once("{{") {
        output.push_str(text);
        let (action, tail) = tail.split_once("}}").context("unclosed {{ in --format")?;
        let action = action.trim();
        let (as_json, path) = match action.strip_prefix("json ") {
            Some(path) => (true, path.trim()),
            None => (false, action),
        };
        let Some(path) = path.strip_prefix('.') else {
            bail!("unsupported template action {action:?}");
        };
        let mut current = value;
        for key in path.split('.').filter(|k| !k.is_empty()) {
            current = current
                .get(key)
                .with_context(|| format!("no field {key:?} in {action:?}"))?;
        }
        match current {
            Value::String(s) if !as_json => output.push_str(s),
            other => output.push_str(&other.to_string()),
        }
        rest = tail;
    }
    output.push_str(rest);
    Ok(output)
}

/// What `inspect` prints: a JSON array, or one line per object with `format`.
pub fn render_inspect(objects: &[Value], format: Option<&str>) -> Result<String> {
    match format {
        Some(template) => Ok(objects
            .iter()
            .map(|o| apply(template, o))
            .collect::<Result<Vec<_>>>()?
            .join("\n")),
        None => Ok(serde_json::to_string_pretty(objects)?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        assert_eq!(rfc3339(Some(0)), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(Some(951_782_400)), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn templates() {
        let value = json!({ "State": { "Status": "running", "Pid": 7 } });
        let out = apply("{{.State.Status}} {{ .State.Pid }}", &value).unwrap();
        assert_eq!(out, "running 7");
        assert_eq!(
            apply("{{json .State.Status}}", &value).unwrap(),
            "\"running\""
        );
        assert!(apply("{{.Nope}}", &value).is_err());
        assert!(apply("{{range .}}", &value).is_err());
    }
}
