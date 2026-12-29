//! `-m`, `--cpus` and friends, with Docker's defaults and checks.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Docker refuses smaller memory limits.
const MIN_MEMORY: i64 = 6 * 1024 * 1024;
const CPU_PERIOD: u64 = 100_000;

/// The limits as typed on the command line.
#[derive(Debug, Default)]
pub struct LimitOptions {
    pub memory: Option<String>,
    /// Memory plus swap; `-1` for unlimited swap.
    pub memory_swap: Option<String>,
    pub memory_reservation: Option<String>,
    pub cpus: Option<f64>,
    pub cpu_shares: Option<u64>,
    pub cpuset_cpus: Option<String>,
    /// 0 or -1 for unlimited.
    pub pids_limit: Option<i64>,
}

/// The cgroup limits of a container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub memory: Option<i64>,
    pub memory_swap: Option<i64>,
    pub memory_reservation: Option<i64>,
    /// Microseconds of CPU time per 100 ms period.
    pub cpu_quota: Option<i64>,
    pub cpu_shares: Option<u64>,
    pub cpuset_cpus: Option<String>,
    pub pids: Option<i64>,
}

/// `NUMBER[b|k|m|g]`, in binary units.
fn parse_memory(text: &str) -> Result<i64> {
    let lower = text.to_ascii_lowercase();
    let number = lower.strip_suffix('b').unwrap_or(&lower);
    let (number, unit) = match number.chars().last() {
        Some('k') => (&number[..number.len() - 1], 1_i64 << 10),
        Some('m') => (&number[..number.len() - 1], 1_i64 << 20),
        Some('g') => (&number[..number.len() - 1], 1_i64 << 30),
        _ => (number, 1),
    };
    number
        .parse::<i64>()
        .ok()
        .filter(|n| *n >= 0)
        .and_then(|n| n.checked_mul(unit))
        .with_context(|| format!("invalid memory size {text:?}"))
}

impl LimitOptions {
    pub(crate) fn resolve(&self) -> Result<Limits> {
        let size = |text: &Option<String>| text.as_deref().map(parse_memory).transpose();
        let memory = size(&self.memory)?.filter(|m| *m != 0);
        if memory.is_some_and(|m| m < MIN_MEMORY) {
            bail!("the minimum memory limit is 6m");
        }
        let memory_swap = match self.memory_swap.as_deref() {
            Some("-1") => Some(-1),
            _ => size(&self.memory_swap)?.filter(|s| *s != 0),
        };
        let memory_swap = match (memory, memory_swap) {
            (None, Some(_)) => bail!("--memory-swap needs --memory"),
            (None, None) => None,
            // Like Docker: as much swap as memory.
            (Some(memory), None) => Some(memory.saturating_mul(2)),
            (Some(memory), Some(swap)) => {
                if swap != -1 && swap < memory {
                    bail!("--memory-swap must not be smaller than --memory");
                }
                Some(swap)
            }
        };
        let memory_reservation = size(&self.memory_reservation)?.filter(|r| *r != 0);
        if matches!((memory, memory_reservation), (Some(m), Some(r)) if r > m) {
            bail!("--memory-reservation must not be larger than --memory");
        }

        let cpu_quota = match self.cpus.filter(|c| *c != 0.0) {
            Some(cpus) => {
                let available = std::thread::available_parallelism()?.get();
                if !(0.01..=available as f64).contains(&cpus) {
                    bail!("--cpus must be between 0.01 and {available}");
                }
                Some((cpus * CPU_PERIOD as f64).round() as i64)
            }
            None => None,
        };

        Ok(Limits {
            memory,
            memory_swap,
            memory_reservation,
            cpu_quota,
            cpu_shares: self.cpu_shares.filter(|s| *s != 0),
            cpuset_cpus: self.cpuset_cpus.clone().filter(|s| !s.is_empty()),
            pids: self.pids_limit.filter(|p| *p > 0),
        })
    }
}

fn insert<T: Serialize>(map: &mut Map<String, Value>, key: &str, value: &Option<T>) {
    if let Some(value) = value {
        map.insert(key.to_owned(), json!(value));
    }
}

impl Limits {
    /// The `linux.resources` entries of the OCI runtime spec.
    pub(crate) fn resources(&self) -> Value {
        let mut memory = Map::new();
        insert(&mut memory, "limit", &self.memory);
        insert(&mut memory, "swap", &self.memory_swap);
        insert(&mut memory, "reservation", &self.memory_reservation);
        let mut cpu = Map::new();
        insert(&mut cpu, "quota", &self.cpu_quota);
        insert(&mut cpu, "period", &self.cpu_quota.map(|_| CPU_PERIOD));
        insert(&mut cpu, "shares", &self.cpu_shares);
        insert(&mut cpu, "cpus", &self.cpuset_cpus);
        let mut pids = Map::new();
        insert(&mut pids, "limit", &self.pids);

        let groups = [("memory", memory), ("cpu", cpu), ("pids", pids)];
        let resources: Map<String, Value> = groups
            .into_iter()
            .filter(|(_, group)| !group.is_empty())
            .map(|(name, group)| (name.to_owned(), Value::Object(group)))
            .collect();
        Value::Object(resources)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_defaults_and_checks() {
        let limits = LimitOptions {
            memory: Some("512m".into()),
            cpus: Some(0.5),
            ..LimitOptions::default()
        }
        .resolve()
        .unwrap();
        assert_eq!(limits.memory, Some(512 << 20));
        assert_eq!(limits.memory_swap, Some(1 << 30));
        assert_eq!(limits.cpu_quota, Some(50_000));
        assert_eq!(limits.resources()["cpu"]["period"], 100_000);
        assert!(limits.resources()["pids"].is_null());

        let invalid = [
            (Some("1m"), None),
            (None, Some("1g")),
            (Some("1g"), Some("9m")),
        ];
        for (memory, swap) in invalid {
            let options = LimitOptions {
                memory: memory.map(String::from),
                memory_swap: swap.map(String::from),
                ..LimitOptions::default()
            };
            assert!(options.resolve().is_err());
        }
    }
}
