use std::collections::BTreeMap;

use rbuild_image::layout::sha256_hex;
use serde_json::{json, Map, Value};

/// Mutable state of one stage while it is built: the OCI image config under
/// construction plus the values needed to expand variables.
pub struct State {
    /// Full OCI image configuration (`architecture`, `config`, `rootfs`, `history`...).
    pub config: Value,
    /// ENV, in declaration order.
    pub env: Vec<(String, String)>,
    /// ARG values visible in this stage (not persisted in the image).
    pub args: BTreeMap<String, String>,
    pub workdir: String,
    pub user: String,
    pub shell: Vec<String>,
    /// Whether this stage set CMD (ENTRYPOINT resets an inherited CMD otherwise).
    pub cmd_set: bool,
}

impl State {
    pub fn from_config(mut config: Value) -> Self {
        if !config.is_object() {
            config = json!({});
        }
        if !config["config"].is_object() {
            config["config"] = json!({});
        }
        if !config["rootfs"]["diff_ids"].is_array() {
            config["rootfs"] = json!({ "type": "layers", "diff_ids": [] });
        }
        if !config["history"].is_array() {
            config["history"] = json!([]);
        }

        let env: Vec<(String, String)> = config["config"]["Env"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .filter_map(|s| s.split_once('='))
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect()
            })
            .unwrap_or_default();
        let workdir = config["config"]["WorkingDir"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_owned();
        let user = config["config"]["User"].as_str().unwrap_or("").to_owned();
        let shell = config["config"]["Shell"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["/bin/sh".to_owned(), "-c".to_owned()]);

        Self {
            config,
            env,
            args: BTreeMap::new(),
            workdir,
            user,
            shell,
            cmd_set: false,
        }
    }

    /// Cache key of the filesystem this state starts from: the layer contents
    /// (diff_ids), not the metadata, so config-only changes keep the cache valid.
    pub fn base_chain(&self) -> String {
        let ids: Vec<&str> = self.config["rootfs"]["diff_ids"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        sha256_hex(format!("base:{}", ids.join(",")).as_bytes())
    }

    pub fn env_get(&self, name: &str) -> Option<String> {
        self.env
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    }

    /// Variable lookup for expansion: ENV wins over ARG.
    pub fn lookup(&self, name: &str) -> Option<String> {
        self.env_get(name).or_else(|| self.args.get(name).cloned())
    }

    pub fn set_env(&mut self, key: &str, value: &str) {
        match self.env.iter_mut().find(|(k, _)| k == key) {
            Some(entry) => entry.1 = value.to_owned(),
            None => self.env.push((key.to_owned(), value.to_owned())),
        }
        let list: Vec<String> = self.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        self.cfg_set("Env", json!(list));
    }

    /// The `config` object (Env, Cmd, WorkingDir, ...).
    pub fn cfg(&mut self) -> &mut Map<String, Value> {
        self.config["config"]
            .as_object_mut()
            .expect("config.config is normalized to an object")
    }

    pub fn cfg_set(&mut self, key: &str, value: Value) {
        self.cfg().insert(key.to_owned(), value);
    }

    pub fn cfg_remove(&mut self, key: &str) {
        self.cfg().remove(key);
    }

    /// Get or create an object-valued entry (ExposedPorts, Volumes, Labels).
    pub fn cfg_object(&mut self, key: &str) -> &mut Map<String, Value> {
        let entry = self
            .cfg()
            .entry(key.to_owned())
            .or_insert_with(|| json!({}));
        if !entry.is_object() {
            *entry = json!({});
        }
        entry
            .as_object_mut()
            .expect("entry was just made an object")
    }

    pub fn push_onbuild(&mut self, trigger: &str) {
        let entry = self.cfg().entry("OnBuild").or_insert_with(|| json!([]));
        if let Some(list) = entry.as_array_mut() {
            list.push(json!(trigger));
        }
    }

    /// Remove and return the ONBUILD triggers inherited from the base image.
    pub fn take_onbuild(&mut self) -> Vec<String> {
        match self.cfg().remove("OnBuild") {
            Some(Value::Array(list)) => list
                .into_iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// History entry for an instruction that produced no filesystem change.
    pub fn push_history(&mut self, created_by: &str, empty_layer: bool) {
        let mut entry = json!({ "created_by": created_by });
        if empty_layer {
            entry["empty_layer"] = json!(true);
        }
        self.config["history"]
            .as_array_mut()
            .expect("history is normalized to an array")
            .push(entry);
    }

    /// Record a new filesystem layer (diff_id + history entry).
    pub fn add_layer(&mut self, diff_id: &str, created_by: &str) {
        self.config["rootfs"]["diff_ids"]
            .as_array_mut()
            .expect("diff_ids is normalized to an array")
            .push(json!(diff_id));
        self.push_history(created_by, false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_a_minimal_config() {
        let mut s = State::from_config(json!({ "config": null }));
        assert_eq!(s.workdir, "/");
        assert_eq!(s.shell, vec!["/bin/sh", "-c"]);
        assert!(s.config["rootfs"]["diff_ids"].is_array());
        assert!(s.config["history"].is_array());
        s.cfg_set("User", json!("app"));
        assert_eq!(s.config["config"]["User"], "app");
    }

    #[test]
    fn reads_inherited_values() {
        let s = State::from_config(json!({
            "config": { "Env": ["A=1", "B=x=y"], "WorkingDir": "/srv", "User": "u", "Shell": ["/bin/bash", "-c"] },
        }));
        assert_eq!(s.env_get("A").as_deref(), Some("1"));
        assert_eq!(s.env_get("B").as_deref(), Some("x=y"));
        assert_eq!((s.workdir.as_str(), s.user.as_str()), ("/srv", "u"));
        assert_eq!(s.shell, vec!["/bin/bash", "-c"]);
    }

    #[test]
    fn env_overrides_and_beats_args() {
        let mut s = State::from_config(json!({}));
        s.args.insert("V".into(), "arg".into());
        assert_eq!(s.lookup("V").as_deref(), Some("arg"));
        s.set_env("V", "env");
        s.set_env("V", "env2");
        assert_eq!(s.lookup("V").as_deref(), Some("env2"));
        assert_eq!(s.config["config"]["Env"], json!(["V=env2"]));
    }

    #[test]
    fn layers_and_history() {
        let mut s = State::from_config(json!({}));
        s.add_layer("sha256:aa", "RUN x");
        s.push_history("ENV A=1", true);
        assert_eq!(s.config["rootfs"]["diff_ids"], json!(["sha256:aa"]));
        assert_eq!(s.config["history"][0], json!({ "created_by": "RUN x" }));
        assert_eq!(
            s.config["history"][1],
            json!({ "created_by": "ENV A=1", "empty_layer": true })
        );
    }

    #[test]
    fn base_chain_depends_on_layers_only() {
        let a = State::from_config(
            json!({ "rootfs": { "diff_ids": ["sha256:1"] }, "config": { "Env": ["A=1"] } }),
        );
        let b = State::from_config(
            json!({ "rootfs": { "diff_ids": ["sha256:1"] }, "config": { "Env": ["A=2"] } }),
        );
        let c = State::from_config(json!({ "rootfs": { "diff_ids": ["sha256:1", "sha256:2"] } }));
        assert_eq!(a.base_chain(), b.base_chain());
        assert_ne!(a.base_chain(), c.base_chain());
    }

    #[test]
    fn onbuild_round_trip() {
        let mut s = State::from_config(json!({}));
        s.push_onbuild("RUN make");
        s.push_onbuild("ENV A=1");
        assert_eq!(s.take_onbuild(), vec!["RUN make", "ENV A=1"]);
        assert!(s.take_onbuild().is_empty());
    }
}
