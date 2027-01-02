//! End-to-end tests: run the real `rbuild` binary and inspect the OCI layout it
//! writes.
//!
//! The tests without `#[ignore]` need neither root nor network (`FROM scratch`
//! with COPY/ADD/WORKDIR...). `privileged_run_steps` needs root (overlayfs +
//! libcontainer) and network access to a registry; run it with
//! `sudo -E cargo test -p rbuild-cli --test e2e -- --ignored --nocapture`.

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
};

use flate2::read::GzDecoder;
use serde_json::Value;

/// A scratch directory, wiped on creation.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rbuild-e2e-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(path: &Path, content: impl AsRef<[u8]>) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn rbuild(context: &Path, root: &Path, out: &str, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rbuild"))
        .arg(context)
        .arg("--file")
        .arg(context.join("Dockerfile"))
        .arg("--out")
        .arg(root.join(out))
        .arg("--work")
        .arg(root.join("work"))
        .arg("--cache-dir")
        .arg(root.join("cache"))
        .arg("--quiet")
        .args(extra)
        .output()
        .unwrap()
}

fn expect_success(output: &Output) {
    assert!(
        output.status.success(),
        "rbuild failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn blob(out: &Path, digest: &str) -> PathBuf {
    out.join("blobs/sha256")
        .join(digest.strip_prefix("sha256:").unwrap())
}

struct Image {
    manifest: Value,
    config: Value,
    /// (blob path, gzip-compressed) in layer order.
    layers: Vec<(PathBuf, bool)>,
}

fn load(out: &Path) -> Image {
    let index = read_json(&out.join("index.json"));
    let manifest = read_json(&blob(
        out,
        index["manifests"][0]["digest"].as_str().unwrap(),
    ));
    let config = read_json(&blob(out, manifest["config"]["digest"].as_str().unwrap()));
    let layers = manifest["layers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| {
            (
                blob(out, l["digest"].as_str().unwrap()),
                l["mediaType"].as_str().unwrap().ends_with("gzip"),
            )
        })
        .collect();
    Image {
        manifest,
        config,
        layers,
    }
}

/// Unpack all layers in order (whiteouts are not applied: the tests below do not delete).
/// Owners are restored when running as root, which `tar` does not do by default.
fn extract(image: &Image, dest: &Path) {
    let is_root = fs::metadata("/proc/self").unwrap().uid() == 0;
    for (path, gzip) in &image.layers {
        let file = fs::File::open(path).unwrap();
        if *gzip {
            let mut tar = tar::Archive::new(GzDecoder::new(file));
            tar.set_preserve_permissions(true);
            tar.set_preserve_ownerships(is_root);
            tar.unpack(dest).unwrap();
        } else {
            let mut tar = tar::Archive::new(file);
            tar.set_preserve_permissions(true);
            tar.set_preserve_ownerships(is_root);
            tar.unpack(dest).unwrap();
        }
    }
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn layer_digests(image: &Image) -> Vec<String> {
    image.manifest["layers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["digest"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn scratch_image_with_copy_workdir_and_config() {
    let root = scratch("copy");
    let ctx = root.join("ctx");
    write(&ctx.join("hello.txt"), "hi\n");
    write(&ctx.join("app/main.sh"), "#!/bin/sh\necho main\n");
    write(&ctx.join("app/secret"), "do not ship");
    write(&ctx.join(".dockerignore"), "app/secret\n");
    write(
        &ctx.join("Dockerfile"),
        r#"FROM scratch
ARG VERSION=1.0
ENV APP_VERSION=$VERSION
LABEL org.example.version=$VERSION
WORKDIR /srv/app
COPY hello.txt ./
COPY --chmod=755 app/ /opt/app/
COPY <<EOF /etc/motd
welcome to ${APP_VERSION}
EOF
EXPOSE 8080
USER 1000
CMD ["/opt/app/main.sh"]
"#,
    );

    expect_success(&rbuild(&ctx, &root, "out", &[]));
    let image = load(&root.join("out"));

    // WORKDIR + three COPY instructions.
    assert_eq!(image.layers.len(), 4);
    assert_eq!(
        image.config["rootfs"]["diff_ids"].as_array().unwrap().len(),
        4
    );
    assert!(image.config["created"].is_string());
    assert!(image.config["history"].as_array().unwrap().len() >= 9);

    let cfg = &image.config["config"];
    assert_eq!(cfg["WorkingDir"], "/srv/app");
    assert_eq!(cfg["User"], "1000");
    assert_eq!(cfg["Cmd"], serde_json::json!(["/opt/app/main.sh"]));
    assert!(cfg["ExposedPorts"]["8080/tcp"].is_object());
    assert_eq!(cfg["Labels"]["org.example.version"], "1.0");
    assert!(cfg["Env"]
        .as_array()
        .unwrap()
        .contains(&Value::from("APP_VERSION=1.0")));

    let rootfs = root.join("rootfs");
    extract(&image, &rootfs);
    assert_eq!(
        fs::read_to_string(rootfs.join("srv/app/hello.txt")).unwrap(),
        "hi\n"
    );
    assert_eq!(mode(&rootfs.join("opt/app/main.sh")), 0o755);
    assert!(
        !rootfs.join("opt/app/secret").exists(),
        ".dockerignore was ignored"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("etc/motd")).unwrap(),
        "welcome to 1.0\n"
    );

    // --build-arg overrides the ARG default, in the config and in the heredoc.
    expect_success(&rbuild(
        &ctx,
        &root,
        "out2",
        &["--build-arg", "VERSION=2.0"],
    ));
    let image = load(&root.join("out2"));
    assert_eq!(
        image.config["config"]["Labels"]["org.example.version"],
        "2.0"
    );
    let rootfs = root.join("rootfs2");
    extract(&image, &rootfs);
    assert_eq!(
        fs::read_to_string(rootfs.join("etc/motd")).unwrap(),
        "welcome to 2.0\n"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn multi_stage_copy_from() {
    let root = scratch("stages");
    let ctx = root.join("ctx");
    write(&ctx.join("hello.txt"), "from the first stage\n");
    write(
        &ctx.join("Dockerfile"),
        "FROM scratch AS first\nCOPY hello.txt /from-first.txt\n\
         FROM scratch AS unused\nCOPY hello.txt /unused.txt\n\
         FROM scratch\nCOPY --from=first /from-first.txt /final.txt\n",
    );

    expect_success(&rbuild(&ctx, &root, "out", &[]));
    let image = load(&root.join("out"));
    assert_eq!(
        image.layers.len(),
        1,
        "only the last stage's layers are in the image"
    );

    let rootfs = root.join("rootfs");
    extract(&image, &rootfs);
    assert_eq!(
        fs::read_to_string(rootfs.join("final.txt")).unwrap(),
        "from the first stage\n"
    );
    assert!(!rootfs.join("from-first.txt").exists());
    assert!(!rootfs.join("unused.txt").exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn add_extracts_archives_and_chmod_is_symbolic() {
    let root = scratch("add");
    let ctx = root.join("ctx");
    write(&ctx.join("tool.sh"), "echo tool\n");

    let mut archive = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(5);
    header.set_mode(0o644);
    // `new_gnu` leaves these fields blank, which is not a valid number for `tar`.
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    archive
        .append_data(&mut header, "pkg/data.txt", &b"inner"[..])
        .unwrap();
    write(&ctx.join("pkg.tar"), archive.into_inner().unwrap());

    write(
        &ctx.join("Dockerfile"),
        "FROM scratch\nADD pkg.tar /opt/\nCOPY --chmod=u+x tool.sh /bin/tool\n",
    );

    expect_success(&rbuild(&ctx, &root, "out", &[]));
    let rootfs = root.join("rootfs");
    extract(&load(&root.join("out")), &rootfs);
    assert_eq!(
        fs::read_to_string(rootfs.join("opt/pkg/data.txt")).unwrap(),
        "inner"
    );
    assert_eq!(mode(&rootfs.join("bin/tool")) & 0o100, 0o100);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn errors_are_reported() {
    let root = scratch("errors");
    let ctx = root.join("ctx");
    write(&ctx.join("Dockerfile"), "FROM scratch\nCOPY nothere /x\n");

    let output = rbuild(&ctx, &root, "out", &[]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("source not found"),
        "unexpected error: {stderr}"
    );
    assert!(
        stderr.contains("COPY nothere /x"),
        "the failing instruction is not named: {stderr}"
    );

    write(&ctx.join("Dockerfile"), "FROM scratch\nFROBNICATE now\n");
    let output = rbuild(&ctx, &root, "out", &[]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown instruction"));

    let _ = fs::remove_dir_all(&root);
}

/// Push to a registry and build on top of the pushed image. Needs a registry:
/// `RBUILD_TEST_REGISTRY=localhost:5000` (e.g. `docker run -p 5000:5000 registry:2`).
#[test]
#[ignore = "needs a registry (RBUILD_TEST_REGISTRY)"]
fn push_then_pull_round_trip() {
    // Asked for explicitly (`--ignored`): a missing prerequisite is a failure, not a pass.
    let registry = std::env::var("RBUILD_TEST_REGISTRY")
        .expect("RBUILD_TEST_REGISTRY must name a registry, e.g. localhost:5000");
    let root = scratch("push");
    let ctx = root.join("ctx");
    write(&ctx.join("hello.txt"), "pushed content\n");
    write(
        &ctx.join("Dockerfile"),
        "FROM scratch\nCOPY hello.txt /hello.txt\nLABEL pushed=yes\n",
    );
    expect_success(&rbuild(&ctx, &root, "out", &[]));

    let reference = format!("{registry}/e2e/app:1");
    let output = Command::new(env!("CARGO_BIN_EXE_rbuild"))
        .arg("push")
        .arg(root.join("out"))
        .arg(&reference)
        .output()
        .unwrap();
    expect_success(&output);

    // The pushed image is a valid base for another build.
    write(
        &ctx.join("Dockerfile"),
        format!("FROM {reference}\nCOPY hello.txt /second.txt\n"),
    );
    expect_success(&rbuild(&ctx, &root, "out2", &[]));
    let image = load(&root.join("out2"));
    assert_eq!(image.layers.len(), 2);
    assert_eq!(image.config["config"]["Labels"]["pushed"], "yes");
    let rootfs = root.join("rootfs");
    extract(&image, &rootfs);
    assert_eq!(
        fs::read_to_string(rootfs.join("hello.txt")).unwrap(),
        "pushed content\n"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("second.txt")).unwrap(),
        "pushed content\n"
    );

    // Pushing a missing layout is an error, not a crash.
    let output = Command::new(env!("CARGO_BIN_EXE_rbuild"))
        .arg("push")
        .arg(root.join("nothing"))
        .arg(&reference)
        .output()
        .unwrap();
    assert!(!output.status.success());

    let _ = fs::remove_dir_all(&root);
}

/// ADD from a git repository: needs network access.
#[test]
#[ignore = "needs network access"]
fn git_add_clones_a_repository() {
    let root = scratch("git");
    let ctx = root.join("ctx");
    write(
        &ctx.join("Dockerfile"),
        "FROM scratch\nADD https://github.com/octocat/Hello-World.git#master /src/\n",
    );
    expect_success(&rbuild(&ctx, &root, "out", &[]));
    let rootfs = root.join("rootfs");
    extract(&load(&root.join("out")), &rootfs);
    assert!(rootfs.join("src/README").is_file());
    assert!(!rootfs.join("src/.git").exists());

    write(
        &ctx.join("Dockerfile"),
        "FROM scratch\nADD --keep-git-dir https://github.com/octocat/Hello-World.git#master /src/\n",
    );
    expect_success(&rbuild(&ctx, &root, "out2", &[]));
    let rootfs = root.join("rootfs2");
    extract(&load(&root.join("out2")), &rootfs);
    assert!(rootfs.join("src/.git").is_dir());

    let _ = fs::remove_dir_all(&root);
}

/// Real containers: needs root and a registry. Run with `--ignored` under sudo.
#[test]
#[ignore = "needs root, overlayfs, cgroups and network access"]
fn privileged_run_steps() {
    let uid = Command::new("id").arg("-u").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&uid.stdout).trim(),
        "0",
        "this test needs root: run it with sudo"
    );

    let root = scratch("run");
    let ctx = root.join("ctx");
    write(&ctx.join("hello.txt"), "from the context\n");
    write(&root.join("token"), "s3cret");
    write(
        &ctx.join("Dockerfile"),
        r#"FROM mirror.gcr.io/library/alpine:3.20
RUN echo built > /marker
ENV GREETING=hello
RUN echo $GREETING > /greeting
RUN --mount=type=tmpfs,target=/scratch --network=none echo x > /scratch/f && echo ok > /ok
RUN --mount=type=bind,source=hello.txt,target=/mnt/hello.txt cp /mnt/hello.txt /copied.txt
RUN ip -4 addr show eth0 | grep -q "inet 10.88." && echo bridge > /net-mode
RUN wget -q -T 20 -O /dev/null http://example.com && echo online > /online
RUN --network=none if ip link show eth0 >/dev/null 2>&1; then exit 1; fi; echo isolated > /isolated
RUN --network=host ! ip -4 addr show eth0 2>/dev/null | grep -q "inet 10.88." && echo host > /host-net
RUN --mount=type=secret,id=tok cat /run/secrets/tok > /secret-copy
RUN <<EOF
set -e
echo one > /heredoc-1
echo two > /heredoc-2
EOF
"#,
    );
    let secret = format!("id=tok,src={}", root.join("token").display());

    let output = rbuild(&ctx, &root, "out", &["--secret", &secret]);
    expect_success(&output);
    let image = load(&root.join("out"));

    // Base layer(s) plus one layer per RUN.
    assert!(image.layers.len() >= 11, "layers: {}", image.layers.len());

    let rootfs = root.join("rootfs");
    extract(&image, &rootfs);
    assert_eq!(
        fs::read_to_string(rootfs.join("marker")).unwrap(),
        "built\n"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("greeting")).unwrap(),
        "hello\n"
    );
    assert_eq!(fs::read_to_string(rootfs.join("ok")).unwrap(), "ok\n");
    assert_eq!(
        fs::read_to_string(rootfs.join("copied.txt")).unwrap(),
        "from the context\n"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("secret-copy")).unwrap(),
        "s3cret"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("heredoc-1")).unwrap(),
        "one\n"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("heredoc-2")).unwrap(),
        "two\n"
    );
    assert!(
        !rootfs.join("scratch/f").exists(),
        "tmpfs content leaked into a layer"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("net-mode")).unwrap(),
        "bridge\n"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("online")).unwrap(),
        "online\n"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("isolated")).unwrap(),
        "isolated\n"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("host-net")).unwrap(),
        "host\n"
    );

    // A second build with the same cache directory reuses every RUN layer.
    let first = layer_digests(&image);
    let output = rbuild(&ctx, &root, "out2", &["--secret", &secret]);
    expect_success(&output);
    assert_eq!(
        first,
        layer_digests(&load(&root.join("out2"))),
        "RUN layers were not cached"
    );

    // Changing the command invalidates its layer and the ones after it.
    let dockerfile = fs::read_to_string(ctx.join("Dockerfile")).unwrap();
    write(
        &ctx.join("Dockerfile"),
        dockerfile.replace("echo built", "echo rebuilt"),
    );
    expect_success(&rbuild(&ctx, &root, "out3", &["--secret", &secret]));
    let third = layer_digests(&load(&root.join("out3")));
    assert_eq!(first[0], third[0]);
    assert_ne!(first[1], third[1]);
    assert_ne!(first.last(), third.last());

    let _ = fs::remove_dir_all(&root);
}

/// Run `rbuild` with arbitrary arguments.
fn rbuild_raw(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rbuild"))
        .args(args)
        .output()
        .unwrap()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn metadata_instructions_end_up_in_the_config() {
    let root = scratch("metadata");
    let ctx = root.join("ctx");
    write(
        &ctx.join("Dockerfile"),
        r##"FROM scratch
SHELL ["/bin/bash", "-c"]
MAINTAINER Test Author
ENV A=1
ONBUILD RUN echo trigger
ONBUILD COPY x /y
STOPSIGNAL SIGINT
VOLUME ["/data", "/logs"]
EXPOSE 80/udp 443
HEALTHCHECK --interval=30s --timeout=5s --start-period=1m --retries=3 CMD curl -f http://localhost/
ENTRYPOINT ["/bin/app"]
CMD ["--help"]
"##,
    );

    expect_success(&rbuild(&ctx, &root, "out", &[]));
    let image = load(&root.join("out"));
    assert_eq!(image.layers.len(), 0);
    assert_eq!(image.config["author"], "Test Author");

    let cfg = &image.config["config"];
    assert_eq!(cfg["Shell"], serde_json::json!(["/bin/bash", "-c"]));
    assert_eq!(
        cfg["OnBuild"],
        serde_json::json!(["RUN echo trigger", "COPY x /y"])
    );
    assert_eq!(cfg["StopSignal"], "SIGINT");
    assert!(cfg["Volumes"]["/data"].is_object() && cfg["Volumes"]["/logs"].is_object());
    assert!(cfg["ExposedPorts"]["80/udp"].is_object());
    assert!(cfg["ExposedPorts"]["443/tcp"].is_object());
    assert_eq!(cfg["Entrypoint"], serde_json::json!(["/bin/app"]));
    assert_eq!(cfg["Cmd"], serde_json::json!(["--help"]));

    let health = &cfg["Healthcheck"];
    assert_eq!(
        health["Test"],
        serde_json::json!(["CMD-SHELL", "curl -f http://localhost/"])
    );
    assert_eq!(health["Interval"], 30_000_000_000u64);
    assert_eq!(health["Timeout"], 5_000_000_000u64);
    assert_eq!(health["StartPeriod"], 60_000_000_000u64);
    assert_eq!(health["Retries"], 3);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn entrypoint_resets_an_inherited_cmd() {
    let root = scratch("entrypoint");
    let ctx = root.join("ctx");
    write(
        &ctx.join("Dockerfile"),
        "FROM scratch AS base\nCMD [\"inherited\"]\nFROM base\nENTRYPOINT [\"/e\"]\n",
    );
    expect_success(&rbuild(&ctx, &root, "out", &[]));
    let cfg = load(&root.join("out")).config["config"].clone();
    assert_eq!(cfg["Entrypoint"], serde_json::json!(["/e"]));
    assert!(
        cfg["Cmd"].is_null(),
        "ENTRYPOINT should reset the inherited CMD: {cfg}"
    );

    // A CMD set in the same stage is kept.
    write(
        &ctx.join("Dockerfile"),
        "FROM scratch AS base\nCMD [\"inherited\"]\nFROM base\nCMD [\"mine\"]\nENTRYPOINT [\"/e\"]\n",
    );
    expect_success(&rbuild(&ctx, &root, "out2", &[]));
    let cfg = load(&root.join("out2")).config["config"].clone();
    assert_eq!(cfg["Cmd"], serde_json::json!(["mine"]));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn platform_arguments_follow_the_target() {
    let root = scratch("platform");
    let ctx = root.join("ctx");
    write(
        &ctx.join("Dockerfile"),
        r##"FROM scratch
ARG TARGETPLATFORM
ARG TARGETARCH
ARG TARGETVARIANT
ARG BUILDPLATFORM
LABEL tp=$TARGETPLATFORM ta=$TARGETARCH tv=$TARGETVARIANT bp=$BUILDPLATFORM
"##,
    );

    expect_success(&rbuild(
        &ctx,
        &root,
        "out",
        &["--platform", "linux/arm64/v8"],
    ));
    let image = load(&root.join("out"));
    assert_eq!(image.config["architecture"], "arm64");
    assert_eq!(image.config["os"], "linux");
    let labels = &image.config["config"]["Labels"];
    assert_eq!(labels["tp"], "linux/arm64/v8");
    assert_eq!(labels["ta"], "arm64");
    assert_eq!(labels["tv"], "v8");
    assert!(labels["bp"].as_str().unwrap().starts_with("linux/"));

    // Without --platform the target is the build platform.
    expect_success(&rbuild(&ctx, &root, "out2", &[]));
    let default_image = load(&root.join("out2"));
    let labels = &default_image.config["config"]["Labels"];
    assert_eq!(labels["tp"], labels["bp"]);

    let output = rbuild(&ctx, &root, "out3", &["--platform", "nonsense"]);
    assert!(!output.status.success());
    assert!(stderr_of(&output).contains("invalid platform"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cache_commands_report_and_prune() {
    let root = scratch("cachecmd");
    let ctx = root.join("ctx");
    write(&ctx.join("hello.txt"), "hi\n");
    write(
        &ctx.join("Dockerfile"),
        "FROM scratch\nWORKDIR /a/b\nCOPY hello.txt /a/b/\n",
    );
    let cache = root.join("cache");
    let cache = cache.to_str().unwrap();

    let cache_cmd = |args: &[&str]| -> String {
        let mut full = vec!["cache"];
        full.extend_from_slice(args);
        full.extend(["--cache-dir", cache]);
        let output = rbuild_raw(&full);
        expect_success(&output);
        String::from_utf8_lossy(&output.stdout).into_owned()
    };

    expect_success(&rbuild(&ctx, &root, "out", &[]));
    let size = cache_cmd(&["size"]);
    assert!(
        size.starts_with("1 entries, "),
        "unexpected size output: {size}"
    );
    assert!(!size.contains(", 0 bytes"));

    assert!(cache_cmd(&["prune", "--older-than", "1d"]).starts_with("removed 0 entries"));
    assert!(cache_cmd(&["prune", "--max-size", "1"]).starts_with("removed 1 entries"));
    assert_eq!(cache_cmd(&["size"]).trim(), "0 entries, 0 bytes");

    expect_success(&rbuild(&ctx, &root, "out2", &[]));
    assert!(cache_cmd(&["size"]).starts_with("1 entries, "));
    assert!(cache_cmd(&["prune", "--all"]).starts_with("removed 1 entries"));
    assert_eq!(cache_cmd(&["size"]).trim(), "0 entries, 0 bytes");

    let bad = rbuild_raw(&[
        "cache",
        "prune",
        "--older-than",
        "soon",
        "--cache-dir",
        cache,
    ]);
    assert!(!bad.status.success());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn invalid_flags_are_rejected() {
    let root = scratch("flags");
    let ctx = root.join("ctx");
    let cases = [
        ("RUN --security=insecure true", "--allow security.insecure"),
        ("RUN --bogus x", "unknown RUN flag"),
        ("RUN --network=weird true", "unknown --network value"),
        (
            "RUN --mount=type=weird,target=/x true",
            "unknown mount type",
        ),
        ("COPY --bogus a b", "unknown COPY flag"),
        ("ADD --from=x a b", "unknown ADD flag"),
        ("COPY --chmod=u+q a b", "invalid --chmod"),
    ];
    for (instruction, expected) in cases {
        write(
            &ctx.join("Dockerfile"),
            format!("FROM scratch\n{instruction}\n"),
        );
        let output = rbuild(&ctx, &root, "out", &[]);
        assert!(!output.status.success(), "{instruction} should fail");
        let stderr = stderr_of(&output);
        assert!(
            stderr.contains(expected),
            "{instruction}: expected {expected:?} in\n{stderr}"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

/// ADD from an http(s) URL, with and without a checksum. Needs network access.
#[test]
#[ignore = "needs network access"]
fn add_downloads_urls_and_checks_the_checksum() {
    let root = scratch("url");
    let ctx = root.join("ctx");
    let url = "https://raw.githubusercontent.com/octocat/Hello-World/master/README";
    write(
        &ctx.join("Dockerfile"),
        format!("FROM scratch\nADD {url} /README\n"),
    );

    expect_success(&rbuild(&ctx, &root, "out", &[]));
    let rootfs = root.join("rootfs");
    extract(&load(&root.join("out")), &rootfs);
    let downloaded = rootfs.join("README");
    assert!(fs::metadata(&downloaded).unwrap().len() > 0);
    assert_eq!(
        mode(&downloaded),
        0o600,
        "downloaded files are 0600 like in Docker"
    );

    let sum = Command::new("sha256sum").arg(&downloaded).output().unwrap();
    let hex = String::from_utf8_lossy(&sum.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();

    write(
        &ctx.join("Dockerfile"),
        format!("FROM scratch\nADD --checksum=sha256:{hex} {url} /README\n"),
    );
    expect_success(&rbuild(&ctx, &root, "out2", &[]));

    write(
        &ctx.join("Dockerfile"),
        format!(
            "FROM scratch\nADD --checksum=sha256:{} {url} /README\n",
            "0".repeat(64)
        ),
    );
    let output = rbuild(&ctx, &root, "out3", &[]);
    assert!(!output.status.success());
    assert!(stderr_of(&output).contains("checksum mismatch"));

    let _ = fs::remove_dir_all(&root);
}

/// Stage chaining, ONBUILD triggers, USER, ARG/ENV, ownership, insecure RUN and
/// shebang heredocs, on a real image. Needs root and network access.
#[test]
#[ignore = "needs root, overlayfs, cgroups and network access"]
fn privileged_stages_users_and_ownership() {
    let uid = Command::new("id").arg("-u").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&uid.stdout).trim(),
        "0",
        "this test needs root: run it with sudo"
    );

    let root = scratch("stages-run");
    let ctx = root.join("ctx");
    write(&ctx.join("hello.txt"), "owned\n");
    write(
        &ctx.join("Dockerfile"),
        r##"FROM mirror.gcr.io/library/alpine:3.20 AS base
ONBUILD RUN echo triggered > /trigger
RUN echo base > /base

FROM base AS child
RUN cat /base > /seen-base
USER nobody
RUN id -u > /tmp/uid && id -g > /tmp/gid
USER root
ARG GREETING=hi
ENV FIXED=1
RUN echo "$GREETING $FIXED" > /vars
RUN --security=insecure grep CapEff /proc/self/status > /caps
RUN <<SCRIPT
#!/bin/sh
echo shebang > /she
SCRIPT
COPY --chown=nobody hello.txt /owned.txt
COPY --chown=1000:2000 hello.txt /owned2.txt
RUN stat -c '%u:%g' /owned2.txt > /seen-owner && stat -c %g /etc/shadow > /shadow-group
"##,
    );

    let args = ["--allow", "security.insecure"];
    expect_success(&rbuild(&ctx, &root, "out", &args));
    let image = load(&root.join("out"));

    // alpine + base RUN, then the trigger and eight more steps in the child.
    assert_eq!(
        image.layers.len(),
        11,
        "unexpected layers: {:?}",
        layer_digests(&image)
    );
    let cfg = &image.config["config"];
    assert!(
        cfg["OnBuild"].is_null(),
        "triggers must be consumed by the child: {cfg}"
    );
    assert_eq!(cfg["User"], "root");
    let env = cfg["Env"].as_array().unwrap();
    assert!(env.contains(&Value::from("FIXED=1")));
    assert!(
        !env.iter()
            .any(|e| e.as_str().unwrap().starts_with("GREETING=")),
        "ARG leaked into ENV"
    );

    let rootfs = root.join("rootfs");
    extract(&image, &rootfs);
    let read = |path: &str| fs::read_to_string(rootfs.join(path)).unwrap();
    assert_eq!(read("base"), "base\n");
    assert_eq!(read("trigger"), "triggered\n");
    assert_eq!(
        read("seen-base"),
        "base\n",
        "the second stage must start from the first one's filesystem"
    );
    assert_eq!(read("tmp/uid"), "65534\n");
    assert_eq!(read("tmp/gid"), "65534\n");
    assert_eq!(read("vars"), "hi 1\n");
    assert!(
        read("caps").contains("000001ffffffffff"),
        "insecure RUN should have every capability: {}",
        read("caps")
    );
    assert_eq!(read("she"), "shebang\n");
    // Owners are visible inside later RUN steps, for COPY layers and for the base image.
    assert_eq!(read("seen-owner"), "1000:2000\n");
    assert_eq!(read("shadow-group"), "42\n");

    let owner = |path: &str| {
        let meta = fs::metadata(rootfs.join(path)).unwrap();
        (meta.uid(), meta.gid())
    };
    assert_eq!(owner("owned.txt"), (65534, 65534));
    assert_eq!(owner("owned2.txt"), (1000, 2000));
    assert_eq!(
        owner("tmp/uid"),
        (65534, 65534),
        "files made by a USER step belong to that user"
    );

    // --build-arg reaches RUN, and the earlier layers come from the cache.
    let mut args = args.to_vec();
    args.extend(["--build-arg", "GREETING=yo"]);
    expect_success(&rbuild(&ctx, &root, "out2", &args));
    let second = load(&root.join("out2"));
    let rootfs2 = root.join("rootfs2");
    extract(&second, &rootfs2);
    assert_eq!(fs::read_to_string(rootfs2.join("vars")).unwrap(), "yo 1\n");
    let (first, again) = (layer_digests(&image), layer_digests(&second));
    assert_eq!(
        first[..5],
        again[..5],
        "layers before the ARG is used must be reused"
    );
    assert_ne!(first[5], again[5]);

    let _ = fs::remove_dir_all(&root);
}

/// `FROM --platform` for another architecture and `COPY --from=<image>`.
/// Needs root (the arm64 root filesystem is unpacked with its ownership) and network.
#[test]
#[ignore = "needs root and network access"]
fn privileged_foreign_platform_and_external_copy() {
    let uid = Command::new("id").arg("-u").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&uid.stdout).trim(),
        "0",
        "this test needs root: run it with sudo"
    );

    let root = scratch("foreign");
    let ctx = root.join("ctx");
    let alpine = "mirror.gcr.io/library/alpine:3.20";
    write(
        &ctx.join("Dockerfile"),
        format!("FROM --platform=linux/arm64 {alpine}\nCOPY --from={alpine} /etc/alpine-release /host-release\n"),
    );

    expect_success(&rbuild(&ctx, &root, "out", &[]));
    let image = load(&root.join("out"));
    assert_eq!(
        image.config["architecture"], "arm64",
        "the base image must be the arm64 one"
    );
    let rootfs = root.join("rootfs");
    extract(&image, &rootfs);
    assert!(fs::read_to_string(rootfs.join("host-release"))
        .unwrap()
        .starts_with("3.20"));
    assert!(rootfs.join("bin/busybox").exists());

    let _ = fs::remove_dir_all(&root);
}

fn wait_for(what: &str, check: impl Fn() -> bool) {
    for _ in 0..100 {
        if check() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("timed out waiting for {what}");
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// run, ps, logs, stop, start, rm on real containers. Needs root and network access.
#[test]
#[ignore = "needs root, overlayfs, cgroups and network access"]
fn privileged_container_lifecycle() {
    let uid = Command::new("id").arg("-u").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&uid.stdout).trim(),
        "0",
        "this test needs root: run it with sudo"
    );

    let root = scratch("lifecycle");
    let ctx = root.join("ctx");
    write(
        &ctx.join("Dockerfile"),
        r##"FROM mirror.gcr.io/library/alpine:3.20
ENV GREETING=hello
WORKDIR /work
CMD ["sh", "-c", "echo $GREETING from $(pwd); ip -4 addr show eth0 | grep -q 'inet 10.88.' && echo on-the-bridge"]
"##,
    );
    expect_success(&rbuild(&ctx, &root, "out", &[]));
    let image = root.join("out").display().to_string();
    let runtime = root.join("runtime").display().to_string();

    // `command --root <runtime> rest...`
    let ctl = |command: &str, rest: &[&str]| -> Output {
        let mut args = vec![command, "--root", runtime.as_str()];
        args.extend_from_slice(rest);
        rbuild_raw(&args)
    };
    let ps_all = || stdout_of(&ctl("ps", &["-a"]));
    let count = || stdout_of(&ctl("ps", &["-a", "-q"])).lines().count();

    // Foreground: the image's CMD, ENV and WORKDIR, on the bridge.
    let output = ctl("run", &[&image]);
    expect_success(&output);
    assert_eq!(stdout_of(&output), "hello from /work\non-the-bridge\n");
    assert_eq!(count(), 1);
    assert!(ps_all().contains("Exited (0)"));

    // -e overrides, --rm leaves nothing behind.
    let output = ctl("run", &["--rm", "-e", "GREETING=salut", &image]);
    expect_success(&output);
    assert!(stdout_of(&output).starts_with("salut from /work\n"));
    assert_eq!(count(), 1);

    // The exit code of the container is ours.
    let output = ctl("run", &["--rm", &image, "sh", "-c", "exit 3"]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr_of(&output));

    // Volumes and no network.
    let data = root.join("data");
    write(&data.join("in"), "from the host\n");
    let volume = format!("{}:/data", data.display());
    let output = ctl(
        "run",
        &["--rm", "--network", "none", "-v", &volume, &image, "sh", "-c",
          "cat /data/in; echo from the container > /data/out; ip link show eth0 2>/dev/null || echo isolated"],
    );
    expect_success(&output);
    assert_eq!(stdout_of(&output), "from the host\nisolated\n");
    assert_eq!(
        fs::read_to_string(data.join("out")).unwrap(),
        "from the container\n"
    );

    // A named volume outlives its containers.
    for script in ["echo kept > /vol/f", "cat /vol/f"] {
        let output = ctl(
            "run",
            &["--rm", "-v", "e2evol:/vol", &image, "sh", "-c", script],
        );
        expect_success(&output);
    }

    // Detached: listed as up, logged, stopped, restarted with its files, removed.
    let output = ctl(
        "run",
        &[
            "-d",
            "--name",
            "sleeper",
            &image,
            "sh",
            "-c",
            "echo run >> /count; wc -l < /count; sleep 300",
        ],
    );
    expect_success(&output);
    assert_eq!(stdout_of(&output).trim().len(), 12, "run -d prints the id");
    let ps = stdout_of(&ctl("ps", &[]));
    assert!(
        ps.contains("sleeper") && ps.contains("Up ") && ps.contains("10.88."),
        "{ps}"
    );
    wait_for("the first log line", || {
        stdout_of(&ctl("logs", &["sleeper"]))
            .split_whitespace()
            .eq(["1"])
    });

    let output = ctl("rm", &["sleeper"]);
    assert!(!output.status.success() && stderr_of(&output).contains("is running"));

    expect_success(&ctl("stop", &["-t", "1", "sleeper"]));
    assert!(!stdout_of(&ctl("ps", &[])).contains("sleeper"));
    assert!(ps_all().contains("Exited (137)"), "{}", ps_all());

    expect_success(&ctl("start", &["sleeper"]));
    wait_for("the restarted container's log", || {
        stdout_of(&ctl("logs", &["sleeper"]))
            .split_whitespace()
            .eq(["1", "2"])
    });
    assert!(stdout_of(&ctl("ps", &[])).contains("sleeper"));

    expect_success(&ctl("rm", &["-f", "sleeper"]));
    assert_eq!(count(), 1);

    let ids = stdout_of(&ctl("ps", &["-a", "-q"]));
    expect_success(&ctl("rm", &[ids.trim()]));
    assert_eq!(count(), 0);

    let output = ctl("stop", &["nothing"]);
    assert!(!output.status.success() && stderr_of(&output).contains("no such container"));

    let _ = fs::remove_dir_all(&root);
}

/// The first line a TCP server on `address` sends, if it answers.
fn first_line(address: &str) -> Option<String> {
    use std::io::{BufRead, BufReader};

    let stream = std::net::TcpStream::connect(address).ok()?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .ok()?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).ok()?;
    Some(line)
}

/// -p, exec, -t, -i, resource limits and local names on real containers.
#[test]
#[ignore = "needs root, overlayfs, cgroups v2 and network access"]
fn privileged_ports_exec_tty_and_limits() {
    let root = scratch("features");
    let ctx = root.join("ctx");
    write(
        &ctx.join("Dockerfile"),
        "FROM mirror.gcr.io/library/alpine:3.20\nEXPOSE 80\n",
    );
    expect_success(&rbuild(&ctx, &root, "out", &[]));
    let image = root.join("out").display().to_string();
    let runtime = root.join("runtime").display().to_string();
    let ctl = |command: &str, rest: &[&str]| -> Output {
        let mut args = vec![command, "--root", runtime.as_str()];
        args.extend_from_slice(rest);
        rbuild_raw(&args)
    };
    let success = |command: &str, rest: &[&str]| -> String {
        let output = ctl(command, rest);
        expect_success(&output);
        stdout_of(&output)
    };

    success("tag", &[&image, "e2e:1"]);
    assert!(success("images", &[]).contains("e2e"));

    // Limits, read from inside the container's own cgroup.
    let limits = success(
        "run",
        &[
            "--rm",
            "-m",
            "64m",
            "--cpus",
            "0.5",
            "--pids-limit",
            "50",
            "e2e:1",
            "cat",
            "/sys/fs/cgroup/memory.max",
            "/sys/fs/cgroup/cpu.max",
            "/sys/fs/cgroup/pids.max",
        ],
    );
    assert_eq!(limits, "67108864\n50000 100000\n50\n");

    // A terminal only with -t.
    let tty = success("run", &["--rm", "-t", "e2e:1", "tty"]);
    assert!(tty.contains("/dev/pts/"), "{tty}");
    let no_tty = ctl("run", &["--rm", "e2e:1", "tty"]);
    assert_eq!(no_tty.status.code(), Some(1));

    success(
        "run",
        &[
            "-d",
            "--name",
            "web",
            "-p",
            "127.0.0.1::80",
            "e2e:1",
            "sh",
            "-c",
            "while true; do echo pong | nc -l -p 80; done",
        ],
    );

    // The published port, on the random host port.
    let mapping = success("port", &["web"]);
    let address = mapping
        .trim()
        .strip_prefix("80/tcp -> ")
        .unwrap_or_else(|| panic!("unexpected mapping {mapping:?}"))
        .to_owned();
    wait_for("the published port", || {
        first_line(&address).as_deref() == Some("pong\n")
    });
    let running = success("inspect", &["-f", "{{.State.Running}}", "web"]);
    assert_eq!(running, "true\n");

    // exec: output, exit code, environment, directory, user, terminal.
    let output = ctl(
        "exec",
        &[
            "-e",
            "WHO=me",
            "-w",
            "/tmp",
            "web",
            "sh",
            "-c",
            "echo $WHO in $(pwd); exit 4",
        ],
    );
    assert_eq!(output.status.code(), Some(4), "{}", stderr_of(&output));
    assert_eq!(stdout_of(&output), "me in /tmp\n");
    assert_eq!(
        success("exec", &["-u", "nobody", "web", "id", "-un"]),
        "nobody\n"
    );
    assert!(success("exec", &["-t", "web", "tty"]).contains("/dev/pts/"));

    // exec -i forwards stdin.
    let mut child = Command::new(env!("CARGO_BIN_EXE_rbuild"))
        .args(["exec", "--root", &runtime, "-i", "web", "head", "-n", "1"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), b"piped\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(stdout_of(&output), "piped\n");

    // Docker's capabilities: 14 for root, none for another user.
    let status = "grep -E '^(CapEff|NoNewPrivs)' /proc/self/status | cut -f2";
    let root_caps = success("run", &["--rm", "e2e:1", "sh", "-c", status]);
    assert_eq!(root_caps, "00000000a80425fb\n0\n");
    let none = "0000000000000000\n0\n";
    let user = success(
        "run",
        &["--rm", "-u", "nobody", "e2e:1", "sh", "-c", status],
    );
    assert_eq!(user, none);
    let dropped = success(
        "run",
        &["--rm", "--cap-drop", "ALL", "e2e:1", "sh", "-c", status],
    );
    assert_eq!(dropped, none);
    let exec = success("exec", &["-u", "nobody", "web", "sh", "-c", status]);
    assert_eq!(exec, none);

    // Seccomp filtering (mode 2) unless asked otherwise.
    let mode = "grep '^Seccomp:' /proc/self/status | cut -f2";
    let filtered = success("run", &["--rm", "e2e:1", "sh", "-c", mode]);
    assert_eq!(filtered, "2\n");
    for option in ["--privileged", "--security-opt=seccomp=unconfined"] {
        let open = success("run", &["--rm", option, "e2e:1", "sh", "-c", mode]);
        assert_eq!(open, "0\n", "{option}");
    }

    // Host name and /etc/hosts.
    let script = "hostname; echo $HOSTNAME; cat /etc/hostname; grep -c -e db -e box /etc/hosts";
    let hosts = success(
        "run",
        &[
            "--rm",
            "-h",
            "box",
            "--add-host",
            "db:10.1.2.3",
            "e2e:1",
            "sh",
            "-c",
            script,
        ],
    );
    assert_eq!(hosts, "box\nbox\nbox\n2\n");

    // A user-defined network: names resolve inside it, other networks are cut off.
    success("network", &["create", "e2enet"]);
    success(
        "run",
        &[
            "-d",
            "--name",
            "srv",
            "--network",
            "e2enet",
            "--network-alias",
            "db",
            "e2e:1",
            "sleep",
            "60",
        ],
    );
    let ping = "ping -c 1 -W 2 srv >/dev/null && ping -c 1 -W 2 db >/dev/null";
    success(
        "run",
        &["--rm", "--network", "e2enet", "e2e:1", "sh", "-c", ping],
    );
    let ip = success("inspect", &["-f", "{{.NetworkSettings.IPAddress}}", "srv"]);
    let isolated = ctl(
        "run",
        &["--rm", "e2e:1", "ping", "-c", "1", "-W", "2", ip.trim()],
    );
    assert!(!isolated.status.success());
    success("rm", &["-f", "srv"]);
    success("network", &["rm", "e2enet"]);

    // Prune removes what is stopped or unused, and nothing that runs.
    success("run", &["--name", "done", "e2e:1", "true"]);
    success("network", &["create", "unused"]);
    success("system", &["prune", "-f"]);
    assert!(!ctl("inspect", &["done"]).status.success());
    success("inspect", &["web"]);
    assert!(!success("network", &["ls"]).contains("unused"));

    // wait gives the exit code; rename frees the old name.
    success(
        "run",
        &["-d", "--name", "job", "e2e:1", "sh", "-c", "exit 3"],
    );
    assert_eq!(success("wait", &["job"]), "3\n");
    success("rename", &["job", "finished"]);
    assert!(!ctl("inspect", &["job"]).status.success());
    assert!(!ctl("rename", &["finished", "web"]).status.success());
    success("rm", &["finished"]);

    success("rm", &["-f", "web"]);
    assert_eq!(first_line(&address), None);
    success("rmi", &["e2e:1"]);
    assert!(!success("images", &[]).contains("e2e"));

    let _ = fs::remove_dir_all(&root);
}
