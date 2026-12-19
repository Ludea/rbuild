//! End-to-end tests: run the real `rbuild` binary and inspect the OCI layout it
//! writes.
//!
//! The tests without `#[ignore]` need neither root nor network (`FROM scratch`
//! with COPY/ADD/WORKDIR...). `privileged_run_steps` needs root (overlayfs +
//! libcontainer) and network access to a registry; run it with
//! `sudo -E cargo test -p rbuild-cli --test e2e -- --ignored --nocapture`.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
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
fn extract(image: &Image, dest: &Path) {
    for (path, gzip) in &image.layers {
        let file = fs::File::open(path).unwrap();
        if *gzip {
            let mut tar = tar::Archive::new(GzDecoder::new(file));
            tar.set_preserve_permissions(true);
            tar.unpack(dest).unwrap();
        } else {
            let mut tar = tar::Archive::new(file);
            tar.set_preserve_permissions(true);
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
    let Ok(registry) = std::env::var("RBUILD_TEST_REGISTRY") else {
        eprintln!("skipped: RBUILD_TEST_REGISTRY is not set");
        return;
    };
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
    if String::from_utf8_lossy(&uid.stdout).trim() != "0" {
        eprintln!("skipped: not running as root");
        return;
    }

    let root = scratch("run");
    let ctx = root.join("ctx");
    write(&ctx.join("hello.txt"), "from the context\n");
    write(&root.join("token"), "s3cret");
    write(
        &ctx.join("Dockerfile"),
        r#"FROM public.ecr.aws/docker/library/alpine:3.20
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
