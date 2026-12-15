use std::{fs, path::PathBuf};

use anyhow::Result;
use clap::Parser;
use rbuild_exec::step::{run_step, RunSpec};
use rbuild_image::{layout::LayoutWriter, pull::pull, unpack::unpack_layer};

const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Vertical slice: FROM <image> + one RUN, output as an OCI layout.
/// Requires root (overlayfs + libcontainer).
#[derive(Parser)]
struct Cli {
    /// Base image, e.g. alpine:3.20
    #[arg(long)]
    from: String,
    /// Shell command executed with /bin/sh -c
    #[arg(long)]
    run: String,
    /// Output OCI layout directory
    #[arg(long)]
    out: PathBuf,
    #[arg(long, default_value = "rbuild:latest")]
    tag: String,
    /// Scratch directory (rootfs, overlay dirs, bundle)
    #[arg(long, default_value = "/var/lib/rbuild")]
    work: PathBuf,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let _ = fs::remove_dir_all(&cli.work);
    fs::create_dir_all(&cli.work)?;
    let work = cli.work.canonicalize()?;
    let rootfs = work.join("rootfs");
    fs::create_dir_all(&rootfs)?;

    let image = pull(&cli.from).await?;
    for layer in &image.layers {
        unpack_layer(&layer.media_type, &layer.data, &rootfs)?;
    }

    let cfg = &image.config["config"];
    let mut env: Vec<String> = cfg["Env"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if !env.iter().any(|e| e.starts_with("PATH=")) {
        env.push(DEFAULT_PATH.to_owned());
    }
    let cwd = cfg["WorkingDir"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_owned();

    let layer = run_step(
        &rootfs,
        &work.join("step"),
        &RunSpec {
            args: vec!["/bin/sh".into(), "-c".into(), cli.run.clone()],
            env,
            cwd,
        },
        &format!("RUN {}", cli.run),
    )?;

    let digest = LayoutWriter::create(&cli.out)?.write_image(&image, Some(&layer), &cli.tag)?;
    println!("wrote {} ({digest})", cli.out.display());
    Ok(())
}
