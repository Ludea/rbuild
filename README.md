# rbuild

Build, cache and push OCI images from a Dockerfile, **without Docker**: pure-Rust
parser and build engine, containers run by [youki](https://github.com/containers/youki)'s
`libcontainer`, images read and written as OCI layouts.

```sh
sudo rbuild build . --out ./image --tag app:1.0    # build ./Dockerfile (`build` can be omitted)
rbuild push ./image ghcr.io/me/app:1.0            # push it
rbuild cache prune --older-than 7d --max-size 10G  # clean the cache
```

## Requirements

- Linux. Building an image with `RUN` steps needs **root** (overlayfs, namespaces,
  cgroups). Images made only of `FROM`/`COPY`/`ADD`/metadata instructions build
  without root.
- `libseccomp` (build time), `libssl` and `pkg-config` (build time, for git over https and SSH).
- `ip` (iproute2) and `iptables` (or `nft`) for the default RUN network; without
  them RUN steps fall back to the host network, with a warning.

## Commands

### `rbuild build [CONTEXT] [options]`

`CONTEXT` is a directory or a git URL (`https://host/repo.git#ref:subdir`, SSH
with `--ssh default`, `github.com/owner/repo`); `GIT_AUTH_TOKEN` is read from
`--secret`. It can also be the URL of a tar archive, or `-` to read an archive or
a Dockerfile from stdin; `-f -` reads the Dockerfile from stdin. Without `--out`, the image is stored locally: `rbuild build -t app . && rbuild run app`.

| Option | Meaning |
| --- | --- |
| `-f, --file` | Dockerfile (default `<context>/Dockerfile`); `<file>.dockerignore` then `<context>/.dockerignore` are read |
| `-o, --out` | write an OCI layout directory instead of a local image |
| `-t, --tag` | name recorded in the layout (default `rbuild:latest`) |
| `--build-arg K=V` | build argument (repeatable) |
| `--target` | stage to build (default: the last one) |
| `--platform os/arch[/variant]` | target platform (default: the host's) |
| `--secret id=N,src=FILE` / `id=N,env=VAR` | secret for `RUN --mount=type=secret` |
| `--ssh default` / `--ssh SOCKET` | SSH agent for `RUN --mount=type=ssh` and `ADD git@...` |
| `--allow security.insecure` | allow `RUN --security=insecure` |
| `--network bridge\|host` | network of RUN steps (default `bridge`) |
| `--cache-dir`, `--no-cache` | layer cache (default `~/.cache/rbuild`) |
| `--work` | scratch directory (default `/var/lib/rbuild`) |
| `-q, --quiet` | do not print the executed instructions |

### `rbuild push LAYOUT REFERENCE [--tag NAME] [--username U --password-stdin]`

Streams the layers and sends the manifest byte for byte. Credentials come from the
flags, then `RBUILD_REGISTRY_USERNAME`/`RBUILD_REGISTRY_PASSWORD`, then the
`docker login` config (`credsStore` and `credHelpers` included). Pulling private base images
uses the same `docker login` config. Registries on `localhost` use http.

`run` and `RUN` apply Docker's default seccomp profile; processes started by
`exec` are **not** filtered (a `libcontainer` limitation).

`rbuild network create|ls|rm` manages networks: their containers resolve each other
by name or `--network-alias`, and cannot reach those of other networks.

`rbuild container|image|volume|network|system prune` delete what is stopped or
unused, after a confirmation (`-f` skips it). The build cache has `cache prune`.

### Containers: `run`, `exec`, `ps`, `stop`, `restart`, `kill`, `wait`, `rename`, `start`, `rm`, `logs`, `volume`

```sh
sudo rbuild run ./image                      # foreground; exits with the container's code
sudo rbuild run -d --name web -v ./data:/data -e PORT=80 ./image
sudo rbuild ps -a                            # like docker ps -a
sudo rbuild logs -f web
sudo rbuild stop web && sudo rbuild start web
sudo rbuild rm -f web
```

`run` takes an OCI layout directory or a registry reference, then an optional command.
Options: `-d`, `-i`, `-t`, `--privileged`, `--cap-add`, `--cap-drop`, `--security-opt seccomp=unconfined`, `-h`, `--add-host`, `--network`, `--network-alias`, `--env-file`, `--name`, `--rm`, `-p`, `-P`, `-e`, `-v [HOST|NAME:]CTR[:ro,nocopy]`, `-w`, `-u`, `--entrypoint`,
`--network bridge|host|none`, `--tag`. There is no daemon: each running container has one
`rbuild` process waiting for it, and state lives in `--root` (default
`$RBUILD_ROOT` or `/var/lib/rbuild-runtime`).

Resource limits (cgroups): `-m`, `--memory-swap`, `--memory-reservation`, `--cpus`,
`-c`, `--cpuset-cpus`, `--pids-limit`.

`rbuild images`, `pull`, `tag` and `rmi` manage local images. `run` uses a local
name before pulling; `rbuild tag ./image app:1.0` names a built layout. `FROM` and
`--from` use local images too (`build --pull` forces the registry), and
`rbuild push NAME` pushes one.

`rbuild inspect NAME` shows containers and images as Docker-like JSON; `-f` takes
`{{.Field}}` and `{{json .Field}}`. Registry credentials come from `docker login`,
credential helpers included. `rbuild login`
and `logout` write them, and zstd layers can be pulled, unpacked and pushed.

`rbuild exec [-i] [-t] [-d] [-e] [-w] [-u] NAME CMD` runs a command in a running
container. `-it` gives a terminal, for `run` and `exec`.

`-p` and `-P` publish ports (IPv4): a proxy holds the host port and serves local
clients, `iptables`/`nft` rules forward external ones with their address.
`rbuild port NAME` lists them.

Volumes behave like Docker's: named and anonymous volumes (including the image's
`VOLUME`s) start with the image's files; `--rm` and `rm -v` remove anonymous ones.

### `rbuild cache prune|size`

`prune --older-than 7d --max-size 10G [--all]` removes entries unused for a while, then
least recently used ones; `--all` also clears the persistent `--mount=type=cache` data.

## Dockerfile support

- **FROM**: registry images (any `--platform`), `scratch`, earlier stages; predefined
  `BUILDPLATFORM`/`TARGETARCH`… args. Only the stages the target needs are built.
- **RUN**: one layer per instruction; shell and exec forms; heredocs (shebang scripts
  included); `--mount` (bind, cache, tmpfs, secret, ssh), `--network`, `--security`.
- **COPY / ADD**: globs, `.dockerignore`, `--from` (stage or image), `--chown`,
  `--chmod` (octal or symbolic), `--exclude`, `--parents`, `--link` (no effect),
  heredocs; ADD also extracts local tar (gzip, bzip2, xz, zstd) archives, downloads http(s) URLs
  (`--checksum`), and clones git repositories
  (`ADD https://host/repo.git#ref:subdir`, `--keep-git-dir`, `GIT_AUTH_TOKEN` secret).
- **Metadata**: `ENV`, `ARG`, `LABEL`, `WORKDIR`, `USER`, `CMD`, `ENTRYPOINT`,
  `EXPOSE`, `VOLUME`, `STOPSIGNAL`, `SHELL`, `HEALTHCHECK`, `MAINTAINER`, `ONBUILD`
  (inherited triggers run after `FROM`). Variable expansion with `${VAR:-x}`, `${VAR:+x}`,
  `${VAR:?x}`.

## Cache

The key of a RUN chains the filesystem so far with the command, its environment,
working directory, user and the content of bind mounts. COPY contributes a content key
that ignores mtimes. WORKDIR results are cached too. Layers live on disk in a
content-addressed store shared with pulled base layers; they are unpacked only when a
step needs the filesystem, so a fully cached build unpacks nothing.

## Differences from Docker

- The RUN network is a private bridge (`rbuild0`, 10.88.0.0/16, NAT through iptables or
  nft, IPv4 only), configured with `ip`/`iptables` rather than netlink.
- `ADD git@...`/`ssh://` needs `--ssh` and the host in `~/.ssh/known_hosts`
  (of root under `sudo`).
- Built layers are gzip; gzip, zstd and uncompressed bases are read. Pulls are anonymous or use `docker login`.
- Namespaces left by a build that was killed are removed by the next build.

## Layout

| Crate | Role |
| --- | --- |
| `rbuild-parser` | Dockerfile parser, stages, variable expansion |
| `rbuild-image` | registry pull/push, blob store, layer unpacking, OCI layout writer |
| `rbuild-exec` | overlayfs + `libcontainer` execution, layer diffing, bridge network |
| `rbuild-build` | build engine, cache, COPY/ADD, mounts, git |
| `rbuild-runtime` | containers: run, exec, ps, stop, start, rm, logs |
| `rbuild-cli` | the `rbuild` binary and the end-to-end tests |

## Tests

```sh
cargo test                                            # unit tests + end-to-end without root
sudo -E cargo test -p rbuild-cli --test e2e -- --ignored --nocapture --test-threads=1
```

The ignored tests need root and network access (real containers, git, and a registry
when `RBUILD_TEST_REGISTRY=localhost:5000` is set, e.g. `docker run -p 5000:5000 registry:2`).
