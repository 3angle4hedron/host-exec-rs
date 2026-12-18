# Sandbox-with-mounts option (documented, not applied by default)

The secure design has two layers:

1. **Operator profiles stay on `terminal.backend: local`.** They own the host and need
   `~/projects` and `~/.hermes` in the normal terminal.
2. **Untrusted code runs in the docker sandbox**, with no host mounts by default. When a
   task really needs selected host folders, mount only those folders and keep the
   host-command path through `host-exec`.

## Verified Hermes terminal keys

Checked against `hermes_cli/config_defaults.py` (the `terminal` defaults block) and
`terminal_backends/docker.py` (`_mount_args`, `_host_user_args`,
`_build_security_args`) on 2026-12-18.

```yaml
terminal:
  backend: docker
  docker_image: nousresearch/hermes-sandbox:desktop
  docker_volumes:
    - /home/operator/projects:/projects
    - /home/operator/.hermes/profiles/<profile>:/hermes-profile
  docker_run_as_host_user: true
  docker_mount_cwd_to_workspace: false
  docker_network: true
  container_persistent: true
```

| Intended key | What really exists | Evidence |
|---|---|---|
| `docker_user: "1000:1000"` | **Does not exist.** Use `docker_run_as_host_user: true` (boolean) which resolves `os.getuid():os.getgid()` and adds `--user uid:gid`. For an exact id, use `docker_extra_args: ["--user", "1000:1000"]`. | `hermes_cli/config_defaults.py`: `"docker_run_as_host_user": False`; `terminal_backends/docker.py: _host_user_args` and `_resolve_host_user_spec` |
| `docker_volumes: [host:container]` | Exists, list of `"host_path:container_path[:mode]"` strings. Passed verbatim to `docker -v`; no `~`/`$HOME` expansion by Hermes. | `hermes_cli/config_defaults.py` comment; `docker.py: _mount_args` `volume_args.extend(["-v", vol])` |
| `docker_mount_cwd_to_workspace` | Exists (bool, default false). Keep false. | `config_defaults.py`; `docker.py: _mount_args` |
| `docker_network` | Exists (bool, default true). `false` = `--network=none`. | `config_defaults.py`; `docker.py: _resource_args` |
| `docker_extra_args` | Exists (list, passed verbatim to `docker run`). | `config_defaults.py`; `docker.py: _egress_and_env_args` |

## Caveats

- `docker_run_as_host_user: true` makes the container start unprivileged (`--user uid:gid`)
  and omits SETUID/SETGID caps. The bundled Hermes image (`nousresearch/hermes-sandbox:desktop`)
  uses an s6 entrypoint that normally starts as root and drops privileges with
  `s6-setuidgid`; forcing `--user` on an s6 image can break startup. Test the image before
  enabling it, or use `docker_extra_args` with `--user` only if the image supports it.
- `docker_volumes` paths are passed to Docker as written. Use absolute host paths. Do not
  mount `~/.ssh`, `~/.gnupg`, the whole home directory or the Docker socket.
- Mount read-only (`:ro`) unless the task must write; mount the narrowest directory that
  works (`/home/operator/projects/<repo>:/projects/<repo>`), not all of home.
- A mounted sandbox is still weaker than the default no-mount sandbox. Mounts are an
  explicit opt-in for a task; they are not the default for operator profiles.
- Host-only daemons (systemd user units, `docker`, `journalctl`) reach the host through the
  `host-exec` bridge (`/exec` with token), not through mounted sockets.

## Installing the bridge

```sh
git clone https://github.com/hunterlaidlawwork/host-exec-rs
cd host-exec-rs && ./install.sh
host-exec status
```

The service listens on `127.0.0.1:8786`; token file `~/.config/hermes-hubs/host-exec.token`
(0600); allowlist `~/.config/hermes-hubs/host-exec.allow`; receipts
`~/.config/hermes-hubs/host-exec-receipts.jsonl`.
