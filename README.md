# PySpotProxy

PySpotProxy routes traffic from selected local Linux users through one ephemeral
Google Cloud VM. It manages the VM, a persistent SSH SOCKS tunnel, the
system `redsocks` adapter, and per-user `nftables` routing while continuously
reconciling the configured state.

PySpotProxy 0.1 is intentionally a **single-proxy** release:

- one GCP VM (Spot or Standard);
- one SSH SOCKS tunnel;
- one system `redsocks.service` instance; and
- multiple configured local users sharing that proxy.

Multiple independent proxies are not supported in this release.

## Architecture

```text
configured Linux users
          │
          ▼
      nftables
          │
          ▼
 system redsocks :12345
          │
          ▼
 managed SSH SOCKS :1080
          │
          ▼
   GCP VM ── Internet
```

The supervisor repeatedly checks and repairs this path. For Spot VMs, if the VM
is preempted, PySpotProxy detects the replacement, handles the managed SSH
known-host lifecycle, creates a new tunnel, verifies the exit IP, and restores
routing. Routing is never enabled toward an unverified proxy path.

## Requirements

The tested release environment is Ubuntu 24.04 on Linux. Other distributions
may work, but are not part of the 0.1 support claim.

You need:

- Python 3.13 or newer;
- OpenSSH client (`ssh`, `ssh-keygen`);
- `nftables` and permission to manage the local `nft` table;
- the distro `redsocks` package and `redsocks.service`;
- `sudo` privileges for system service and firewall operations;
- a GCP project with Compute Engine permissions; and
- Application Default Credentials, for example from `gcloud auth application-default login`.

The configured routed users must already exist on the local Linux system.

## Installation

Clone the repository and install it in a virtual environment. With `uv`:

```bash
uv sync
uv run pyspotproxy --version
```

Or build and install the package with standard Python tooling:

```bash
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install .
pyspotproxy --version
```

Install the operating-system dependencies separately, for example on Ubuntu:

```bash
sudo apt update
sudo apt install openssh-client nftables redsocks sudo
```

## Configuration

Copy the safe template and edit it:

```bash
cp config.toml.example config.toml
```

The complete supported 0.1 configuration is in `config.toml.example`:

- `[cloud.gcp]`: project, zone, region, and preferred fallback zones;
- `[cloud.gcp.instance]`: VM name, machine type, image, disk, Spot setting,
  automatic restart policy, and network tags;
- `[ssh]`: username, private/public key paths, SSH port, total readiness timing,
  retry interval, and the short `probe_timeout` used for repeated SSH readiness checks;
- `[monitoring]`: reconciliation interval in seconds;
- `[tunnel]`: local SOCKS bind endpoint and SSH keepalive settings;
- `[proxy]`: exit-IP check URL and timeout;
- `[routing]`: local users, destination ports, and routing default; and
- `[routing.redsocks]`: local redsocks listener endpoint.

PySpotProxy expects the system redsocks configuration at
`/etc/redsocks.conf`. Its relevant block must point from the configured
redsocks listener to the configured SOCKS endpoint:

```text
redsocks {
    local_ip = 127.0.0.1;
    local_port = 12345;
    ip = 127.0.0.1;
    port = 1080;
    type = socks5;
}
```

The actual values come from `config.toml`; do not assume these example ports
are fixed. Enable and start the system service after configuring it:

```bash
sudo systemctl enable --now redsocks.service
```

### Cloud instance options

```toml
[cloud.gcp]
project = "my-project"
zone = "us-central1-a"
region = "us-central1"
preferred_zones = ["us-central1-b", "us-central1-c"]

[cloud.gcp.instance]
name = "spotproxy-vm"
machine_type = "e2-micro"
image_project = "ubuntu-os-cloud"
image_family = "ubuntu-2404-lts-amd64"
disk_size_gb = 10
disk_type = "pd-standard"
spot = true
automatic_restart = true
tags = ["proxy"]
```

**Spot vs Standard**: set `spot = true` for preemptible Spot VMs (cheaper but
may be reclaimed), or `spot = false` for standard on-demand VMs (full price,
guaranteed uptime). The `automatic_restart` setting applies to standard VMs
only; Spot VMs always use `automatic_restart = false`.

**Zone fallback**: if `zone` is unavailable (quota exhausted, capacity issues),
PySpotProxy tries each zone in `preferred_zones` in order before failing. Set
this to zones in the same region for best results.

**Network tags**: optional GCP network tags applied to the VM instance. Useful
for targeting firewall rules.

## First run

Run Doctor before starting the service:

```bash
pyspotproxy doctor
```

Start the supervisor in the background:

```bash
pyspotproxy start
```

Startup confirms that the supervisor is alive and continues convergence in the
background. Provisioning and SSH readiness can take longer than the launcher
startup wait. Follow progress with:

```bash
pyspotproxy --verbose start
pyspotproxy status
```

For systemd, containers, or debugging, use the same supervisor in the
foreground:

```bash
pyspotproxy --config /etc/pyspotproxy/config.toml start --foreground
```

SIGTERM or SIGINT stops foreground supervision only; it does not intentionally
destroy the VM. `pyspotproxy stop` is the explicit full teardown command.

## Common commands

```text
pyspotproxy start                 Start and continuously reconcile the service
pyspotproxy start --foreground   Run the same supervisor without daemonizing
pyspotproxy status                Show operational state and log location
pyspotproxy stop                  Remove routing, stop the tunnel, destroy the VM
pyspotproxy doctor                Diagnose prerequisites and runtime state
pyspotproxy doctor fix            Repair supported local/environmental problems
pyspotproxy proxy-check           Verify the SOCKS exit path
pyspotproxy tunnel check          Deeply inspect the existing tunnel
pyspotproxy tunnel status         Show tunnel metadata and ownership
pyspotproxy tunnel start          Start a tunnel as a lower-level operation
pyspotproxy tunnel stop           Stop the managed tunnel only
pyspotproxy tunnel restart        Restart the managed tunnel
pyspotproxy route status          Show nftables routing state
pyspotproxy route enable          Enable configured-user routing safely
pyspotproxy route disable         Remove PySpotProxy routing
pyspotproxy route add USER        Add a configured user to routing
pyspotproxy route remove USER     Remove a configured user from routing
pyspotproxy provision              Provision the configured VM only
pyspotproxy destroy                Destroy the configured VM only
pyspotproxy vm-status              Show low-level VM state
pyspotproxy monitor                Monitor the VM using the lower-level command
```

Use `pyspotproxy --verbose COMMAND` for sanitized subprocess, SSH, tunnel,
proxy, redsocks, nftables, supervisor, and reconciliation diagnostics. The
persistent supervisor log is shown by `status` and normally lives under the
per-user runtime directory, such as
`$XDG_RUNTIME_DIR/pyspotproxy/pyspotproxy.log`.

## Safety and security

PySpotProxy manages only its own nftables table, tunnel, and runtime metadata.
It does not kill unknown listener processes. A foreign process on the SOCKS
port is reported as a conflict.

SSH uses the normal user `known_hosts` file with
`StrictHostKeyChecking=accept-new`: new keys are accepted and stored, matching
keys continue to be verified, and unexpected key changes are rejected. A
known VM replacement is the only condition that permits PySpotProxy to remove
the stale endpoint entry with `ssh-keygen -R`. It does not use
`UserKnownHostsFile=/dev/null` or globally disable host-key verification.

Verbose logs redact credentials and never print private-key contents. Private
key paths may appear because they are useful for diagnosis.

## Troubleshooting

Start with the read-only checks rather than manually running `ps`, `ss`, or
`nft`:

```bash
pyspotproxy --verbose doctor
pyspotproxy --verbose tunnel check
pyspotproxy --verbose status
```

Doctor distinguishes an intentionally stopped service from a degraded running
service. Tunnel diagnostics inspect the listener PID, command line, ownership,
runtime metadata, SSH reachability, known-host state, and SOCKS exit IP.

If startup is still converging, the supervisor may report a `STARTING` or
`CONVERGING` state while it provisions the VM or waits for SSH. If the proxy
path fails, routing should fail closed and be restored only after the tunnel
and expected exit IP are verified.

## systemd

Install the repository unit as `/etc/systemd/system/pyspotproxy.service`,
adjust the config path if necessary, then run:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now pyspotproxy.service
systemctl status pyspotproxy.service
journalctl -u pyspotproxy.service -f
```

The unit runs `start --foreground`, so systemd supervises the actual
PySpotProxy process. It does not run `pyspotproxy stop` on service stop; a
systemd restart therefore stops supervision without intentionally destroying
the managed VM. The singleton runtime lock protects against competing CLI and
systemd supervisors.

## Uninstall

First perform an intentional PySpotProxy teardown:

```bash
pyspotproxy stop
```

If systemd is installed:

```bash
sudo systemctl disable --now pyspotproxy.service
sudo rm /etc/systemd/system/pyspotproxy.service
sudo systemctl daemon-reload
```

Remove the Python package or virtual environment and delete the per-user
runtime directory after confirming no supervisor or tunnel remains. Remove
only the PySpotProxy nftables table if it still exists. Keep the system
`redsocks` package/service if other applications use it, and review
`/etc/redsocks.conf` before changing it. Uninstallation never deletes your
SSH keys.

## Limitations

Version 0.1 supports one GCP VM and one proxy path. It does not provide
multiple proxies, a GUI, an HTTP API, persistent event storage, provider
abstraction, or routing protocols other than the current nftables/redsocks
path. Cloud credentials, quotas, firewall rules, and local root privileges
remain operational prerequisites outside the package.

## License

MIT License - Copyright (c) 2026 Antonio Ognio

Made with ❤️ from 🇵🇪. El Perú es clave 🔑.
