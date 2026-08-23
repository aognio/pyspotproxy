# Changelog

## Unreleased

### Added

- **Transparent routing path** — new UID-specific transparent proxy support via
  `transparent.py` and `transparent_probe.py` for end-to-end connectivity checks
  executed as the routed user.
- **Privilege management** — `--sudo` CLI flag enables non-interactive sudo
  escalation through `PrivilegedRunner` and `RuntimeOptions`; operations that
  require root now gracefully degrade or warn when privilege is unavailable.
- **nftables leak protection** — fail-closed routing policy with dedicated
  `pyspotproxy_leak` tables for IPv4/IPv6, QUIC (UDP 443) blocking, and
  `RoutingPolicyInspection` for runtime policy health checks.
- **Routing policy doctor check** — `RoutingPolicyCheck` inspects the full
  nftables policy including leak tables, QUIC blocking, and IPv6 rules.
- **Transparent path doctor probe** — `TransparentPathProbe` verifies the
  end-to-end data path by executing checks as each configured user.
- **GCP zone fallback** — `preferred_zones` list in `[cloud.gcp]` allows
  automatic zone failover when the primary zone is unavailable.
- **Standard VM support** — `spot = false` for on-demand instances with
  `automatic_restart` policy; `tags` network tags for firewall rules.
- **GCP instance resource builder** — extracted `_build_instance_resource` for
  cleaner instance configuration construction.

### Changed

- **NftablesRouter** now accepts `allow_sudo` parameter and uses
  `PrivilegedRunner` for all subprocess calls instead of hardcoded sudo.
- **Reconciler** propagates `allow_sudo` to routing, redsocks, and tunnel
  components throughout the reconciliation pipeline.
- **Supervisor** passes privilege options through to all managed subsystems.
- **Doctor checks** (`SOCKSPortCheck`, `RedsocksPortCheck`) now respect the
  `allow_sudo` context flag for privilege-aware diagnostics.
- **GCP instance creation** iterates through fallback zones with improved
  error handling and latency logging.
- **README** updated with expanded cloud configuration documentation including
  zone fallback, standard VM options, and network tags.
- **config.toml.example** updated with new GCP and privilege configuration
  options.

### Fixed

- GCP instance creation now properly handles zone-specific failures and
  continues to fallback zones instead of immediately erroring.
