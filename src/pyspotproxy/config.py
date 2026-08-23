from dataclasses import dataclass
from pathlib import Path
import tomllib


@dataclass(frozen=True)
class GCPInstanceConfig:
    name: str
    machine_type: str
    image_project: str
    image_family: str
    disk_size_gb: int
    disk_type: str
    spot: bool
    automatic_restart: bool = True
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class GCPConfig:
    project: str
    zone: str
    region: str
    instance: GCPInstanceConfig
    preferred_zones: tuple[str, ...] = ()


@dataclass(frozen=True)
class CloudConfig:
    gcp: GCPConfig


@dataclass(frozen=True)
class SSHConfig:
    username: str
    private_key: Path
    public_key: Path
    port: int = 22
    ready_timeout: int = 150
    retry_interval: int = 2
    probe_timeout: int = 3


@dataclass(frozen=True)
class MonitoringConfig:
    interval: int = 10


@dataclass(frozen=True)
class TunnelConfig:
    bind_host: str = "127.0.0.1"
    bind_port: int = 1080
    connect_timeout: int = 10
    server_alive_interval: int = 10
    server_alive_count_max: int = 3


@dataclass(frozen=True)
class ProxyConfig:
    check_url: str = "https://ifconfig.me/ip"
    check_timeout: int = 10


@dataclass(frozen=True)
class CLIConfig:
    style: str = "unicode"
    monochrome: bool = False
    animations: bool = True


@dataclass(frozen=True)
class RedsocksConfig:
    bind_host: str = "127.0.0.1"
    bind_port: int = 12345


@dataclass(frozen=True)
class RoutingConfig:
    enabled: bool = False
    users: tuple[str, ...] = ()
    ports: tuple[int, ...] = (80, 443)
    redsocks: RedsocksConfig = RedsocksConfig()


@dataclass(frozen=True)
class Config:
    cloud: CloudConfig
    ssh: SSHConfig
    monitoring: MonitoringConfig = MonitoringConfig()
    tunnel: TunnelConfig = TunnelConfig()
    proxy: ProxyConfig = ProxyConfig()
    cli: CLIConfig = CLIConfig()
    routing: RoutingConfig = RoutingConfig()

    @classmethod
    def from_file(cls, path: str | Path) -> "Config":
        path = Path(path)

        with path.open("rb") as f:
            data = tomllib.load(f)

        gcp_data = data["cloud"]["gcp"]
        instance_data = gcp_data["instance"]

        instance_config = GCPInstanceConfig(
            name=instance_data["name"],
            machine_type=instance_data["machine_type"],
            image_project=instance_data["image_project"],
            image_family=instance_data["image_family"],
            disk_size_gb=instance_data["disk_size_gb"],
            disk_type=instance_data["disk_type"],
            spot=instance_data["spot"],
            automatic_restart=instance_data.get("automatic_restart", True),
            tags=tuple(instance_data.get("tags", [])),
        )

        gcp_config = GCPConfig(
            project=gcp_data["project"],
            zone=gcp_data["zone"],
            region=gcp_data["region"],
            instance=instance_config,
            preferred_zones=tuple(gcp_data.get("preferred_zones", [])),
        )

        cloud_config = CloudConfig(
            gcp=gcp_config,
        )

        ssh_data = data["ssh"]

        ssh_config = SSHConfig(
            username=ssh_data["username"],
            private_key=Path(ssh_data["private_key"]).expanduser(),
            public_key=Path(ssh_data["public_key"]).expanduser(),
            port=ssh_data.get("port", 22),
            ready_timeout=ssh_data.get("ready_timeout", 150),
            retry_interval=ssh_data.get("retry_interval", 2),
            probe_timeout=ssh_data.get("probe_timeout", 3),
        )

        monitoring_data = data.get("monitoring", {})
        monitoring_config = MonitoringConfig(
            interval=monitoring_data.get("interval", 10),
        )

        tunnel_data = data.get("tunnel", {})
        tunnel_config = TunnelConfig(
            bind_host=tunnel_data.get("bind_host", "127.0.0.1"),
            bind_port=tunnel_data.get("bind_port", 1080),
            connect_timeout=tunnel_data.get("connect_timeout", 10),
            server_alive_interval=tunnel_data.get("server_alive_interval", 10),
            server_alive_count_max=tunnel_data.get("server_alive_count_max", 3),
        )

        proxy_data = data.get("proxy", {})
        proxy_config = ProxyConfig(
            check_url=proxy_data.get("check_url", "https://ifconfig.me/ip"),
            check_timeout=proxy_data.get("check_timeout", 10),
        )

        cli_data = data.get("cli", {})
        cli_config = CLIConfig(
            style=cli_data.get("style", "unicode"),
            monochrome=cli_data.get("monochrome", False),
            animations=cli_data.get("animations", True),
        )

        routing_data = data.get("routing", {})
        redsocks_data = routing_data.get("redsocks", {})
        redsocks_config = RedsocksConfig(
            bind_host=redsocks_data.get("bind_host", "127.0.0.1"),
            bind_port=redsocks_data.get("bind_port", 12345),
        )
        routing_config = RoutingConfig(
            enabled=routing_data.get("enabled", False),
            users=tuple(routing_data.get("users", [])),
            ports=tuple(routing_data.get("ports", [80, 443])),
            redsocks=redsocks_config,
        )

        return cls(
            cloud=cloud_config,
            ssh=ssh_config,
            monitoring=monitoring_config,
            tunnel=tunnel_config,
            proxy=proxy_config,
            cli=cli_config,
            routing=routing_config,
        )
