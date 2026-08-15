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


@dataclass(frozen=True)
class GCPConfig:
    project: str
    zone: str
    region: str
    instance: GCPInstanceConfig


@dataclass(frozen=True)
class CloudConfig:
    gcp: GCPConfig


@dataclass(frozen=True)
class SSHConfig:
    username: str
    private_key: Path
    public_key: Path
    port: int = 22


@dataclass(frozen=True)
class Config:
    cloud: CloudConfig
    ssh: SSHConfig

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
        )

        gcp_config = GCPConfig(
            project=gcp_data["project"],
            zone=gcp_data["zone"],
            region=gcp_data["region"],
            instance=instance_config,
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
        )

        return cls(
            cloud=cloud_config,
            ssh=ssh_config,
        )
 