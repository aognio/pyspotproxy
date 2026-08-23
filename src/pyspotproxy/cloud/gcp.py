import logging
import time

from google.api_core.exceptions import NotFound
from google.cloud import compute_v1
from ..config import GCPConfig
from .models import Instance, HealthStatus


_logger = logging.getLogger(__name__)


class GCPCompute:

    def __init__(self, config: GCPConfig):
        self.config = config
        self._instances = compute_v1.InstancesClient()

    def list_instances(self) -> list[Instance]:
        instances = self._instances.list(
            project=self.config.project,
            zone=self.config.zone,
        )

        return [self._to_instance(vm) for vm in instances]

    def get_instance(self, name: str) -> Instance | None:
        """Return an instance by name, or None if it does not exist."""

        _logger.debug(
            "Looking up GCP instance %s in project=%s zone=%s",
            name,
            self.config.project,
            self.config.zone,
        )

        try:
            vm = self._instances.get(
                project=self.config.project,
                zone=self.config.zone,
                instance=name,
            )
        except NotFound:
            _logger.debug("GCP instance %s not found", name)
            return None

        instance = self._to_instance(vm)
        _logger.debug(
            "GCP instance %s status=%s public_ip=%s",
            instance.name,
            instance.status,
            instance.public_ip or "none",
        )
        return instance

    @staticmethod
    def _to_instance(vm: compute_v1.Instance) -> Instance:
        return Instance(
            name=vm.name,
            status=vm.status,
            public_ip=GCPCompute._get_public_ip(vm),
            instance_id=str(vm.id) if getattr(vm, "id", None) is not None else None,
        )

    @staticmethod
    def _get_public_ip(vm: compute_v1.Instance) -> str | None:
        for interface in vm.network_interfaces:
            for access_config in interface.access_configs:
                if access_config.nat_i_p:
                    return access_config.nat_i_p

        return None

    def _get_source_image(self) -> str:
        cfg = self.config.instance

        images = compute_v1.ImagesClient()

        image = images.get_from_family(
            project=cfg.image_project,
            family=cfg.image_family,
        )

        return image.self_link

    def create_instance(
        self,
        ssh_username: str,
        ssh_public_key: str,
    ) -> Instance:
        cfg = self.config.instance
        zones = [self.config.zone, *self.config.preferred_zones]

        for zone in zones:
            _logger.debug(
                "Creating GCP VM name=%s machine_type=%s zone=%s provisioning_model=%s",
                cfg.name,
                cfg.machine_type,
                zone,
                "SPOT" if cfg.spot else "STANDARD",
            )

            gcp_instance = self._build_instance_resource(
                zone, ssh_username, ssh_public_key
            )

            try:
                started = time.monotonic()
                operation = self._instances.insert(
                    project=self.config.project,
                    zone=zone,
                    instance_resource=gcp_instance,
                )
                operation.result()
                _logger.debug(
                    "GCP instance creation operation completed for %s zone=%s latency=%.3fs",
                    cfg.name,
                    zone,
                    time.monotonic() - started,
                )
            except Exception as exc:
                _logger.warning(
                    "Failed to create instance %s in zone %s: %s",
                    cfg.name,
                    zone,
                    exc,
                )
                continue

            instance = self.get_instance(cfg.name)
            if instance is None:
                raise RuntimeError(
                    f"Instance {cfg.name!r} disappeared after creation"
                )

            return instance

        raise RuntimeError(
            f"Failed to create instance {cfg.name!r} in any zone: "
            f"{', '.join(zones)}"
        )

    def _build_instance_resource(
        self,
        zone: str,
        ssh_username: str,
        ssh_public_key: str,
    ) -> compute_v1.Instance:
        cfg = self.config.instance

        tags = compute_v1.Tags(items=list(cfg.tags)) if cfg.tags else None

        return compute_v1.Instance(
            name=cfg.name,
            machine_type=self._machine_type_url(zone),
            disks=[self._build_boot_disk(zone)],
            network_interfaces=[self._build_network_interface()],
            metadata=self._build_metadata(
                ssh_username,
                ssh_public_key,
            ),
            scheduling=self._build_scheduling(),
            tags=tags,
        )

    def _machine_type_url(self, zone: str | None = None) -> str:
        zone = zone or self.config.zone
        return (
            f"zones/{zone}/machineTypes/"
            f"{self.config.instance.machine_type}"
        )


    def _build_boot_disk(self, zone: str | None = None) -> compute_v1.AttachedDisk:
        zone = zone or self.config.zone
        cfg = self.config.instance

        return compute_v1.AttachedDisk(
            boot=True,
            auto_delete=True,
            initialize_params=compute_v1.AttachedDiskInitializeParams(
                source_image=self._get_source_image(),
                disk_size_gb=cfg.disk_size_gb,
                disk_type=(
                    f"zones/{zone}/diskTypes/"
                    f"{cfg.disk_type}"
                ),
            ),
        )


    def _build_network_interface(
        self,
    ) -> compute_v1.NetworkInterface:
        return compute_v1.NetworkInterface(
            name="global/networks/default",
            access_configs=[
                compute_v1.AccessConfig(
                    name="External NAT",
                    type_="ONE_TO_ONE_NAT",
                )
            ],
        )


    def _build_metadata(
        self,
        ssh_username: str,
        ssh_public_key: str,
    ) -> compute_v1.Metadata:
        return compute_v1.Metadata(
            items=[
                compute_v1.Items(
                    key="ssh-keys",
                    value=f"{ssh_username}:{ssh_public_key}",
                )
            ]
        )


    def _build_scheduling(self) -> compute_v1.Scheduling | None:
        cfg = self.config.instance

        if cfg.spot:
            return compute_v1.Scheduling(
                provisioning_model="SPOT",
                instance_termination_action="DELETE",
                automatic_restart=False,
                on_host_maintenance="TERMINATE",
            )

        return compute_v1.Scheduling(
            automatic_restart=cfg.automatic_restart,
        )

    def health(self, instance: Instance | None) -> HealthStatus:
        
            if instance is None:
                return HealthStatus(
                    exists=False,
                    running=False,
                )

            return HealthStatus(
                exists=True,
                running=instance.status == "RUNNING",
                public_ip=instance.public_ip,
            )

    def health_by_instance_name(self, name: str) -> HealthStatus:
        instance = self.get_instance(name)
        return self.health(instance)

    def delete_instance(self, instance: Instance | None) -> bool:
        """Delete an instance. Return False if instance is None."""

        if instance is None:
            return False

        _logger.debug("Deleting GCP instance %s", instance.name)

        operation = self._instances.delete(
            project=self.config.project,
            zone=self.config.zone,
            instance=instance.name,
        )

        operation.result()
        _logger.debug("GCP instance deletion operation completed for %s", instance.name)

        return True

    def delete_instance_by_name(self, name: str) -> bool:
        """Delete an instance by name. Return False if it does not exist."""

        instance = self.get_instance(name)
        if instance is None:
            return False

        return self.delete_instance(instance)

    def start_instance(self, instance: Instance) -> None:
        """Start a stopped instance and wait for the provider operation."""
        _logger.debug("Starting GCP instance %s", instance.name)
        operation = self._instances.start(
            project=self.config.project,
            zone=self.config.zone,
            instance=instance.name,
        )
        operation.result()
