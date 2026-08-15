from google.cloud import compute_v1
from spotproxy.config import GCPConfig
from .models import Instance


class GCPCompute:

    def __init__(self, config: GCPConfig):
        self.config = config
        self._instances = compute_v1.InstancesClient()

    def list_instances(self) -> list[Instance]:
        """Return Compute Engine instances in the configured zone."""

        instances = self._instances.list(
            project=self.config.project,
            zone=self.config.zone,
        )

        return [
            Instance(
                name=vm.name,
                status=vm.status,
                public_ip=self._get_public_ip(vm),
            )
            for vm in instances
        ]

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

    def create_instance(self) -> Instance:
        cfg = self.config.instance

        source_image = self._get_source_image()

        disk = compute_v1.AttachedDisk(
            boot=True,
            auto_delete=True,
            initialize_params=compute_v1.AttachedDiskInitializeParams(
                source_image=source_image,
                disk_size_gb=cfg.disk_size_gb,
                disk_type=f"zones/{self.config.zone}/diskTypes/{cfg.disk_type}",
            ),
        )

        network_interface = compute_v1.NetworkInterface(
            name="global/networks/default",
            access_configs=[
                compute_v1.AccessConfig(
                    name="External NAT",
                    type_="ONE_TO_ONE_NAT",
                )
            ],
        )

        instance = compute_v1.Instance(
            name=cfg.name,
            machine_type=f"zones/{self.config.zone}/machineTypes/{cfg.machine_type}",
            disks=[disk],
            network_interfaces=[network_interface],
        )

        if cfg.spot:
            instance.scheduling = compute_v1.Scheduling(
                provisioning_model="SPOT",
                instance_termination_action="DELETE",
                automatic_restart=False,
                on_host_maintenance="TERMINATE",
            )

        operation = self._instances.insert(
            project=self.config.project,
            zone=self.config.zone,
            instance_resource=instance,
        )

        operation.result()

        vm = self._instances.get(
            project=self.config.project,
            zone=self.config.zone,
            instance=cfg.name,
        )

        return Instance(
            name=vm.name,
            status=vm.status,
            public_ip=self._get_public_ip(vm),
        )