import time

from ..cloud.gcp import GCPCompute
from ..cloud.models import HealthStatus
from ..config import MonitoringConfig


class SpotProxyMonitor:
    def __init__(
        self,
        compute: GCPCompute,
        instance_name: str,
        config: MonitoringConfig,
    ) -> None:
        self._compute = compute
        self._instance_name = instance_name
        self._interval = config.interval

    def run(self) -> None:
        try:
            while True:
                health = self._check()
                self._report(health)
                time.sleep(self._interval)

        except KeyboardInterrupt:
            print("\nMonitoring stopped.")

    def _check(self) -> HealthStatus:
        return self._compute.health_by_instance_name(self._instance_name)

    def _report(self, health: HealthStatus) -> None:
        print(health)
