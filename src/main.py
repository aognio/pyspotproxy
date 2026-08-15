import argparse
import time

from spotproxy.cloud.gcp import GCPCompute
from spotproxy.config import Config


def provision(compute: GCPCompute, config: Config) -> None:
    name = config.cloud.gcp.instance.name

    instance = compute.get_instance(name)

    if instance:
        print(f"Spot proxy VM '{name}' already exists:")
        print(instance)
        return

    public_key = config.ssh.public_key.read_text().strip()

    print(f"Creating spot proxy VM '{name}'...")

    instance = compute.create_instance(
        ssh_username=config.ssh.username,
        ssh_public_key=public_key,
    )

    print("Created:")
    print(instance)


def status(compute: GCPCompute, config: Config) -> None:
    name = config.cloud.gcp.instance.name
    health = compute.health_by_instance_name(name)
    print(health)


def monitor(
    compute: GCPCompute,
    config: Config,
    interval: int,
) -> None:
    name = config.cloud.gcp.instance.name

    try:
        while True:
            health = compute.health_by_instance_name(name)
            print(health)

            time.sleep(interval)

    except KeyboardInterrupt:
        print("\nMonitoring stopped.")


def destroy(compute: GCPCompute, config: Config) -> None:
    name = config.cloud.gcp.instance.name

    print(f"Deleting spot proxy VM '{name}'...")

    if compute.delete_instance_by_name(name):
        print("Deleted.")
    else:
        print(f"{name} does not exist.")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SpotProxy development tools"
    )

    parser.add_argument(
        "--config",
        default="config.toml",
        help="Configuration file (default: config.toml)",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    subparsers.add_parser(
        "provision",
        help="Provision the configured Spot VM",
    )

    subparsers.add_parser(
        "status",
        help="Show the Spot VM status",
    )

    monitor_parser = subparsers.add_parser(
        "monitor",
        help="Continuously monitor the Spot VM",
    )

    monitor_parser.add_argument(
        "--interval",
        type=int,
        default=10,
        help="Polling interval in seconds",
    )

    subparsers.add_parser(
        "destroy",
        help="Destroy the Spot VM",
    )

    return parser.parse_args()


def main() -> None:
    args = parse_args()

    config = Config.from_file(args.config)
    compute = GCPCompute(config.cloud.gcp)

    match args.command:
        case "provision":
            provision(compute, config)

        case "status":
            status(compute, config)

        case "monitor":
            monitor(
                compute,
                config,
                interval=args.interval,
            )

        case "destroy":
            destroy(compute, config)


if __name__ == "__main__":
    main()