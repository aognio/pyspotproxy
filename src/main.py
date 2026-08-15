from spotproxy.cloud.gcp import GCPCompute
from spotproxy.config import Config


config = Config.from_file("config.toml")
compute = GCPCompute(config.cloud.gcp)

name = config.cloud.gcp.instance.name

instance = compute.get_instance(name)

status = compute.health(instance)

if not status.exists:
    print("No SpotProxy instance found.")
    print(f"{name}: does not exist")
    print("Creating Spot instance...")

    instance = compute.create_instance()

    print("Created:")
    print(instance)

elif not status.running:
    print(f"{name}: exists but is not running")
else:
    print(f"{name}: healthy")
    print(f"Public IP: {status.public_ip}")