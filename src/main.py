from spotproxy.cloud.gcp import GCPCompute
from spotproxy.config import Config


config = Config.from_file("config.toml")
compute = GCPCompute(config.cloud.gcp)

instances = compute.list_instances()
if instances:
    print("Existing instances:")

    for instance in instances:
        print(instance)
else:
    print("No existing instances found.")
    print("Creating Spot instance...")

    instance = compute.create_instance()

    print("Created:")
    print(instance)