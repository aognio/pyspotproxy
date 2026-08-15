from spotproxy.cloud.gcp import GCPCompute
from spotproxy.config import Config


config = Config.from_file("config.toml")
compute = GCPCompute(config.cloud.gcp)

instances = compute.list_instances()

instance = next(
    (
        instance
        for instance in instances
        if instance.name == config.cloud.gcp.instance.name
    ),
    None,
)

if instance:
    print("SpotProxy instance already exists:")
    print(instance)
else:
    print("No SpotProxy instance found.")
    print("Creating Spot instance...")

    instance = compute.create_instance()

    print("Created:")
    print(instance)
