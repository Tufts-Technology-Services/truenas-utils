import pytest

from truenas_utils import TrueNASClient


@pytest.fixture
def truenas_client():
    """A client that never connects: the tests only look at what it would send."""
    client = TrueNASClient(api_key="EXAMPLE_KEY", hostname="truenas.example.edu", parent_dataset="pool/projects")
    # share creation refuses a share with no hosts
    client.starfish_hosts = ["192.0.2.10"]
    client.globus_hosts = ["192.0.2.20"]
    client.gateway_hosts = ["192.0.2.30"]
    # whatever TRUENAS_EXPOSE_SNAPSHOTS says where the tests run
    client.expose_snapshots_on = []
    return client
