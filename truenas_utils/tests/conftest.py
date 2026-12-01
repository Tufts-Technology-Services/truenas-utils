import pytest

from truenas_utils import TrueNASClient


@pytest.fixture
def truenas_client():
    """A client that never connects: the tests only look at what it would send."""
    return TrueNASClient(api_key="EXAMPLE_KEY", hostname="truenas.example.edu", parent_dataset="pool/projects")
