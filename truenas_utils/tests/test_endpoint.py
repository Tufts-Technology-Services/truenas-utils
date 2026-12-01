from truenas_utils import TrueNASClient


def test_legacy_websocket_is_the_default(truenas_client):
    assert truenas_client.uri == "wss://truenas.example.edu/websocket"


def test_jsonrpc_api_when_asked_for():
    client = TrueNASClient(
        api_key="EXAMPLE_KEY", hostname="truenas.example.edu", parent_dataset="pool/projects", use_jsonrpc_api=True
    )
    assert client.uri == "wss://truenas.example.edu/api/current"


def test_legacy_websocket_when_jsonrpc_api_is_off():
    client = TrueNASClient(
        api_key="EXAMPLE_KEY", hostname="truenas.example.edu", parent_dataset="pool/projects", use_jsonrpc_api=False
    )
    assert client.uri == "wss://truenas.example.edu/websocket"
