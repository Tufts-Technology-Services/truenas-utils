import pytest


@pytest.mark.parametrize("hosts", [[], None])
@pytest.mark.parametrize("make_share", ["create_starfish_share", "create_globus_share", "create_login_share"])
def test_a_share_without_hosts_is_refused(truenas_client, tmp_path, make_share, hosts):
    """An NFS share with no hosts (and no networks) is open to any machine that can reach TrueNAS."""
    with pytest.raises(ValueError, match="no hosts"):
        getattr(truenas_client, make_share)(tmp_path / "lab01", hosts)


@pytest.mark.parametrize("make_share", ["create_starfish_share", "create_globus_share", "create_login_share"])
def test_a_share_with_hosts_is_built(truenas_client, tmp_path, make_share):
    command, payload = getattr(truenas_client, make_share)(tmp_path / "lab01", ["10.0.0.1"])
    assert command == "sharing.nfs.create"
    assert payload["hosts"] == ["10.0.0.1"]


@pytest.mark.parametrize("empty", ["starfish_hosts", "globus_hosts", "gateway_hosts"])
def test_create_project_share_sends_nothing_when_a_host_list_is_empty(truenas_client, monkeypatch, empty):
    """Checked before anything is sent, so a missing host list doesn't leave a half-made share behind."""
    sent = []
    for name in ("__send_calls", "__send_arg_call", "__send_job"):
        monkeypatch.setattr(truenas_client, f"_TrueNASClient{name}", lambda *args, **kwargs: sent.append(args))
    truenas_client.starfish_hosts = ["10.0.0.1"]
    truenas_client.globus_hosts = ["10.0.0.2"]
    truenas_client.gateway_hosts = ["10.0.0.3"]
    setattr(truenas_client, empty, [])

    with pytest.raises(ValueError, match="no hosts"):
        truenas_client.create_project_share("lab01", 2**30, 3000, 3000)
    assert sent == []
