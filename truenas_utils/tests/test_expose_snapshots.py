import pytest

from truenas_utils.client import expose_snapshots_from_env

BUILDERS = {"starfish": "create_starfish_share", "globus": "create_globus_share", "gateway": "create_login_share"}


def build_share(truenas_client, tmp_path, kind):
    _, payload = getattr(truenas_client, BUILDERS[kind])(tmp_path / "lab01", ["192.0.2.1"])
    return payload


@pytest.mark.parametrize("kind", BUILDERS)
def test_no_share_exposes_snapshots_by_default(truenas_client, tmp_path, kind):
    """expose_snapshots is a TrueNAS Enterprise feature, so it's left out unless asked for."""
    assert "expose_snapshots" not in build_share(truenas_client, tmp_path, kind)


def test_the_kinds_asked_for_expose_snapshots(truenas_client, tmp_path):
    truenas_client.expose_snapshots_on = ["gateway", "globus"]

    assert build_share(truenas_client, tmp_path, "gateway")["expose_snapshots"] is True
    assert build_share(truenas_client, tmp_path, "globus")["expose_snapshots"] is True
    assert "expose_snapshots" not in build_share(truenas_client, tmp_path, "starfish")


def test_an_unknown_kind_is_refused(truenas_client, tmp_path):
    """A typo would otherwise quietly leave snapshots unexposed."""
    truenas_client.expose_snapshots_on = ["gateways"]

    with pytest.raises(ValueError, match="gateways"):
        build_share(truenas_client, tmp_path, "gateway")


def test_the_kinds_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("TRUENAS_EXPOSE_SNAPSHOTS", "gateway, globus")

    assert expose_snapshots_from_env() == ["gateway", "globus"]


def test_create_project_share_exposes_snapshots_on_the_kinds_asked_for(truenas_client, monkeypatch):
    sent = []
    monkeypatch.setattr(truenas_client, "_TrueNASClient__send_calls", lambda calls: sent.extend(calls))
    monkeypatch.setattr(truenas_client, "_TrueNASClient__send_arg_call", lambda *args: None)
    monkeypatch.setattr(truenas_client, "_TrueNASClient__send_job", lambda *args: None)
    truenas_client.expose_snapshots_on = ["gateway", "globus"]

    truenas_client.create_project_share("lab01", 2**30, 3000, 3000)

    exposed = {p["comment"]: p.get("expose_snapshots", False) for command, p in sent if command == "sharing.nfs.create"}
    assert exposed == {"starfish": False, "globus": True, "gateway": True}
