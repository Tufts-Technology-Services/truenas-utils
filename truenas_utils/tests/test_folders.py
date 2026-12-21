import errno

import pytest
from truenas_api_client.exc import ClientException

from truenas_utils import FolderSettingsError, clean_project_name


def folder_stat(mode=0o40770, uid=0, gid=5333):
    """What filesystem.stat returns for a folder, cut down to the fields the client reads. mode is
    st_mode, so it carries the directory type bits."""
    return {"realpath": "/mnt/pool/projects/lab01", "type": "DIRECTORY", "mode": mode, "uid": uid, "gid": gid}


def record_folder_calls(truenas_client, monkeypatch, stat_result=None):
    """Make the client record what it sends; filesystem.stat answers with stat_result."""
    sent = []
    monkeypatch.setattr(
        truenas_client, "_TrueNASClient__send_calls", lambda calls: sent.extend(("call", *call) for call in calls)
    )
    monkeypatch.setattr(
        truenas_client, "_TrueNASClient__send_job", lambda command, payload: sent.append(("job", command, payload))
    )

    def fake_get(command, identifier=None):
        sent.append(("get", command, identifier))
        return stat_result

    monkeypatch.setattr(truenas_client, "_TrueNASClient__get", fake_get)
    return sent


@pytest.mark.parametrize(
    "given",
    ["lab01", " lab01 ", "/lab01/", "pool/projects/lab01", "/mnt/pool/projects/lab01"],
)
def test_clean_project_name_strips_the_parent_and_slashes(given):
    assert clean_project_name(given, "pool/projects") == "lab01"


@pytest.mark.parametrize("given", ["", "/", "lab01/sub", "lab 01", "lab*", "../lab01", "a\\b"])
def test_clean_project_name_refuses_empty_and_nested_names(given):
    with pytest.raises(ValueError):
        clean_project_name(given, "pool/projects")


def test_folder_path_is_directly_under_the_parent_dataset(truenas_client):
    assert truenas_client.folder_path("lab01").as_posix() == "/mnt/pool/projects/lab01"


def test_get_folder_info_returns_the_stat(truenas_client, monkeypatch):
    sent = record_folder_calls(truenas_client, monkeypatch, stat_result=folder_stat())

    assert truenas_client.get_folder_info("lab01") == folder_stat()
    assert sent == [("get", "filesystem.stat", "/mnt/pool/projects/lab01")]


def test_get_folder_info_is_none_for_a_missing_folder(truenas_client, monkeypatch):
    def missing(command, identifier=None):
        raise ClientException("[ENOENT] Path not found", errno.ENOENT)

    monkeypatch.setattr(truenas_client, "_TrueNASClient__get", missing)

    assert truenas_client.get_folder_info("lab01") is None


def test_get_folder_info_raises_other_errors(truenas_client, monkeypatch):
    def denied(command, identifier=None):
        raise ClientException("[EACCES] Permission denied", errno.EACCES)

    monkeypatch.setattr(truenas_client, "_TrueNASClient__get", denied)

    with pytest.raises(ClientException):
        truenas_client.get_folder_info("lab01")


def test_create_folder_makes_it_private_then_sets_owner_group_and_mode(truenas_client, monkeypatch):
    """The folder is made 700 so nobody else sees it before setperm gives it its owner, group and mode."""
    sent = record_folder_calls(truenas_client, monkeypatch, stat_result=folder_stat())

    truenas_client.create_folder("lab01", uid=0, gid=5333, mode="770")

    path = "/mnt/pool/projects/lab01"
    assert sent == [
        ("call", "filesystem.mkdir", {"path": path, "options": {"mode": "700"}}),
        ("job", "filesystem.setperm", {"path": path, "mode": "770", "uid": 0, "gid": 5333}),
        ("get", "filesystem.stat", path),
    ]


def test_create_folder_returns_the_stat(truenas_client, monkeypatch):
    record_folder_calls(truenas_client, monkeypatch, stat_result=folder_stat())

    assert truenas_client.create_folder("lab01", uid=0, gid=5333, mode="770") == folder_stat()


@pytest.mark.parametrize(
    "stat_result",
    [folder_stat(mode=0o40700), folder_stat(uid=1000), folder_stat(gid=0)],
    ids=["mode not set", "wrong owner", "wrong group"],
)
def test_create_folder_raises_when_the_folder_is_not_as_asked(truenas_client, monkeypatch, stat_result):
    record_folder_calls(truenas_client, monkeypatch, stat_result=stat_result)

    with pytest.raises(FolderSettingsError, match="/mnt/pool/projects/lab01"):
        truenas_client.create_folder("lab01", uid=0, gid=5333, mode="770")


@pytest.mark.parametrize("mode", ["770", "755", "000"])
def test_create_folder_takes_three_octal_digits(truenas_client, monkeypatch, mode):
    record_folder_calls(truenas_client, monkeypatch, stat_result=folder_stat(mode=0o40000 | int(mode, 8)))

    truenas_client.create_folder("lab01", uid=0, gid=5333, mode=mode)


@pytest.mark.parametrize("mode", ["77", "27700", "780", "rwx", 770, "8770", "2770", "0755"])
def test_create_folder_refuses_a_bad_mode_before_sending_anything(truenas_client, monkeypatch, mode):
    """TrueNAS 25.10 takes only 000 to 777 (no setgid, setuid or sticky bit), on mkdir and setperm alike."""
    sent = record_folder_calls(truenas_client, monkeypatch, stat_result=folder_stat())

    with pytest.raises(ValueError):
        truenas_client.create_folder("lab01", uid=0, gid=5333, mode=mode)
    assert sent == []


def test_create_folder_refuses_a_nested_name_before_sending_anything(truenas_client, monkeypatch):
    sent = record_folder_calls(truenas_client, monkeypatch, stat_result=folder_stat())

    with pytest.raises(ValueError):
        truenas_client.create_folder("lab01/sub", uid=0, gid=5333, mode="770")
    assert sent == []
