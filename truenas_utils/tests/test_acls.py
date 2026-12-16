import pytest


def test_generate_acls_770(truenas_client):
    assert truenas_client.generate_acls("770") == [
        {"tag": "USER_OBJ", "perms": {"READ": True, "WRITE": True, "EXECUTE": True}, "default": False},
        {"tag": "GROUP_OBJ", "perms": {"READ": True, "WRITE": True, "EXECUTE": True}, "default": False},
        {"tag": "OTHER", "perms": {"READ": False, "WRITE": False, "EXECUTE": False}, "default": False},
    ]


@pytest.mark.parametrize("unix_mode", ["750", "644", "000", "777"])
def test_generate_acls_entries_are_access_entries(truenas_client, unix_mode):
    """TrueNAS 25.10 rejects a POSIX ACL entry without "default"; 24.10 filled it in."""
    assert all(entry["default"] is False for entry in truenas_client.generate_acls(unix_mode))


def test_generate_acls_750_perms(truenas_client):
    perms = {entry["tag"]: entry["perms"] for entry in truenas_client.generate_acls("750")}
    assert perms == {
        "USER_OBJ": {"READ": True, "WRITE": True, "EXECUTE": True},
        "GROUP_OBJ": {"READ": True, "WRITE": False, "EXECUTE": True},
        "OTHER": {"READ": False, "WRITE": False, "EXECUTE": False},
    }


@pytest.mark.parametrize("unix_mode", ["78", "7700", "780", "abc", 770])
def test_generate_acls_rejects_bad_modes(truenas_client, unix_mode):
    with pytest.raises(ValueError):
        truenas_client.generate_acls(unix_mode)


def test_create_project_share_sends_access_entries(truenas_client, monkeypatch):
    """The setacl job that create_project_share sends carries "default" on every entry."""
    jobs = []
    monkeypatch.setattr(truenas_client, "_TrueNASClient__send_calls", lambda calls: None)
    monkeypatch.setattr(truenas_client, "_TrueNASClient__send_arg_call", lambda *args: None)
    monkeypatch.setattr(
        truenas_client, "_TrueNASClient__send_job", lambda command, payload: jobs.append((command, payload))
    )

    truenas_client.create_project_share("lab01", 2**30, 3000, 3000)

    [(_, setacl)] = [job for job in jobs if job[0] == "filesystem.setacl"]
    assert setacl["acltype"] == "POSIX1E"
    assert [entry["default"] for entry in setacl["dacl"]] == [False, False, False]


def record_share_creation(truenas_client, monkeypatch):
    """Run create_project_share for lab01 without connecting; returns every call it sends, in order."""
    sent = []
    monkeypatch.setattr(
        truenas_client, "_TrueNASClient__send_calls", lambda calls: sent.extend(command for command, _ in calls)
    )
    monkeypatch.setattr(truenas_client, "_TrueNASClient__send_arg_call", lambda command, *args: sent.append(command))
    monkeypatch.setattr(
        truenas_client, "_TrueNASClient__send_job", lambda command, payload: sent.append((command, payload))
    )
    truenas_client.create_project_share("lab01", 2**30, 3000, 3000)
    return sent


def test_create_project_share_sets_770_after_the_nfsv4_switch(truenas_client, monkeypatch):
    """TrueNAS 25.10 rebuilds the ACL from the mode (755) when the dataset switches to NFSv4, dropping the 770
    POSIX ACL set before it, so the mode is set to 770 once the switch is done."""
    sent = record_share_creation(truenas_client, monkeypatch)

    assert sent[-2] == "pool.dataset.update"
    assert sent[-1] == ("filesystem.setperm", {"path": "/mnt/pool/projects/lab01", "mode": "770"})
