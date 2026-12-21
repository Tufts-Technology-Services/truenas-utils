import errno
import os
from pathlib import Path

from truenas_api_client import Client
from truenas_api_client.exc import ClientException

TRUENAS_HOST = os.environ.get("TRUENAS_HOSTNAME", None)
TRUENAS_APIKEY = os.environ.get("TRUENAS_API_KEY", None)
TRUENAS_PARENT_DATASET = os.environ.get("TRUENAS_PARENT_DATASET", None)
VERIFY_SSL = os.environ.get("TRUENAS_VERIFY_SSL", "False").lower() in ["true", "1", "yes"]
# The legacy websocket API (/websocket) is the default. TrueNAS deprecated it in 25.04 in favour of
# JSON-RPC 2.0 over /api/current; 25.10 still serves it, but drops some connections.
USE_JSONRPC_API = os.environ.get("TRUENAS_USE_JSONRPC_API", "False").lower() in ["true", "1", "yes"]

STARFISH_HOSTS = os.environ.get("STARFISH_HOSTS", [])
GLOBUS_HOSTS = os.environ.get("GLOBUS_HOSTS", [])
GATEWAY_HOSTS = os.environ.get("GATEWAY_HOSTS", [])


# the kinds of NFS share create_project_share makes, by the comment it gives each
SHARE_KINDS = ("starfish", "globus", "gateway")


def expose_snapshots_from_env():
    """The share kinds named in TRUENAS_EXPOSE_SNAPSHOTS, a comma-separated list."""
    return [kind.strip() for kind in os.environ.get("TRUENAS_EXPOSE_SNAPSHOTS", "").split(",") if kind.strip()]


def require_share_hosts(hosts, share_kind: str):
    """Refuse an NFS share with no hosts: without hosts or networks, TrueNAS exports it to any machine
    that can reach it. Raised before anything is sent, so no half-made share is left behind."""
    if not hosts:
        raise ValueError(f"The {share_kind} NFS share has no hosts, so it would be open to any machine")


class FolderSettingsError(Exception):
    """A folder create_folder made doesn't have the owner, group or mode it was asked for."""


def clean_project_name(project_name: str, parent_dataset: str) -> str:
    """The name of a project directly under parent_dataset, from a bare name or a path to it.
    Raises ValueError for an empty name, or one that would reach anywhere but one level under the parent."""
    # handle case where project name includes parent dataset path, e.g. "pool/dataset/project_name"
    if project_name.startswith(f"{parent_dataset}/"):
        project_name = project_name.split(f"{parent_dataset}/")[1]
    if project_name.startswith(f"/mnt/{parent_dataset}/"):
        project_name = project_name.split(f"/mnt/{parent_dataset}/")[1]
    project_name = project_name.strip("/").strip()
    # validate that project name is not empty and does not contain invalid characters
    if not project_name or project_name in (".", ".."):
        raise ValueError("Project name cannot be empty, . or ..")
    if any(c in project_name for c in ["/", "\\", ":", "*", "?", '"', "<", ">", "|", " "]):
        raise ValueError('Project name cannot contain any of the following characters: / \\ : * ? " < > | <space>')
    return project_name


def validate_folder_mode(mode: str):
    """Refuse a mode that isn't three octal digits, e.g. "770". TrueNAS 25.10 takes only 000 to 777 on mkdir
    and setperm, so no setgid, setuid or sticky bit; refused here before a folder is made."""
    if not isinstance(mode, str) or len(mode) != 3 or any(c not in "01234567" for c in mode):
        raise ValueError(
            f"Invalid folder mode {mode!r}: it must be three octal digits, e.g. '770' (TrueNAS takes 000 to 777)."
        )


class TrueNASClient:
    """
    A client to interact with the TrueNas API.
    This class provides methods to create datasets and NFS shares.
    It uses the TrueNas API to perform these operations.
    """

    starfish_hosts: list[str] = STARFISH_HOSTS
    globus_hosts: list[str] = GLOBUS_HOSTS
    gateway_hosts: list[str] = GATEWAY_HOSTS

    # the kinds of share (create_project_share's starfish, globus and gateway shares) whose NFS export
    # includes the dataset's snapshots, under .zfs/snapshot: expose_snapshots, a TrueNAS Enterprise feature
    expose_snapshots_on: list[str] = expose_snapshots_from_env()

    def snapshot_share_options(self, share_kind: str) -> dict:
        """The NFS share fields that expose snapshots on a share_kind share, if expose_snapshots_on names it."""
        unknown = sorted(set(self.expose_snapshots_on) - set(SHARE_KINDS))
        if unknown:
            raise ValueError(f"expose_snapshots_on names share kinds that don't exist: {unknown}")
        return {"expose_snapshots": True} if share_kind in self.expose_snapshots_on else {}

    def __init__(
        self,
        api_key=TRUENAS_APIKEY,
        hostname=TRUENAS_HOST,
        parent_dataset=TRUENAS_PARENT_DATASET,
        verify_ssl=VERIFY_SSL,
        use_jsonrpc_api=USE_JSONRPC_API,
    ):
        if api_key is None:
            raise ValueError("API key is required to connect to TrueNas.")
        self.api_key = api_key
        # truenas_api_client picks its legacy client for a URI ending in /websocket, JSON-RPC otherwise
        self.uri = f"wss://{hostname}/api/current" if use_jsonrpc_api else f"wss://{hostname}/websocket"
        self.parent_dataset = parent_dataset
        self.verify_ssl = verify_ssl

    def ping(self):
        """Ping the TrueNas server to check if the connection is alive."""
        with Client(uri=self.uri, verify_ssl=self.verify_ssl) as c:
            if c.ping():
                print("Pinged TrueNas successfully")
                return True
            else:
                print("Cannot Ping TrueNas array")
                return False

    def set_default_acls(self, project_name):
        project_path = Path(f"/mnt/{self.parent_dataset}") / project_name

        self.__send_job(
            "filesystem.setacl",
            {
                "path": project_path.as_posix(),  # Convert to POSIX path
                "dacl": self.generate_acls("770"),
                "acltype": "POSIX1E",
            },
        )

    def generate_acls(self, unix_mode: str = "770"):
        """
        Generate the ACLs.
        The ACLs are generated based on the permissions provided.
        The permissions are a tuple of three booleans, each representing the
        permissions for the user, group, and other respectively.
        The permissions are in the order of READ, WRITE, EXECUTE.
        The default permissions are equivalent to unix permission mode 770.
        """

        def validate_mode(u_mode: str):
            # Check if the unix mode is a valid octal number
            if (
                not isinstance(u_mode, str)
                or not u_mode.isdigit()
                or int(u_mode) < 0
                or int(u_mode) > 777
                or len(u_mode) != 3
            ):
                raise ValueError("Invalid unix mode. Must be a 3 digit numeric string between 000 and 777.")
            elif int(u_mode[1]) > 7 or int(u_mode[2]) > 7:
                raise ValueError("Invalid unix mode. Must be a 3 digit numeric string with each digit between 0 and 7.")
            return True

        def generate_perm(tag, perm):
            # Convert the binary string to a list of booleans
            perm = format(int("0o" + perm, 8), "03b")
            perm = [bool(int(p)) for p in perm]
            # "default": False makes it an access entry, not a default (inherited) one. TrueNAS 25.10
            # rejects an entry without it; 24.10 filled it in.
            return {"tag": tag, "perms": {"READ": perm[0], "WRITE": perm[1], "EXECUTE": perm[2]}, "default": False}

        # Convert the unix mode to a binary string
        validate_mode(unix_mode)

        return [
            generate_perm("USER_OBJ", unix_mode[0]),
            generate_perm("GROUP_OBJ", unix_mode[1]),
            generate_perm("OTHER", unix_mode[2]),
        ]

    def get_acls(self, project_name):
        """
        Get the ACLs for a given project.
        """
        project_path = Path(f"/mnt/{self.parent_dataset}") / project_name

        # path, simplified, resolve_ids
        return self.__get("filesystem.getacl", project_path.as_posix())

    def create_starfish_share(self, project_path: Path, hosts: list[str], read_only: bool = True, send: bool = False):
        require_share_hosts(hosts, "starfish")
        obj = (
            "sharing.nfs.create",
            {
                "path": project_path.as_posix(),  # Convert to POSIX path
                "security": ["SYS"],
                "hosts": hosts,
                "maproot_user": "root",
                "maproot_group": "wheel",
                "comment": "starfish",
                **self.snapshot_share_options("starfish"),
                "ro": read_only,
            },
        )
        if send:
            self.__send_calls([obj])
        else:
            return obj

    def create_globus_share(self, project_path: Path, hosts: list[str], send: bool = False):
        require_share_hosts(hosts, "globus")
        obj = (
            "sharing.nfs.create",
            {
                "path": project_path.as_posix(),  # Convert to POSIX path
                "security": ["SYS"],
                "hosts": hosts,
                "comment": "globus",
                **self.snapshot_share_options("globus"),
            },
        )
        if send:
            self.__send_calls([obj])
        else:
            return obj

    def create_login_share(self, project_path: Path, hosts: list[str], send: bool = False):
        require_share_hosts(hosts, "gateway")
        obj = (
            "sharing.nfs.create",
            {
                "path": project_path.as_posix(),  # Convert to POSIX path
                "security": ["SYS"],
                "hosts": hosts,
                "comment": "gateway",
                **self.snapshot_share_options("gateway"),
            },
        )
        if send:
            self.__send_calls([obj])
        else:
            return obj

    def check_share_details(
        self, project_name: str, quota: int, owner_uid: int, owning_group_gid: int, expected_perms: str = "770"
    ):
        project_path = Path(f"/mnt/{self.parent_dataset}") / project_name

        share_details = {
            "dataset_exists": False,
            "quota_matches": False,
            "starfish_share_exists": False,
            "globus_share_exists": False,
            "gateway_share_exists": False,
            "owner_match": False,
            "group_match": False,
            "permissions_match": False,
        }

        # Check if the dataset already exists
        di = self.get_dataset_info(project_path.as_posix(), details=True)
        if di is None:
            return share_details
        else:
            share_details["dataset_exists"] = True
            share_details["quota_matches"] = di["refquota"]["parsed"] == quota
        # Check if the share already exists
        si = self.get_share_info(project_path.as_posix())
        if len(si) == 0:
            return share_details
        else:
            share_details["starfish_share_exists"] = any([i for i in si if i["comment"] == "starfish"])
            share_details["globus_share_exists"] = any([i for i in si if i["comment"] == "globus"])
            share_details["gateway_share_exists"] = any([i for i in si if i["comment"] == "gateway"])

        acls = self.get_acls(project_name)
        share_details["owner_match"] = acls["uid"] == owner_uid
        share_details["group_match"] = acls["gid"] == owning_group_gid

        expected_acls = self.generate_acls(expected_perms)
        # Check if the permissions match
        share_details["permissions_match"] = True
        for perm in acls["acl"]:
            tag = perm["tag"]
            try:
                share_details["permissions_match"] = (
                    share_details["permissions_match"]
                    and perm["perms"] == [n["perms"] for n in expected_acls if n["tag"] == tag][0]
                )

            except IndexError:
                share_details["permissions_match"] = False

        # Check if the permissions match
        return share_details

    def create_project_share(
        self,
        project_name: str,
        quota: int,
        owner_uid: int,
        owning_group_gid: int,
        create_dataset: bool = True,
        create_globus_share: bool = True,
        create_starfish_share: bool = True,
        create_gateway_share: bool = True,
    ):
        """
        Create a dataset and NFS share for an RT project.
        # Create dataset with quota
        # Create the NFS Share for starfish, RO=False, no_root_squash
        # Create the NFS Share for globus DTNs
        # Create the NFS Share for gateway hosts
        # Set owners (chown)
        # Set permissions (chmod)
        """
        project_name = clean_project_name(project_name, self.parent_dataset)
        project_path = Path(f"/mnt/{self.parent_dataset}") / project_name

        # Create the dataset and share
        # Create the dataset with the specified quota
        # Create the NFS share for starfish
        # Create the NFS share for globus
        # Set the owner and group for the dataset
        # Set the permissions for the dataset
        # Set the ACLs for the dataset
        calls = []
        if create_dataset:
            calls.append(
                (
                    "pool.dataset.create",
                    {
                        "name": f"{self.parent_dataset}/{project_name}",
                        "type": "FILESYSTEM",  # VOLUME OR FILESYSTEM
                        "acltype": "POSIX",
                        "refquota": quota,
                    },
                )
            )
        if create_starfish_share:
            calls.append(self.create_starfish_share(project_path, self.starfish_hosts, read_only=False))
        if create_globus_share:
            calls.append(self.create_globus_share(project_path, self.globus_hosts))
        if create_gateway_share:
            calls.append(self.create_login_share(project_path, self.gateway_hosts))
        self.__send_calls(calls)  # Send the commands to TrueNas

        self.__send_job(
            "filesystem.chown", {"path": project_path.as_posix(), "uid": owner_uid, "gid": owning_group_gid}
        )
        self.__send_job(
            "filesystem.setacl",
            {"path": project_path.as_posix(), "dacl": self.generate_acls("770"), "acltype": "POSIX1E"},
        )
        # we can't set the
        self.__send_arg_call(
            "pool.dataset.update",
            f"{self.parent_dataset}/{project_name}",
            {"acltype": "NFSV4", "aclmode": "PASSTHROUGH"},
        )
        # TrueNAS 25.10 rebuilds the ACL from the mode (755) on that switch, dropping the 770 ACL set above
        # (24.10 kept it). Setting the mode now gives the NFSv4 ACL for 770: group read-write, others nothing.
        self.__send_job("filesystem.setperm", {"path": project_path.as_posix(), "mode": "770"})

    def folder_path(self, folder_name: str) -> Path:
        """The path of folder_name, directly under the parent dataset."""
        return Path(f"/mnt/{self.parent_dataset}") / clean_project_name(folder_name, self.parent_dataset)

    def get_folder_info(self, folder_name: str):
        """filesystem.stat of folder_name, or None if it doesn't exist."""
        try:
            return self.__get("filesystem.stat", self.folder_path(folder_name).as_posix())
        except ClientException as e:
            if e.errno == errno.ENOENT:
                return None
            raise

    def create_folder(self, folder_name: str, uid: int, gid: int, mode: str) -> dict:
        """Make folder_name, a plain folder (not a dataset) directly under the parent dataset, and give
        it the owner, group and mode (three octal digits, e.g. "770"). Returns its stat;
        raises FolderSettingsError if TrueNAS didn't set what was asked for."""
        validate_folder_mode(mode)
        path = self.folder_path(folder_name).as_posix()
        # made 700 so nobody else can see into it before setperm gives it its owner, group and mode
        self.__send_calls([("filesystem.mkdir", {"path": path, "options": {"mode": "700"}})])
        self.__send_job("filesystem.setperm", {"path": path, "mode": mode, "uid": uid, "gid": gid})

        stat = self.__get("filesystem.stat", path)
        # st_mode carries the file type bits too
        found = (stat["uid"], stat["gid"], stat["mode"] & 0o7777)
        if found != (uid, gid, int(mode, 8)):
            raise FolderSettingsError(
                f"{path} has owner {found[0]}, group {found[1]}, mode {found[2]:o}; "
                f"asked for owner {uid}, group {gid}, mode {mode}"
            )
        return stat

    def get_share_info(self, share_path: str):
        """
        Get the share information for a given share name.
        """
        return self.__get("sharing.nfs.query", [["path", "=", share_path]])

    def update_quota(self, dataset_path: str, new_quota: int):
        """
        Update the quota for a given dataset mountpoint.
        """
        dataset_info = self.get_dataset_info(dataset_path, details=True)
        if dataset_info is None:
            raise ValueError(f"Dataset {dataset_path} does not exist.")
        dataset_name = dataset_info["name"]
        if dataset_info["refquota"]["parsed"] == new_quota:
            raise ValueError(f"Quota for {dataset_path} is already set to {new_quota}. No changes made.")
        if new_quota < 0:
            raise ValueError(f"Quota must be a positive integer. Received: {new_quota}")
        if new_quota < dataset_info["usedbydataset"]["parsed"]:
            raise ValueError(
                f"New quota {new_quota} cannot be less than the current used space {dataset_info['usedbydataset']['parsed']}."
            )
        self.__send_arg_call(
            "pool.dataset.set_quota",
            dataset_name,
            [{"id": "REFQUOTA", "quota_type": "DATASET", "quota_value": new_quota}],
        )

    def get_dataset_info(self, dataset_path: str, details: bool = False):
        """
        Get the dataset information for a given dataset mountpoint.
        """
        r = self.__get("pool.dataset.details")
        matches = [i for i in r if i["mountpoint"] == dataset_path]
        if matches:
            if details:
                return matches[0]
            else:
                # Return only the mountpoint and quota
                return {
                    "mountpoint": matches[0]["mountpoint"],
                    "used": matches[0]["usedbydataset"]["parsed"],
                    "quota": matches[0]["refquota"]["parsed"],
                    "snapshot_size": matches[0]["usedbysnapshots"]["parsed"],
                }
        else:
            return None

    def get_all_datasets(self):
        """
        Get all datasets information.
        """
        r = self.__get("pool.dataset.details")
        results = []
        for item in r:
            results.append(
                {
                    "mountpoint": item["mountpoint"],
                    "used": item["usedbydataset"]["parsed"],
                    "quota": item["refquota"]["parsed"],
                    "snapshot_size": item["usedbysnapshots"]["parsed"],
                }
            )
        return results

    def __send_arg_call(self, command: str, *args):
        """
        Send a single command to TrueNas with the provided arguments.
        """
        with Client(uri=self.uri, verify_ssl=self.verify_ssl) as c:
            c.call("auth.login_with_api_key", self.api_key)
            c.ping()
            print(f"Sending command: {command} with args: {args}")
            c.call(command, *args)

    def __send_calls(self, commands: list[tuple[str, dict]]):

        with Client(uri=self.uri, verify_ssl=self.verify_ssl) as c:
            c.call("auth.login_with_api_key", self.api_key)
            c.ping()
            for command, payload in commands:
                # Send the command to TrueNas
                print(f"Sending command: {command} with payload: {payload}")
                c.call(command, payload)

    def __send_job(self, command: str, payload: dict):

        with Client(uri=self.uri, verify_ssl=self.verify_ssl) as c:
            c.call("auth.login_with_api_key", self.api_key)
            c.ping()
            print(f"Sending job: {command} with payload: {payload}")
            c.call(command, payload, job=True)

    def __get(self, command: str, identifier: str = None):
        """
        Get the result of a command from TrueNas.
        """
        with Client(uri=self.uri, verify_ssl=self.verify_ssl) as c:
            c.call("auth.login_with_api_key", self.api_key)
            c.ping()
            if identifier:
                print(f"Getting command: {command} with identifier: {identifier}")
                return c.call(command, identifier)
            else:
                print(f"Getting command: {command}")
                return c.call(command)
