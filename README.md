# truenas-utils
library used to interact with RT tier 2 storage

## Configuration

`TrueNASClient` takes its settings as arguments, or from these environment variables:

| Variable | Argument | Default |
|---|---|---|
| `TRUENAS_HOSTNAME` | `hostname` | |
| `TRUENAS_API_KEY` | `api_key` | required |
| `TRUENAS_PARENT_DATASET` | `parent_dataset` | |
| `TRUENAS_VERIFY_SSL` | `verify_ssl` | `False` |
| `TRUENAS_USE_JSONRPC_API` | `use_jsonrpc_api` | `False` |
| `TRUENAS_EXPOSE_SNAPSHOTS` | `expose_snapshots_on` (attribute) | none |

`create_project_share` exports each project over NFS to the client's `starfish_hosts`,
`globus_hosts` and `gateway_hosts` (or `STARFISH_HOSTS`, `GLOBUS_HOSTS`, `GATEWAY_HOSTS`). Each list
must be set: a share with no hosts would be open to any machine that can reach TrueNAS, so the client
refuses to make one, before sending anything.

`expose_snapshots_on` lists the kinds of share (`starfish`, `globus`, `gateway`) whose export
includes the dataset's snapshots, so users can restore files from `.zfs/snapshot`. It sets the NFS
share's `expose_snapshots`, a TrueNAS Enterprise feature, so it's empty by default. An unknown kind
is refused when a share is made.

By default the client uses TrueNAS's legacy websocket API, `wss://<host>/websocket`. TrueNAS
deprecated it in 25.04; 25.10 still serves it, but drops some connections. Set `use_jsonrpc_api`
to use the JSON-RPC 2.0 API at `wss://<host>/api/current` instead.

## Folders

Some storage is a plain folder inside a dataset, not a dataset of its own: no quota, and no NFS
shares, since the parent dataset's shares cover it. `create_folder(name, uid, gid, mode)` makes
`/mnt/<parent_dataset>/<name>` (mode 700 at first), sets its owner, group and mode with
`filesystem.setperm` (`mode` is three octal digits: TrueNAS takes only 000 to 777, so the API can't
set the setgid bit), then reads it back and raises `FolderSettingsError` if any of the three isn't
what was asked for. `get_folder_info(name)` returns the folder's `filesystem.stat`, or `None` if it doesn't exist. Both
take only a name directly under the parent dataset.

## Development

```sh
uv sync
uv run pre-commit install
uv run pytest
```
