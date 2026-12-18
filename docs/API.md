# Node API

The interfaces of a Knitweb node are described in one OpenAPI 3.1 document:
[`spec/openapi/pulse-node-v1.yaml`](../spec/openapi/pulse-node-v1.yaml).

## What it covers

| Interface | Form | Where it is served |
| --- | --- | --- |
| Relay: `send`, `fetch`, `punch`, `health`, `status.php` | HTTP/JSON | `deploy/5mart/api/relay/` (reference), `scripts/relay_server.py` (self-hosted), `tools/devnet/relay.py` (devnet) |
| App gateway: `/`, `/balance`, `/web`, `/provenance`, `/actor`, `/transfer`, `/attest`, `/link`, `/validate`, `/interpret` | HTTP/JSON | `knitweb.gateway.serve`. `pulse node` does not start it |
| Daemon: 15 request kinds, from `feed-request` to `peer-exchange` | canonical CBOR frames over TCP or the relay | `AsyncioP2PNode._route` in `src/knitweb/p2p/node.py` |

`pulse node` is not an HTTP server. A daemon request is a canonical-CBOR map with a `kind`, in a
frame of a 4-byte length prefix. The spec lists the kinds as schemas (`WireRequest`,
`WireResponse`) and under `x-pulse-wire`; they are not HTTP paths. The relay carries the same frame
bytes, base64-wrapped, so a daemon behind a firewall is reached through `send` and `fetch`.

The relay contract is `RelayTransport` (`src/knitweb/p2p/relay.py`) together with the PHP relay.
`scripts/relay_server.py` follows it: `tests/test_relay_server.py` starts the script on a local port
and runs the daemon's relay client and a response check against the spec. `deploy/5mart/nginx.conf`
proxies `/api/relay/` to that script. `punch` and `status.php` are served by the PHP relay only.

## Not yet served

These have a library implementation and no HTTP route and no daemon request kind, so they are not
in the spec. When one is served, it is added to the spec as a minor version.

* Light-client finality proofs (`docs/LIGHT_CLIENT.md`, #455): a `finality-proof` request. Proofs
  are verified from the library and `web/lightnode.js`; no daemon request returns one yet.
* Signed query receipts and query fees (`docs/PLS_ECONOMICS.md` section 11, #457): `pulse node`
  does not use them yet.

## Not covered

* The wire kinds of `FabricNode` (`src/knitweb/fabric/node.py`), a library node that `pulse node`
  does not run, and the other pages of the `5mart.ml` bundle (`invite`, `faucet`, `feed`).
* Tooling and demos, which are not node interfaces: the devnet control ports (JSON lines on
  `127.0.0.1`, `tools/devnet/`), `scripts/chat_gui.py` and `knitweb.rts.webserver`. `pulse node` serves
  no HTTP status port.

Checkpoint traffic is covered: `checkpoint-sync`, `claim-request`, `slashing-evidence`, and
checkpoint votes, which travel inside an `attestation` request.

## Versioning rule

**v1 changes only additively.**

* Allowed in v1, as a new minor version (`info.version` `1.1.0`, `1.2.0`, ...): a new path, a new
  operation, a new optional request field, a new response field, a new wire `kind`, a new error
  `code`, a new enum value that a client may ignore.
* Not allowed in v1: removing or renaming a path, a field or a `kind`; changing a type; making an
  optional field required; changing the meaning of a value; changing a status code. That is a new
  document, `pulse-node-v2.yaml`, and `v1` stays as it was.
* Clients ignore fields they do not know, and treat an unknown `kind` or error `code` as an error
  to report, not as a crash.
* A patch version (`1.0.1`) changes only descriptions and examples.

## How the spec is kept true

`tests/test_openapi_spec.py` runs in CI. It validates the document with `openapi-spec-validator`
(the `test` extra) and compares it with the code in both directions: the kinds the daemon routes,
the PHP endpoint files and their `.htaccess` rewrites, the routes of the self-hosted and devnet
relays, the paths of the gateway, and the paths the Python clients post to. A route that exists in
only one of the two fails the job.

To change an interface: change the code, change the spec in the same pull request, and bump
`info.version` by the rule above. Install the check with `pip install -e ".[dev,test]"`.
