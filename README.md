# certifex-minimus-rs

[![CI](https://github.com/codeandsolder/certifex-minimus-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/codeandsolder/certifex-minimus-rs/actions/workflows/ci.yml)

**Browser-trusted HTTPS and normal DNS names for Tailscale-only localhost services — without a central traffic proxy or private CA.**

Certifex Minimus turns services such as `127.0.0.1:3000` into ordinary URLs such as `https://grafana.example.com`. Public DNS points the name at the node's Tailscale CGNAT address, the node terminates a normal ACME certificate itself, and traffic stays end-to-end on the tailnet.

It is deliberately small: Rust, Cloudflare DNS, ACME DNS-01 / Let's Encrypt, and Tailscale are the whole idea. `certifex-senex` is the central registrar/control plane; `certifex-iuvenis` runs on each service node.

## How it works

```text
browser on tailnet
      |
      | https://grafana.example.com
      v
public DNS: grafana.example.com -> 100.64.12.34
      |
      | Tailscale route, no central traffic proxy
      v
certifex-iuvenis on 100.64.12.34:443
      |
      +--> Host: grafana.example.com -> http://127.0.0.1:3000
      +--> Host: victoria.example.com -> http://127.0.0.1:8428
```

The DNS records are public, ordinary unproxied `A` records, but the destination addresses are Tailscale CGNAT addresses (`100.64.0.0/10`). A machine without the tailnet route cannot reach the services. Certificates are normal publicly trusted multi-SAN ACME certificates, so browsers do not need a private CA installed.

### Why this exists

- **Normal custom-domain URLs:** use `https://grafana.example.com`, not a special proxy hostname or a locally trusted CA.
- **Nothing public except DNS:** DNS-01 proves control of the name; the service itself remains reachable only through Tailscale.
- **No central data-plane bottleneck:** the registrar handles DNS and certificates, then browsers connect directly to the target node.
- **Tiny node configuration:** map labels to localhost ports; certificate issuance, renewal, DNS reconciliation, and hot reload are automatic.

## What each side owns

### `certifex-iuvenis` — node/data plane

- generates and retains the node P-256 private key locally;
- derives service FQDNs and the registrar endpoint (`certifex.<domain>:7443`) from a tiny TOML config;
- sends only a signed CSR, node ID, service names, and observed Tailscale IPv4 to the registrar;
- rejects certificate rollback;
- verifies public trust, validity, every requested DNS name, the exact SAN set, and leaf SPKI equality with the local private key before installing a generation;
- terminates TLS directly on the node's Tailscale address;
- routes by the original HTTP authority/`Host` to configured localhost ports;
- supports HTTP/1.1 and HTTP/2 ingress, streaming bodies, and HTTP upgrade/WebSocket tunneling;
- hot-loads new certificate generations for future handshakes without dropping existing connections;
- notices node config changes while running;
- treats an empty service set as full deregistration, removing the local serving certificate and
  generation while retaining the node private key for future re-enrollment.

If persisted certificate state is corrupt or no longer matches the private key, the node stays alive with TLS disabled, reports no usable installed generation, and lets the registrar repair it instead of getting stuck in a restart loop.

The node persists its certificate chain, SAN set and generation together in
`certificate.json`. TLS preparation and validation happen before this file is
atomically replaced; the in-memory acceptor is published only afterwards.
A restart never pairs a certificate with a separately updated generation.

**Upgrade from the split certificate files / v1 registration protocol:** the
registrar and nodes must be upgraded together. The new registration endpoint
is `/v2/register` and old clients receive an error instead of silently ignoring
the new response. Retain the node private key (`node-key.pem`) and the registrar
state. On first startup the new node requests the already issued certificate
from Senex without claiming an installed generation; it does not trust or
import the legacy `certificate.pem` / `certificate-generation` pair. Ensure the
registrar is reachable during this initial reconciliation, then remove the
unused legacy files after HTTPS verification. Subsequent restarts use the
atomic bundle offline. Do not copy a legacy generation onto new material.

### `certifex-senex` — registrar/control plane

- owns the Cloudflare DNS credential and the ACME account, not node private keys;
- publishes `certifex.<domain>` to its own Tailscale IPv4 when listening on the tailnet, so nodes never pin the registrar's address;
- reserves that hostname from node registrations;
- accepts only Tailscale IPv4 claims and rejects a remote registration whose TCP source address differs from the claimed address;
- only permits names below the configured base domain;
- keeps hostname ownership stable across restarts and rejects collisions between nodes;
- reconciles unproxied Cloudflare `A` records to the node Tailscale address and requires relinquished
  names to be removed before committing replacement node state;
- provisions all required ACME DNS-01 challenge records before validation, then removes challenge TXT records;
- stores the issued chain plus generation centrally so offline/rebuilt nodes can fetch it later;
- retains an inactive generation tombstone after full deregistration, preventing a crash between remote deregistration and local cleanup from turning the next enrollment into an apparent rollback;
- binds an active node ID to its CSR public key, so another tailnet peer cannot take over persisted hostname ownership by reusing the node ID;
- treats a changed CSR/SAN set under the same node key as requiring a new certificate;
- renews centrally while nodes may be offline;
- follows ACME Renewal Information (ARI), persisting a randomized point inside the CA's suggested renewal window; if ARI is unsupported it renews at two-thirds of certificate lifetime, and transient ARI failures retain the previous safe target while retrying ARI later.

## Node configuration

```toml
node_id = "laptop"
domain = "example.com"

[services]
grafana = 3000
victoria = 8428
```

This requests one certificate whose SAN set is exactly `grafana.example.com` and `victoria.example.com`, then routes those names to `127.0.0.1:3000` and `127.0.0.1:8428` respectively. The registrar endpoint is derived as `http://certifex.example.com:7443`.

Service names are relative DNS names below the configured base domain, so a node can publish `exits.waw` as `exits.waw.example.com`. The exact name `certifex` is reserved for the registrar. Wildcards are out of scope for v1.

### Atomic hostname handoff

A service hostname can move between Certifex nodes without first deleting its DNS record or exposing a TLS gap. The destination explicitly offers a handoff, every current source owner explicitly approves it, the registrar issues the destination certificate while DNS still points at the source, and only after the destination validates, installs, hot-loads, and explicitly acknowledges that prepared certificate does the registrar switch DNS and ownership.

1. Add the service to the destination node config, but leave the source config unchanged.
2. On the destination, run `certifex-iuvenis --offer-handoff` with the same `--config` and `--state-dir` used by its service. The command prints an `offer_id`, the source node IDs, and the hostnames that would move.
3. On each printed source node, run `certifex-iuvenis --approve-handoff <offer_id>` with that node's normal config/state paths. The command signs the source's current hostname set with its existing node key; approval is accepted only from the source node's registered Tailscale address and only while its current config still contains every hostname it is authorizing.
4. The destination's normal reconciliation loop obtains, validates, installs, and hot-loads the prepared certificate, then sends a dedicated handoff activation acknowledgment carrying the offer ID, prepared generation and SHA-256 digest of the exact PEM certificate chain. The registrar durably releases ownership from the source, assigns it to the destination, and updates the A record only after that acknowledgment.
5. After the commit, keep the source serving long enough for cached DNS answers to age out, then remove the moved service from the source config. Its next successful reconciliation replaces the old multi-SAN certificate without touching the destination's DNS record.

The offer is bound to the destination node ID, Tailscale address, requested hostname set, and CSR public key. Final approval rechecks the complete ownership set; once ready, the handoff reserves the destination's entire requested hostname set, including names that were free when the offer was created. Ready offers survive registrar restarts so a competing node cannot race the transfer. Inactive pre-activation offers expire after seven days without progress. Once the destination explicitly activates the prepared certificate, the registrar durably marks the handoff as committing before changing ownership or DNS; that recovery record does not expire until the idempotent commit finishes. A source that has approved a handoff is prevented from relinquishing the transferred name through ordinary config reconciliation until the destination activates it.

Handoff journals use explicit awaiting-approvals, approved, issuing, prepared and
committing phases. Issuing persists the ACME order URL before finalization and
the certificate chain before requesting renewal metadata. Recovery resumes
the recorded order rather than creating a second finalized order. Activation
requires the digest of the exact chain. A durable per-node generation
ledger reserves each new generation before issuance, including handoff
preparation; abandoned or expired transactions cannot recycle generations.
If an earlier committed chain is still usable after a prepared handoff
expires, it is republished under a higher generation without a new ACME
order. Upgrade Senex and Iuvenis together for this wire contract. Before upgrading a registrar from the earlier boolean/optional
handoff format, finish or explicitly abandon inactive offers with the old version
and verify that its handoffs directory contains no pending JSON records. Never
discard a committing journal. The new registrar rejects the old journal shape
rather than inferring a phase from ambiguous fields. Certificate generations
are positive integers on the wire and in all persisted records.

### Path fan-out services

A node can also publish one hostname that selects among multiple local TCP backends by URL path. This is useful for replica banks, test workers, sharded local services, or any other node-local set where creating one DNS name per backend would be needless.

```toml
[fanouts.workers]

[[fanouts.workers.files]]
path = "/inventory.json"
source = "/run/workers/inventory.json"

[[fanouts.workers.tcp_ranges]]
path_prefix = "/"
first = 1
last = 16
port_start = 9000
```

The example requests `workers.example.com`; `port_start` is the backend port selected by `first`. `GET /inventory.json` and `HEAD /inventory.json` serve the current file directly with `Cache-Control: no-store`. An HTTP/1.1 `CONNECT /7` opens `127.0.0.1:9006`; after the `200 OK` response the connection is a raw bidirectional TCP tunnel. File routes take precedence over TCP ranges. Backends remain loopback-only by design.

## Registrar startup

ACME defaults to Let's Encrypt **staging** on purpose.

```sh
CLOUDFLARE_API_TOKEN=... \
  certifex-senex \
  --domain example.com \
  --listen 100.64.0.1:7443
```

For production, prefer a secret file or systemd credential rather than an environment variable. The registrar resolves the token in this order:

1. `--cloudflare-token-file PATH`;
2. `--cloudflare-token-json-file PATH` (reads its string `value` field);
3. systemd credential `${CREDENTIALS_DIRECTORY}/cloudflare-token`;
4. systemd credential `${CREDENTIALS_DIRECTORY}/cloudflare-token-json`;
5. the environment variable named by `--cloudflare-token-env` (default `CLOUDFLARE_API_TOKEN`).

After an end-to-end staging issuance succeeds, switch to production explicitly:

```text
https://acme-v02.api.letsencrypt.org/directory
```

The Cloudflare token only needs access to read the target zone and create/update/delete DNS records in that zone.

## Deployment

Ready-to-adapt systemd units and example configuration live under [`deploy/`](deploy/README.md).

The units use:

- `DynamicUser=yes`;
- private state directories;
- systemd credentials for the Cloudflare token;
- a strict filesystem/kernel sandbox;
- no capabilities for `senex`;
- only `CAP_NET_BIND_SERVICE` for `iuvenis` so it can bind 443 without running as root.

### State durability and supported platform

Linux with a local filesystem supporting atomic rename, hard links and file/
directory synchronization is the supported deployment. Durable state replaces
files within the same directory and synchronizes the directory after publication.
Private node keys and ACME account credentials are initially published on Unix
through exclusively created mode-0600 temporary files and no-overwrite hard
links. The state directory must itself be private (as provided by the systemd
units). Non-Unix secret writers currently use ordinary file writes; they do not
provide equivalent atomic publication, no-overwrite or permission guarantees.
Do not use the non-Unix implementations for production until those guarantees
are implemented and tested.

## Security boundary

The registrar API itself is intentionally minimal and currently relies on the tailnet as the authenticated network boundary plus source-address matching. It should be reachable only over Tailscale (and ideally constrained with Tailscale ACLs/firewall policy); do **not** expose the registrar port to the public Internet.

A peer that is already trusted onto the reachable tailnet can attempt first registration of an otherwise-unclaimed service name. Active node IDs are bound to the public key in their first validated CSR, while hostname ownership is persisted and collision-checked, so a different peer cannot take over an existing registration merely by reusing its node ID. Full deregistration releases that key binding but retains only the last certificate generation as an inactive tombstone; a later enrollment may therefore use a new key without resetting generation numbering. v1 does not yet have a second application-layer enrollment secret or Tailscale identity API check.

The node still treats the registrar as untrusted with respect to private-key possession: it accepts a returned certificate only when the chain is publicly valid, the SAN set is exactly what the node requested, and the leaf public key matches the private key that never left the node.

## Tested paths

The proxy path has been exercised on a real Tailscale node with:

- HTTP/2 client ingress translated to HTTP/1.1 localhost origin traffic;
- preservation of the external `Host`/authority, `X-Forwarded-{Host,Proto,For}`, and `X-Real-IP`;
- unknown-host isolation (`404`);
- RFC hop-by-hop header stripping;
- a real `101 Switching Protocols` upgraded byte stream tunneled in both directions;
- hot certificate state loading and recovery from an intentionally mismatched persisted key/certificate.

CI runs the workspace's pinned Rust toolchain, strict policy, instrumented
debug tests (including LLVM coverage artifacts), release regression tests and
an isolated Linux release resource probe.

### Resource baseline

Reproduce the loopback probe on Linux with:

```sh
cargo test --locked --workspace --all-features --release proxy_resource_probe -- --ignored --nocapture --test-threads=1
```

[Baseline run (2026-12-12)](https://github.com/codeandsolder/certifex-minimus-rs/actions/runs/49025208538),
with 128 simultaneous connections per workload:

| Workload | Process RSS (KiB) | Open descriptors |
| --- | ---: | ---: |
| No connections | 10,304 | 11 |
| Stalled TLS handshake | 13,328 | 267 |
| Idle established TLS | 14,364 | 267 |
| TCP tunnel | 20,416 | 523 |

The process includes both endpoints; the proxy itself needs one descriptor
per frontend connection and a second for each live TCP tunnel. The probe
checks that the descriptor count returns to baseline after each workload.
RSS includes allocator retention and is not an upper bound: a busy tunnel can
touch both 64 KiB relay buffers, in addition to TLS, HTTP and kernel socket
state. Budget for those buffers and the process's descriptor limit separately.
Do not infer a production-wide connection cap from this idle loopback sample.
Use the same probe when changing transport buffering or task ownership.
