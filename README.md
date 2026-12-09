# portman

A local-dev daemon for macOS (and, experimentally, Linux). It gives your containers and host apps real hostnames with wildcard DNS, proxies HTTP/TLS to them, routes traffic to container IPs directly, and can supervise the host services you declare in a per-repo `portman.toml`.

The short version: label a Docker container with `dev.portman.host=myapp.test` and `dev.portman.port=3000`, and `http://myapp.test` works in your browser. No port-forwarding, no `/etc/hosts` edits. Put a `portman.toml` in a repo and `portman up` starts that stack in dependency order, restarts crashes, composes each service's environment from declared sources only, pulls secrets through machine identities, and shows logs and resource gauges in the CLI, a TUI, and a web dashboard.

portman exists because OrbStack's networking is genuinely nice, and I wanted those conveniences while running colima. OrbStack bundles them with its own container runtime; portman is just the networking and supervision glue, so it works with whatever runtime you already use (colima, lima, Docker Desktop, native Docker on Linux). It also grew into a replacement for the foreman/overmind/pitchfork layer, since the same daemon that owns the routes can own the processes behind them.

## What it does

1. **Automatic DNS.** A container labelled `dev.portman.host=myapp.test` resolves as soon as it starts, and stops resolving when it stops.
2. **No port-forwarding.** On macOS, a WireGuard-based bridge makes container IPs routable from the host, so you reach the container's own port. On Linux the kernel already does this.
3. **Host services too.** Apps running directly on the host (Rails, Node, your own binaries) get the same hostnames, TLS, supervision, and visibility as containers.
4. **A dashboard.** Everything that's running, where it routes, and what it's consuming, at `http://portman.localhost`.

## Quickstart

### Containers

```bash
brew install MortenHusted/tap/portman
portman install            # wires up the system daemon (sudo)
portman tld add test       # manage the .test TLD (writes /etc/resolver/test)
portman bridge mode docker && portman bridge enable   # macOS: route container IPs

docker run -d -l dev.portman.host=myapp.test -l dev.portman.port=80 nginx
open http://myapp.test
```

### Host services

In any repo, declare the stack once:

```toml
[service.web]
run = "bin/rails server -p 3000"
port = 3000
host = "myapp.test"        # DNS + proxy route derives from this
depends = ["db"]

[service.db]
run = ["postgres", "-D", "data"]
port = 5432
mode = "tcp"
```

```bash
portman up          # start in dependency order, wait for readiness
portman logs web -f # live tail
portman down        # stop the repo's stack
```

`http://myapp.test` now reaches your Rails server. The daemon restarts it if it crashes, and it shows up in the TUI (`portman tui`) and dashboard with CPU/memory gauges next to your containers.

## Install

Three ways to get the binaries; all of them are followed by `portman install`, which wires up the system service (a root LaunchDaemon on macOS, a systemd unit on Linux). `portman install` works from installed binaries — no checkout needed.

```bash
# Homebrew (macOS and Linux)
brew install MortenHusted/tap/portman

# Shell installer
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/MortenHusted/portman/releases/latest/download/portman-installer.sh | sh

# From source (needs a Rust toolchain — rustup, or mise via `mise install`)
git clone https://github.com/MortenHusted/portman && cd portman && cargo build --release -p portman
```

Optional extras: a Docker runtime if you want container routing, and [`mkcert`](https://github.com/FiloSottile/mkcert) if you want local TLS.

To upgrade, run `portman install` again. In a checkout, build first and run the binary that you built. The `portman` on your `PATH` is still the old version, and it restarts the daemon the way that version did.

```bash
cargo build --release -p portman && ./target/release/portman install
```

The install restarts the daemon, and the daemon stops every supervised service when it stops. Before the restart, the install asks the daemon which services are up and names them. After the restart, it starts the same services on the new daemon. A service that was down stays down, unless a service that the install starts depends on it. The daemon then starts that dependency too, and the install names it.

The install waits up to 30 seconds for the new daemon to answer, up to 30 seconds for its answer to the start request, and then up to 120 seconds for the services to get ready. It prints the services that are ready again. For each service that it knows is not ready, it prints the reason and the command that starts the service. For a service that the daemon tried to start, the reason is the state of the service and the detail that the daemon gives for that state. A service that still waits for a dependency after 120 seconds has no detail, so its reason is only `still pending after 120s`.

```text
the restart of the daemon stops these services: api, jobs, web
starting them again on the new daemon…
started again: api, web
started as a dependency: db
could not start jobs again: failed (process exited (exit status: 1) before becoming ready). Run `portman up jobs` in /Users/dev/acme/shop.
```

When the first attempt to start a service fails, the daemon tries again and the install waits for that second attempt. When the second attempt fails too and the restart policy allows another, the install stops waiting for that service. The install ends when it waits for no service, and it then prints the state that each service has at that moment. A service that is ready is listed as started again. A service that the daemon gave up on is listed as `failed`. For a service that the daemon still retries, the install prints the reason, says that the daemon tries again as its restart policy allows, and gives the command to run if the service ends as `failed`.

A service that does not start does not fail the install. In four cases the install cannot do its part, and it says so:

- The old daemon gives no answer within 3 seconds. The install cannot name the services, and it restarts the daemon without a record of them.
- `launchctl bootstrap` on macOS or `systemctl restart` on Linux fails. The install fails too, and it prints the `portman up` command for each service that was up.
- The new daemon launches and gives no answer within 30 seconds. The install succeeds. For each service that was up, it prints that the new daemon did not answer, and the command that starts the service.
- The new daemon stops answering once the install has sent the start request. The install cannot tell which services started. It names them and says to run `portman status`.

### macOS

```bash
portman install          # installs binaries + root LaunchDaemon, builds the bridge setup image
portman tld add test
portman dashboard        # opens http://portman.localhost
```

`portman uninstall` removes the launchd service and binaries, and what the bridge left in Docker. portman's data dir (`~/Library/Application Support/portman`) holds `static.json`, `tls.json`, `certs/`, and, for the service runner, `services.json` (definitions + desired state), `logs.db` (captured service output), and `credentials.json` (secrets-provider machine credentials, 0600). Delete it yourself if you want a clean slate.

### Linux (experimental)

Requires systemd and (recommended) systemd-resolved. Docker is needed only for container routes. The daemon starts without it and connects when a Docker socket appears. Container IPs are natively routable, so there is no bridge; DNS and proxy work the same way.

```bash
portman install          # builds binaries and installs a systemd unit
sudo portman tld add test
portman dashboard
```

TLD registration writes a portman-managed drop-in under `/etc/systemd/resolved.conf.d/` and restarts `systemd-resolved` (reload does not re-read drop-ins). There's a step-by-step walkthrough in [`docs/install-linux.md`](./docs/install-linux.md). CI runs an end-to-end job on Ubuntu (install, resolved integration, proxy, service runner, container routing), but Linux has had much less real-world use than macOS. Expect rough edges and please file what you hit.

## Security model

Local-dev networking needs privileges. Here is exactly what portman takes and why:

- The daemon runs as root (a LaunchDaemon on macOS), because binding `:80`/`:443` and owning the bridge requires it. Supervised services are spawned as your login user, never as root, each in its own process group with a hermetic environment.
- The CLI performs the privileged filesystem writes (`/etc/resolver/<tld>`, launchd plists) via explicit `sudo`, with marker checks so portman only ever overwrites files portman wrote. A resolver file managed by something else (a VPN's split-DNS, say) is a refusal, not a clobber.
- TLD registration is opt-in per TLD. A container label under an unmanaged TLD is ignored with a warning rather than silently reshaping your DNS. `.localhost` is the exception: the operating system already resolves it to loopback, so HTTP routes such as `app.localhost` need no resolver install.
- The IPC socket (`portman.sock`) is mode 0660 and peer-credential-gated to root and the owning user. The dashboard binds loopback only and validates Host/Origin.
- The dashboard's `/api/*` routes require a bearer token (0600 in the daemon's data dir, owned by your login user). Loopback keeps the network out, not other local processes, and those routes read captured logs and write repo config. `portman dashboard` passes the token to the browser; scripts send `Authorization: Bearer $(cat …/dashboard-token)`. `--dashboard-auth=false` turns it off for development.
- Secrets never live in repo config. `portman.toml` carries provider coordinates only; machine credentials (Infisical universal-auth, 1Password service accounts) and the local vault (`portman secrets set KEY`) are stored 0600 in the daemon's data dir, written from stdin or the dashboard's Secrets panel. Values are write-only: no IPC request, API route, or page ever returns one — listings show key names, whether a value is set, and which `[secrets.*]` blocks reference it.
- Values portman hands a service are masked in that service's captured output before it is stored, so the log store never becomes a second copy of a secret. Exact-value matching, so a value the service transforms before printing is not caught.
- Optionally, `scripts/setup-sudoers.sh` installs a narrow NOPASSWD sudoers fragment so `portman install` runs unattended. Read it before installing it; nothing requires it.

## Service runner (`portman.toml`)

Declare host services in a committed `portman.toml` at your repo root. A gitignored `portman.local.toml` beside it overlays personal changes as a field-level patch: a local `[service.<name>]` only needs the fields it changes, and everything it omits keeps the committed value. The patch is per field, not per element, so a collection field the overlay mentions (`env`, `env_files`, `depends`, `secrets`, `groups`) replaces the committed value wholesale. A service only the local file declares must carry `run`. Either file alone is valid.

```bash
portman up            # sync config, start in dependency order, wait for readiness
portman status        # daemon status + every supervised service
portman status --repo # only this repo's services
portman logs web -f   # live tail (also in the TUI [4] panel and the dashboard)
portman down          # stop this repo's stack
portman down --forget # stop and remove this repo's synced definitions
portman down --forget --root /old/worktree # forget a moved/deleted checkout
```

After a reboot or daemon restart, synced services stay **down** until you start them (`portman up`, `portman start <name>`, or the dashboard). To have the daemon relaunch whatever was running when it stopped, set `PORTMAN_AUTOSTART_SERVICES=true` (or pass `--autostart-services=true`) in the daemon's environment. Orphaned processes from an unclean daemon exit are reclaimed either way. An upgrade with `portman install` differs. It starts the services that were up, as [Install](#install) describes.

The dashboard's inspector has the same two forgets as buttons: **Forget** drops one service, **Forget root** drops everything its config root owns.

The full field set:

```toml
[service.web]
run = "bin/server --config conf/dev.toml"   # string (shell-split, no shell) or argv array
dir = "app"              # working dir, relative to this file (default: repo root)
port = 3000              # the port the service listens on
host = "web.test"        # optional: derive the DNS/proxy route while the service is up
mode = "http"            # "http" (default, proxied by Host header) or "tcp"
ready_port = 3000        # readiness gate (default: `port`); or ready_delay_ms = 500
depends = ["db"]         # started first, gated on their readiness
retry = true             # true = restart forever (default), false = never, N = max retries
stop_grace_ms = 5000     # SIGTERM → SIGKILL grace
env_files = ["deploy/base.env", ".env"]     # applied in order, later wins
env = { RAILS_ENV = "development" }         # inline env — the last (winning) layer
secrets = ["myapp"]      # [secrets.<name>] blocks to pull from
secrets_optional = true  # provider failure ⇒ start from env_files only, flagged in status
watch = ["dist/bin/server", "conf/*.toml"]  # respawn when these change (relative to `dir`)
watch_mode = "poll"      # "poll" (default) or "native" (FSEvents/inotify)
watch_debounce_ms = 500  # quiet period after the last change before respawning
groups = ["backend"]     # free-form tags for dashboard grouping (default: the repo's directory name)

[service.db]
run = ["postgres", "-D", "data"]
port = 5432
mode = "tcp"

# Provider coordinates only — machine credentials live in portman's own
# 0600 store, never in repo config:
#   portman secrets set-infisical --client-id <id>     # secret read from stdin
#   portman secrets set-op                             # token read from stdin
[secrets.myapp]
provider = "infisical"                       # "1password" with a `refs` table, or "local"
url = "https://secrets.example.com"          # self-hosted or cloud
project_id = "…"
environment = "dev"
paths = ["/apps/myapp", "/shared"]           # first path wins on duplicate keys
# api_version = "v4"                         # default "v3" (works on self-hosted)
# mode = "cli"                               # fall back to `infisical export`

# The local vault — values portman keeps itself, set once per machine with
# `portman secrets set GITHUB_TOKEN` (value from stdin) or in the dashboard's
# Secrets panel. A block names exactly which keys it yields, so a vault shared
# by every repo still produces hermetic envs. `portman secrets list` shows
# which keys are set and which a synced block references but nobody has set.
[secrets.mine]
provider = "local"
keys = ["GITHUB_TOKEN", "OPENROUTER_API_KEY"]

# [secrets.op]
# provider = "1password"
# [secrets.op.refs]
# API_KEY = "op://vault/item/field"          # resolved via `op` + service-account token
```

`[secrets.<name>]` blocks are referenced by name from a service's `secrets = [...]` (values land in its env) and from an `[egress.<name>]` route (one key is attached as a request header). A block does not have to live in the repo: the dashboard's **Secrets** page defines daemon-global blocks (local key allowlists, 1Password `op://` mappings, Infisical coordinates) that every repo can reference by name, so a mapping used by three repos is declared once. Block names are global like service names — a repo block and a global block with the same name are refused at `portman up`. For a `local` block, an egress `key` must be in the block's `keys`; that is checked when the config loads if the block is in the same file, otherwise at `portman up`, and never as late as proxy time.

The dashboard has two pages: **Overview** (services, containers, routes, inspector) and **Secrets** (blocks, provider credentials, the local vault). `portman secrets list` prints the same picture in the terminal.

### Authenticated egress (`[egress.<name>]`)

An egress route is a local hostname that proxies to an **external** upstream
with a credential attached — the caller never holds the value. This is the
same shape as an authenticated reverse proxy in front of a REST API: a local
process that can reach the hostname gets an authenticated request without the
token ever entering its environment, a config file, or a log.

```toml
[secrets.github]
provider = "1password"
[secrets.github.refs]
TOKEN = "op://dev/github/token"

[egress.github]
host = "github.api.test"          # local hostname (managed TLD or .localhost)
target = "api.github.com:443"     # external upstream host:port
secrets = "github"                # [secrets.<name>] block the value comes from
key = "TOKEN"                     # key within that block
# header = "Authorization"        # default
# format = "Bearer {value}"       # default; must contain {value}
# upstream_host = "api.github.com" # Host header the upstream sees (default: target hostname)
tls = true                        # required unless target is the local machine
```

Calling `curl http://github.api.test/user` forwards to `api.github.com` over
TLS as `Authorization: Bearer <token>` with `Host: api.github.com`; the
caller's own auth headers are stripped first, so the injected credential is
the only one that arrives. Routes are reached over plain `http://` on `:80`
— portman originates TLS to the upstream itself; the `:443` listener refuses
egress hosts.

Semantics worth knowing:

- **The credential is resolved at proxy time**, per request, through the
  same secrets cache services use, and registered with the log masker. If
  the block, key, or value is unavailable (or the value resolves empty), the
  route refuses with `502` before connecting — it never forwards
  unauthenticated.
- **TLS is required for non-loopback targets.** Sending a credential
  cleartext across a real network boundary is refused at config load, not
  just discouraged. Loopback targets (e.g. a local mock) may set
  `tls = false`.
- **Legacy routes do not authenticate callers.** Set `require_caller_token = true`
  to require a scoped grant, or use managed broker mode below to enforce grants
  for every egress route. In all modes Portman refuses
  *cross-origin* callers: a browser page from another site (`Origin` /
  `Sec-Fetch-Site: cross-site`) gets `403` before the credential is
  resolved, mirroring the Start-button guard.
- Route names are global like service names (a second repo claiming the
  same name is refused), and the `host` must sit under a managed TLD or
  `.localhost`, like service routes. A changed `host` releases the old hostname; removing the
  block unregisters the route on the next `portman up`. A wildcard `host`
  (`*.api.test`) works like static-rule wildcards: the credential is
  attached for every one-label subdomain, always to the same `target`.

### Managed credential broker

`portman-daemon --managed-broker` requires caller grants on **every** egress
route, even when repo config omits `require_caller_token`. Use this mode for
sandboxed agents. No Docker installation or daemon is required in this mode;
container discovery, events, resource sampling and netbridge are disabled.
It requires service-free daemon state and authenticated
control access: service syncs with definitions, watchers, native service starts,
Docker starts and pitchfork starts are disabled. Existing supervised services
must be stopped and forgotten deliberately before switching modes. A durable marker
prevents this version from reopening managed state in legacy mode. Managed route
sync and restore also persist `require_caller_token = true`. Pre-feature binaries
do not understand these controls and **must not** be run against managed state;
the trusted launcher must pin a compatible binary and check status capabilities. General
outbound network access is unchanged.

A trusted controller generates a random 256-bit token, retains/delivers it
outside argv and logs, and sends its lowercase SHA-256 digest over the existing
Unix IPC protocol. Control requests in managed mode use this envelope:

```json
{
  "kind": "authenticated",
  "token": "<host-only dashboard admin token>",
  "request": {
    "kind": "issue_egress_grant",
    "grant_id": "agent-run-unique-id",
    "host": "qwen.localhost",
    "token_sha256": "<64 lowercase hex characters>",
    "expires_at": 1800000000,
    "expected_route_revision": "<revision from authenticated list_egress_routes>"
  }
}
```

Fetch `list_egress_routes` through the authenticated control envelope to obtain
exact host references and opaque revisions, without upstream addresses or secret
locators. Issuance rejects any revision other than the one selected by the owner.
The exact-host route must already exist; protected wildcard routes are not supported.
The grant binds its exact host, upstream target
and credential spec; editing the route invalidates the old grant. The issue
request is idempotent only for identical parameters and unchanged route. Expiry
is an absolute Unix timestamp in seconds, with no renewal operation. The broker
persists its observed clock high-water mark and compares live time with monotonic
elapsed time. Rollback denies grant use and issuance, including after restart,
until time catches up; revocation remains available. This detects rollback below
previous observations, not unobservable clock changes while the machine is off.
`revoke_egress_grant` takes `grant_id`; revocation is terminal and works before
issuance too. New runs receive new IDs and tokens. Previously admitted upstream
requests are not cancelled by revocation.

The agent sends exactly one `Authorization: Bearer <route-token>` header.
Missing, wrong, duplicate, expired or revoked grants receive 403 before provider
secret resolution or upstream connection. Conflicting `Proxy-Authorization`,
`X-Api-Key` and `Api-Key` headers are rejected on protected routes. The proxy
strips caller authorization and injects the provider credential. Provider SDKs
must therefore support the selected route and bearer configuration; an SDK that
only sends a provider-specific key header needs a separate adapter.

Only digests and metadata are persisted in `egress-grants.json` (0600). Missing
or corrupt grant state denies requests; failed state writes fail issuance or
revocation. Security state acknowledges only after both file and directory fsync;
a failed clock-state write also denies the request. `Status` reports `managed_broker` and `egress_grants_version: 1` so
controllers can reject unsupported brokers. Managed brokers also report
`inference_provisioning_version: 1`: credential writes and route-only
`SyncServices` replacements (including empty-root removal) acknowledge only
after durable persistence. Failed writes retain the previous in-memory state
and can be retried. Both `127.0.0.1` and `::1` HTTP listeners bind the same port
before managed IPC starts; failure to bind either prevents startup. Regular
unmanaged listeners retain their existing behavior.

Controllers provisioning a route and key together use managed-only
`install_inference_route` (`root`, `name`, `key`, write-only `value`, `route`)
and `remove_inference_route` (`root`, `name`, `key`, `host`). The hostname must
be `<name>.localhost`; the route names the same local block and key. Existing
root, block, hostname and key ownership must agree before either store changes.
An unclaimed preexisting key or changed installed route is a conflict, never an
overwrite. These commands serialize with ordinary route and credential writes.

Install durably records route/block ownership before the credential. Removal
durably deletes the credential before discarding ownership. An interrupted
operation can therefore be retried without claiming or deleting a foreign key;
success is returned only after both stores are durable. Controllers must revoke
route grants before removal. Repeated removal of absent owned state succeeds.
The managed `unset_local_secret` command also treats an absent key as success;
its unmanaged CLI behavior still reports a missing key.
 To use the regular CLI against a
managed broker, set `PORTMAN_MANAGED_BROKER=true`; it reads the existing dashboard
admin token file and wraps IPC requests. Never give that admin token to agents.

This is possession-based route authorization, not process identity. The
sandbox must deny access to Portman's state, credential files, admin token and
other workspaces' route tokens. All administrative IPC additionally checks the
admin token, even for same-UID callers. A permitted agent can share its own route
token; protecting files alone does not prevent that. Calls can use the entire
configured upstream route; endpoint/method restrictions are not implemented.

A few semantics worth knowing before you rely on them:

**Environments are hermetic.** A service's env is a minimal base (fixed PATH, HOME, USER, TMPDIR) plus only the declared sources. Nothing is inherited from the daemon, your shell, mise, or ambient `.env` files. Composition is deterministic: base, then `env_files` in order, then secrets providers, then inline `env`, later wins. A missing `env_file` is a config error: the service lands in `failed` without retrying, until the next `portman up`. A service whose dependency has failed shows `failed` too, naming the dependency, and starts on its own once that dependency comes back. A secrets-provider outage retries under the restart policy if it looks transient, or fails the service on auth rejection, unless `secrets_optional` opts into the env-files-only fallback (flagged in `portman status`).

**Watch means an intentional respawn, not a crash.** A service that declares `watch` respawns when any of those paths changes; rebuild the binary and portman cycles it. A watch hit spends no restart budget, skips pending backoff, and revives a service that had reached `Failed`. The one state it won't act on is a service you stopped yourself: `portman down` is sticky until you bring it back up. `poll` is the default backend because builds replace their output by rename, which native watchers follow to the old inode. Polling compares mtime at whole-second resolution, so use `native` if you need finer.

**Supervision survives the daemon.** Services run as your login user in their own process group and restart with exponential backoff. Desired state persists across daemon restarts; orphaned process groups from an unclean daemon exit are identity-checked, terminated, and respawned, never adopted. Captured stdout/stderr lands in a queryable store with retention. Service names are global across repos, and the `host` field accepts managed TLDs or resolver-free `.localhost` names exactly like `portman add`.

## Static rules and wildcards

Anything not in a `portman.toml` can still get a hostname:

```bash
portman add myapp.test 127.0.0.1:3070        # HTTP, routed by Host header
portman add admin.localhost 127.0.0.1:9000   # HTTP, no `portman tld add` needed
portman add db.test 172.17.0.2:5432 --tcp    # TCP, dedicated loopback front
portman add api.test 127.0.0.1:9000 --project acme   # joins the dashboard's project filter
portman remove myapp.test
```

`.localhost` routes are HTTP-only. The operating system fixes every name in
that namespace to loopback, which is exactly where Portman's Host-routing
proxy listens; it cannot supply the distinct loopback fronts TCP mode needs.
Portman's own protected built-in route uses the same mechanism:
`http://portman.localhost` proxies to the dashboard.

A rule can cover a whole label with `*`, so a fleet of names reaches one backend without registering each:

```bash
portman add "*.demo.acme.internal" 127.0.0.1:3070   # quote it — the shell eats bare *
portman add ingress.acme.internal  127.0.0.1:3070
```

`1.demo…`, `7.demo…` and anything else under that label now resolve, and the backend sees the `Host:` it was sent, so a host-routing gate behind portman keeps doing its own dispatch exactly as it would behind real DNS. Matching follows DNS and RFC 6125 rather than glob habits:

- One label, leftmost only. `*.demo.test` covers `1.demo.test`, but not the apex `demo.test` and not `a.b.demo.test`.
- Exact beats wildcard, and the longest matching wildcard wins: `*.demo.acme.internal` outranks `*.acme.internal`.
- HTTP mode only. TCP entries need a dedicated loopback front per hostname, which a pattern can't supply; `--tcp` with a wildcard is rejected rather than half-working.

## TLS

Portman prefers hybrid X25519 + ML-KEM-768 for its inbound and outbound TLS key exchange, including Infisical connections. Peers that support only classical key exchange can still connect. Local HTTPS continues to use mkcert certificates.

TLS is configured per TLD, backed by [`mkcert`](https://github.com/FiloSottile/mkcert)'s local CA:

```bash
mkcert -install                    # once: trust the local CA in your browsers
portman tld add test --tls mkcert  # every hostname under .test gets HTTPS
```

Certs are issued automatically as hostnames appear, including one wildcard cert per wildcard rule, so the cert covers exactly what the route covers. mkcert has an inherent limit worth knowing: the CA lives in your trust store, so container-to-container HTTPS needs the CA mounted into each container. A Let's Encrypt DNS-01 mode for real domains is designed but not yet implemented.

The proxy terminates TLS and speaks plain HTTP to the backend, so every request it forwards carries `X-Forwarded-Proto` (`https` on `:443`, `http` on `:80`) and `X-Forwarded-For`. Frameworks that read them (Rails, Django, Phoenix, …) see the scheme the browser used, so CSRF origin checks, `request.ssl?`-style checks, and generated URLs come out right without configuration. A client-supplied `X-Forwarded-Proto` is replaced, not trusted; the header lands on every request of a keep-alive connection, and WebSocket upgrades still pass through untouched.

## Containers calling the host

For host services from inside a container, Docker's normal callback name works: `host.docker.internal:<port>`. On macOS with the native bridge enabled, portman also exposes container-facing DNS/HTTP/TLS on `192.168.99.1`. See [`docs/release-readiness.md`](./docs/release-readiness.md).

## Containers resolving portman names

A container does not resolve portman hostnames by default. On macOS, while the native bridge is enabled, portman runs a DNS forwarder in the Docker VM at `192.168.99.129`. To make a container resolve portman hostnames, give it that address as its resolver:

```yaml
services:
  api:
    image: acme/api
    dns: [192.168.99.129]
```

With `docker run`, pass `--dns 192.168.99.129`.

The forwarder sends only names under your managed TLDs to portman. Every other name goes to the resolver that the VM already uses, and the container gets that resolver's answer, with the two differences that the next paragraph names. A name under a managed TLD that portman does not hold also goes on to the VM's resolver, and `host.docker.internal` never goes to portman. A lookup over TCP is the exception. The forwarder then asks portman only, and a name under a managed TLD that portman does not hold gets `REFUSED`. A resolver turns to TCP when the answer does not fit in a UDP packet, so this affects a name with a large record set under a managed TLD that is a real domain. portman changes nothing in `/etc/resolver` or in the Mac's own name resolution for this.

An answer does not come through when the VM's resolver fails a lookup with `SERVFAIL` or `REFUSED` ([issue 50](https://github.com/MortenHusted/portman/issues/50)). The forwarder then sends the container no answer over UDP, and the lookup ends in the client's own timeout. A client that returns such an error at once notices the wait. Measured on colima with Docker Engine 29, `getent` in a Debian container returns at once without the forwarder. Through the forwarder it returns after 8 s on a compose network, where Docker's own resolver sits between the container and the forwarder. It returns after 10 s with `docker run --dns 192.168.99.129` on the default bridge network, where the forwarder is the container's resolver itself. `dig` gives up after 15 s. A client that waits out a failed lookup by itself notices nothing. `getent` in an Alpine container takes 5 s either way. A lookup that the VM's resolver answers, with an address or with `NXDOMAIN`, is not affected, and over TCP the error comes through. The second difference is a flag. The forwarder does not pass on the `ad` flag that a validating resolver sets on a DNSSEC answer. The records of that answer are the same.

The forwarder keeps no answer, as Docker's own resolver keeps none. A hostname that you register resolves to portman at the next lookup, whatever the VM's resolver answered for that name before.

HTTP routes need no extra network. Their names resolve to portman's proxy at `192.168.99.1`, which a container on a compose network reaches without joining another network.

A TCP route resolves to the address of its target. When that target is a container on the `portman` network, registered at its address there, another container connects to the route by name only when it also joins the `portman` network, because Docker blocks traffic between two bridge networks:

```yaml
services:
  api:
    image: acme/api
    dns: [192.168.99.129]
    networks: [default, portman]

networks:
  portman:
    external: true
```

Joining the `portman` network does not make a TCP route to any other target reachable. For a TCP service on the host, keep using `host.docker.internal:<port>`.

`portman tld add` and `portman tld remove` make portman replace the forwarder with one for the new set of TLDs. Lookups through the forwarder fail for the moment that this takes. An upgrade from portman 0.1.7 replaces the forwarder once in the same way, when the bridge next comes up.

### When portman is down

The forwarder keeps running when the daemon stops or the bridge is down. Its restart policy is `always`, which asks the engine to start it again after a VM restart. The times below are prototype measurements, taken on colima with Docker Engine 29 from a `dnsmasq` with the same two upstreams for a managed TLD and the first of them down.

| Lookup | While portman is down |
|---|---|
| A name outside your managed TLDs | Resolves as before, with no added delay. |
| `host.docker.internal` | Resolves as before, with no added delay. |
| A name under a managed TLD | Takes 5 to 9 s. The forwarder waits for portman before it asks the VM's resolver, which holds no portman hostname. |

`portman bridge disable` removes the forwarder together with the `portman` network, and prints a line that names the forwarder. A container that still has `192.168.99.129` as its only resolver then resolves no name at all. Remove the `dns` line from that container, or enable the bridge again. A compose project that names `portman` as an `external` network fails to start while the network is gone. The engine keeps the network while a running container is attached to it. portman still removes the forwarder, and if that fails it tries again at the next `portman bridge disable`.

When Docker is not running at the time of the disable, `portman bridge disable` says that portman has not removed the forwarder and the network. portman removes them once Docker runs again, also when the daemon restarted in between. It first waits until Docker has been connected for 10 s, for the reason given below. Enabling the bridge again ends that.

When Docker runs and gives no answer, as a VM that froze does, portman waits 20 s for the engine in each step of the bridge, and 50 s in a start. `portman bridge disable` then ends in 20 s, or in up to 30 s when no bridge of this daemon is up and Docker connected less than 10 s before. It says `the container engine gave no answer within 20 s`. A disable that arrives while a start is in flight waits for that start first. portman removes the forwarder and the network when it next connects to Docker, or at the next `portman bridge disable`. For as long as something holds that removal up, `portman status` and `portman bridge status` print a line that says what.

portman removes the forwarder and the network only while no other program holds UDP port 51820, the port of the bridge. A second portman daemon on the same engine holds it while its bridge is up, and that bridge runs on the same forwarder and network. A disable that finds the port taken leaves both in place, says so, and does not try again by itself. Run `portman bridge disable` again when the port is free, or remove them by hand: `docker rm -f portman-netbridge-dns` removes the forwarder, and `docker network rm portman` the network.

portman cannot tell which daemon the forwarder and the network belong to. It can only tell whether a bridge holds the port. So what a disable or a new Docker session leaves for a daemon to remove, while no bridge of that daemon runs, waits until Docker has been connected for 10 s. By then a second daemon that wants its bridge has started it and holds the port, and portman leaves the forwarder and the network in place. A `portman bridge disable` in those first 10 s then waits for the rest of them before it removes anything. Two things do not wait, because the daemon holds the port itself while it does them. The stop of its own running bridge removes the forwarder and the network at once. The start of a bridge after `portman bridge enable` replaces a setup container that an earlier bridge left. The 10 s cover a second daemon that reaches Docker at the first socket it tries. Each socket of another container engine that takes a connection and answers nothing costs that daemon 3 s more. Two cases stay open. In both the second daemon wants its bridge and does not hold the port at the moment when the first daemon removes: its start failed and waits for its retry, or the daemon itself restarts or is upgraded. The first daemon then removes the forwarder and the network, unless a running container is attached to the network, and the second daemon creates both again at its next start.

The daemon saves whether the bridge is on, and what a disable still owes, in `netbridge.json` in its data directory. When that write fails, the daemon carries out what you asked and tries the write again each time its bridge loop wakes. Its log then has one warning for each try, and two for each bridge command. A daemon that restarts before a write succeeds starts from the older file. A bridge that you disabled then comes up again, and the removal that it owed is forgotten. A bridge that you enabled stays off, and a removal that an earlier disable owed runs 10 s after Docker connects and takes the forwarder that the bridge ran on. A removal that had ended runs once more, still only while no other program holds the port.

`portman uninstall` stops the daemon and then removes what `portman bridge disable` removes: the forwarder, the bridge's setup container, and the `portman` network unless a running container is attached to it. It removes only what carries portman's labels, and it does not change whether the bridge is on for the next install. As after a disable, a container that still has `192.168.99.129` as its only resolver then resolves no name, until portman is installed again. The uninstall completes also when it cannot remove them. It gives Docker 35 s for the removal. In three cases the uninstall prints the commands that remove the forwarder and the network, `docker rm -f portman-netbridge-dns` and `docker network rm portman`. Docker gives no answer in that time. Another process holds the bridge's UDP port, or Docker refuses a removal. Or Docker is not running, and the bridge is enabled or a disable still owes its removal. When Docker is not running, the bridge is not enabled and no disable owes a removal, it prints nothing about the forwarder.

The two `docker` commands go by name. portman itself removes a forwarder or a network only when it carries portman's labels and no other process holds the bridge's UDP port. The commands check neither. Do not run them while another portman daemon runs a bridge on the same engine, because they would remove that bridge's forwarder and network.

### Check the forwarder

`portman doctor` prints one `dns forwarder` line. For a forwarder that runs while the bridge is up, it starts a short-lived container that looks one registered hostname up through `192.168.99.129`, and prints the answer. It looks no name up when every registered hostname is a wildcard or is under `.localhost`.

The forwarder needs a setup image that has `dnsmasq`. An install from before this feature has an image without it. The bridge then works as before, and `portman doctor` reports the forwarder as unavailable. Run `portman bridge prepare` to build the current image. A bridge that is up then gets the forwarder within a minute.

The image that portman 0.1.7 built has `dnsmasq` 2.90. Through it, a query that carries a DNS cookie, as `dig` sends it, gets `REFUSED` for a name under a managed TLD that portman does not hold. `portman doctor` reports such an image as `setup image: older than this portman`. `portman install` builds the current image and restarts the daemon, and the daemon replaces the forwarder when the bridge comes up. `portman bridge prepare` builds the current image too, and leaves a forwarder that runs from the older image in place. The daemon replaces that forwarder at the next bridge start, or at the next `portman tld add` or `portman tld remove`.

`portman doctor` and `portman bridge prepare` use the engine that the `docker` command talks to. When the daemon is connected to another engine, `portman status` prints that engine's socket path on its `docker` line. Run `portman bridge prepare` again with `DOCKER_HOST` set to `unix://` and that path.

## Status

I run my full multi-repo stack under portman daily on macOS; that is the main body of testing it has. Known limits:

- Linux compiles, passes unit tests, and has an end-to-end CI job, but very little real-world use. Treat it as experimental.
- Containers resolve portman hostnames only on macOS with the native bridge, and only when they opt in with a `dns` line. Linux has no forwarder.
- Let's Encrypt TLS mode is reserved in the config schema but not implemented.

Architecture and design decisions live in [`CLAUDE.md`](./CLAUDE.md) and [`CONCEPTS.md`](./CONCEPTS.md); the verification matrix is [`docs/release-readiness.md`](./docs/release-readiness.md).

## Repo layout & development

```
crates/
  portman-protocol/  # IPC types + framing shared between daemon, CLI, and dashboard
  portman-core/      # Registry, config, stores, platform abstraction
  portman-daemon/    # Docker watcher, DNS, proxy, TLS, supervisor, web dashboard
  portman-cli/       # `portman` command-line client + TUI
  portman-netbridge/ # macOS-only native WireGuard bridge
```

Development runs through [mise](https://mise.jdx.dev):

```bash
mise install        # pinned Rust
mise run ci         # fmt + clippy -D warnings + tests + setup-image check (the CI gate)
mise run daemon     # run the daemon locally
mise run dashboard  # open http://portman.localhost
```

GitHub Actions runs the same checks on Ubuntu and macOS, plus the Ubuntu end-to-end job.

## Authorship

This project is written end to end by LLMs (Claude), evolved over long working sessions and used daily as my own dev stack. I direct, review, and run everything; the code, tests, and docs are machine-written. Read it with the same skepticism you'd apply to any code you didn't write — the test suite and the CI jobs are there to be checked.

## License

MIT — see [LICENSE](./LICENSE).
