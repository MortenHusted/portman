# portman-netbridge setup image

Tiny alpine-based container that configures a WireGuard interface
(`chip0`) inside colima's VM, peered with the macOS-host tunnel
managed by the `portman-netbridge` crate. One-shot bring-up, then
blocks so the interface persists for the life of the container.

Runtime:

```sh
docker build -t portman-netbridge/setup:local crates/portman-netbridge/setup-image
docker run -d --rm --name portman-netbridge-setup \
  --network host \
  --cap-add NET_ADMIN \
  -e HOST_PUBKEY="<host base64 pubkey>" \
  -e HOST_ENDPOINT="host.lima.internal:51820" \
  -e PEER_CIDR="192.168.99.2/25" \
  -e ALLOWED_IPS="192.168.99.0/24" \
  portman-netbridge/setup:local
```

The setup container generates the VM-side private key internally and prints
`VM_PUBKEY=<base64>` on startup. The host runtime reads that public key from
container logs; the private key is not passed through Docker env.

The managed daemon provisions a fresh 256-bit WireGuard preshared key over
the local Docker socket before it installs host routes. The key travels in
the setup command’s stdin. Only the public peer keys appear in Docker metadata and logs. This uses WireGuard’s standard preshared-key mode.

The setup container also marks `chip0` as Portman's trusted VM ingress
interface in iptables. Docker bridge networks install isolation rules that
otherwise block direct routing to container IPs; accepting packets that arrive
from the private WireGuard interface keeps host-to-container TCP working while
host-side routes still decide which Docker subnets are reachable.

For rolling upgrades, the image also accepts legacy `PEER_PRIVKEY` from older
installed daemons and derives the same `VM_PUBKEY` from it. New daemon code does
not set `PEER_PRIVKEY`.

From the crate directory, the build context is `./setup-image`:

```sh
cd crates/portman-netbridge
docker build -t portman-netbridge/setup:local ./setup-image
```

Safe static check, used by repository CI:

```sh
sh -n crates/portman-netbridge/setup-image/entrypoint.sh
```

The Docker build/run commands above mutate local Docker state and may pull
packages, so they are manual verification probes, not part of `mise run ci`.

Verify:

```sh
docker exec portman-netbridge-setup wg show chip0
docker exec portman-netbridge-setup ip addr show chip0
```

From the macOS host, with the B.1d `tunnel_encrypt` example running
(or the daemon's Phase B.2b wire-up), pinging `192.168.99.2` should
trigger a handshake that completes inside WireGuard's ~100 ms budget,
at which point subsequent pings get echo replies through the tunnel.

## DNS forwarder mode

The same image runs the split DNS forwarder. With `dns` as the first
argument, the entrypoint skips the WireGuard setup and runs `dnsmasq` in
the foreground with the arguments that follow:

```sh
docker run -d --name portman-netbridge-dns \
  --network host \
  --restart always \
  portman-netbridge/setup:local \
  dns --keep-in-foreground --no-hosts \
  --listen-address=192.168.99.129 --bind-interfaces --strict-order \
  --cache-size=0 --log-facility=- \
  --server=/test/192.168.99.1 --server=/test/@vm-resolver@ \
  --server=/host.docker.internal/#
```

The daemon starts this container. The command above shows what it runs.

- `192.168.99.129` is the gateway address of the `portman` Docker network,
  so the network must exist before the forwarder starts.
- The entrypoint writes each argument that ends in `@vm-resolver@` once for
  each `nameserver` in the container's `/etc/resolv.conf`. On the host
  network that file is the VM's own.
- The entrypoint exits with status 2 and a message when `/etc/resolv.conf`
  names no nameserver or when no argument follows `dns`.
- `--strict-order` makes dnsmasq ask the servers of a managed TLD in the
  order given, portman first. It has a cost for every other name
  ([issue 50](https://github.com/MortenHusted/portman/issues/50)). In strict
  order dnsmasq 2.91 tries the next server after a `SERVFAIL` or a
  `REFUSED`, and for a name outside the managed TLDs the VM's resolver is
  the last server. dnsmasq then sends the client no reply over UDP, and the
  client waits for its own timeout. dnsmasq 2.90 does the same for a query
  without an EDNS option. Over TCP the error comes through.
- `--cache-size=0` makes dnsmasq keep no answer. A name that portman
  registers then resolves to portman's address at the next lookup, also
  when the VM's resolver answered or denied that name before.
- The image needs dnsmasq 2.91 or later, which Alpine 3.22 is the first
  release to ship. dnsmasq 2.90 passes a refused query on to the VM's
  resolver only when the query carries no EDNS option. A query with a DNS
  cookie, as `dig` sends it, then got `REFUSED` for a name under a managed
  TLD that portman does not hold.
- The image label `dev.portman.dns-forwarder=1` marks an image that has this
  mode. The daemon starts the forwarder only from an image with the label.
- The image label `dev.portman.setup-image-revision` carries a number that
  goes up with each change to the image that a user needs. `portman doctor`
  reports an image with a lower number than its own, or with no such label,
  as older than this portman and names `portman bridge prepare`. The daemon
  does not read the label, and keeps using an older image.

## Why `--network host`?

The setup image runs in the VM's root network namespace on purpose.
`chip0` needs to be reachable from *other* docker networks' containers
(Phase B.3 onwards — the `portman` docker network's containers route
their gateway traffic through chip0 via VM-side iptables). A
container-local netns would isolate chip0 from them.

## Why `NET_ADMIN`?

Required by `ip link add ... type wireguard`, `wg set`, and
`ip addr`/`ip link` operations on chip0. The image is otherwise
minimal and intentionally single-shot; the alpine base has no running
services.

## Idempotency

The entrypoint deletes any stale `chip0` before creating a fresh one.
Safe to re-run across container restarts or colima VM restarts
(the latter wipes chip0 anyway; this just handles the former).

On graceful container stop, the entrypoint deletes `chip0` before exit.
That matters because the image runs in the VM host network namespace:
Docker removing the container is not, by itself, proof that kernel
interfaces created there were removed.
