# PathologyCli without the app

`PathologyCli` is the core's command line. Besides the commands the desktop app
uses (`host serve`, `instance`), it can run a profile on its own — on a server,
in a container, from a script — as a local proxy:

```
PathologyCli run <profile>        # a config file or a subscription URL
PathologyCli build <profile>      # print the config run would start
PathologyCli parse <profile>      # parse only, the way the app imports it
```

A profile is whatever the app accepts: a sing-box config file, or a
subscription link — the control plane's `…/v1/sub/<token>` or any other
`http(s)://` URL. It can be the only argument or `-c <profile>`.

`run` listens on a mixed (SOCKS5 + HTTP) port and a direct (DNS) port on
localhost and stops on Ctrl+C or SIGTERM with exit code 0. It does not create a
TUN, does not touch the system proxy and does not read the app's profiles:
everything it is told comes from the command line.

## Ports

| listener | flag | default |
|---|---|---|
| mixed SOCKS5/HTTP | `--in-proxy-port` | 12334 |
| direct (DNS) | `--direct-port` | 12337 |
| TProxy | `--tproxy-port` | 12335 |
| redirect | `--redirect-port` | 12336 |
| local API | `--api-port` | 17078 |

These are the desktop app's ports. To run beside the app, or to run two
instances, give every listener a free port; a taken port is reported with a
hint.

## Working directory and state

`run` keeps its files in the working directory (`-D <dir>`, or the current
one): `data/current-config.json` and `tmp/`. Point it somewhere disposable.
`build -o` and `parse -o` write where the path says: a relative one is taken
from that directory, an absolute one is used as it is.

The cache file is off unless `--cache-file` is passed. It remembers the
selected node and the downloaded rule-sets, and only one process on a
directory may hold it — the desktop app's, or a second instance's.

## A subscription the build does not fully know

The app shows a half-imported profile and lets the user decide. The CLI has no
one to ask, so by default it repairs what can be repaired and says what it
changed on stderr:

* a key this build does not know — a newer server's option, a control-plane
  marker — is dropped, and costs its object only when it sits inside a block
  that is decoded as a whole;
* a reference the engine rejects only at start — a detour, a group member, a
  dns server's resolver, a dns or route rule naming nothing — is repaired
  (`[standalone] repaired: …`): a matcher is trimmed to the names the config
  has, and what is left unusable is dropped. The build's own `direct`
  outbound sets no dial option, and the engine refuses a detour to such an
  outbound: a detour the profile wrote to the logical `direct` is dropped
  instead, and no detour dials the same way;
* an object the engine blames for a failed start — a server that is down,
  credentials it rejects — is removed and the start is retried
  (`[standalone] removed after a failed start: …`). One dead node costs that
  node, not the connection. The last proxy outbound is never removed that
  way: without it the proxy would send everything out directly. Nor is the
  last dns server: without it the engine resolves through the system
  resolver, outside the tunnel. The error is returned instead.

`--strict` turns every repair off: the profile is then treated exactly as the
app's import treats it.

## Fetching a subscription

| flag | meaning |
|---|---|
| `--tls auto` (default) | the control plane serves its subscription with a self-signed certificate by design: that URL (`…/v1/sub/…`) is fetched without verifying the certificate, every other URL is verified — as the app does |
| `--tls insecure` | accept any certificate |
| `--tls verify` | verify every certificate |
| `--ipv6-nodes` | keep the subscription's IPv6 nodes even when it does not advertise them (`Profile-IPv6`) |

A subscription that names an interval (`profile-update-interval`) is fetched
again on it and the proxy restarts with what changed. A fetch that fails, or a
refreshed config that does not start, leaves the running config in place. A
refreshed profile that names another interval is waited for from then on; an
interval is kept between an hour and a year.

The token of a subscription link is never echoed: control-plane links are
named as `…/v1/sub/…`, and any other link loses its query and fragment.

## Settings

The flags the app's settings map to are available as well: `-d <settings.json>`
(a client settings file, as the app writes one), `--dns-remote`, `--dns-direct`,
`--log <level>`, `--fragment`, `--padding`, `--mixed-sni-case` and the rest —
`PathologyCli run --help` lists them. A settings file given with `-d` replaces
the flags.

The node in use is the selector's default, as in a fresh profile in the app
(`run` prints it). To pin one: `--select <tag>`, with the tag of a member of
the selector — `PathologyCli build <profile>` lists them. A subscription that
no longer has the node makes the next refresh fail, and the running config
stays.

## Exit codes

| code | when |
|---|---|
| 0 | stopped by Ctrl+C or SIGTERM |
| 1 | the profile could not be read or parsed, or the proxy could not start — the reason is on stderr, after `Error:` |
