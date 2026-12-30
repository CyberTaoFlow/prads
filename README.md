# PRADS #

```text
 ______
|  __  |                  __
| _____|.----..------..--|  |.-----. (tm)
|  |    |  |-'|  __  ||  _  |__  --'
|__|    |__|  |____|_||_____|______|

Passive Real-time Asset Detection system!
```

> **Fork notice:** This is a fork of [gamelinux/prads](https://github.com/gamelinux/prads) with significant engine and tooling improvements. See [What's New in This Fork](#whats-new-in-this-fork) below.

## About ##

PRADS stands for `Passive Real-time Asset Detection System`. PRADS passively
listens to network traffic and gathers information about hosts and services
sending traffic. One potential use of this data is to map out your network
without performing an active scan (no packets are ever sent), allowing you to
enumerate active hosts and services. It can also be used together with your
favorite IDS/IPS setup for "event to application" correlation.

## What's New in This Fork ##

### Vectorscan/Hyperscan + PCRE2 Engine (v0.4.0)

The original PCRE-based service fingerprinting engine has been replaced with a
Vectorscan (Hyperscan) + PCRE2 hybrid:

- All service signatures are compiled into a single Vectorscan multi-pattern DFA
  per category (TCP server, TCP client, UDP server, UDP client) for fast matching
- Signatures requiring capture groups or incompatible with Vectorscan fall back
  to PCRE2 automatically
- Compiled Vectorscan databases are cached to disk and reloaded on startup,
  avoiding recompilation when signatures haven't changed

### Signature Matching Semantics

Service signatures compile with **dot-matches-newline off**. The shipped
signatures are line-oriented and use `\r` / `\n` as their own terminators, so
a greedy `(.*)` stops at the end of its line:

```
http,v/$1///,User-Agent\x3a (.*)\r
```

Binary signatures that need `.` to mean *any byte* — protocol framing where a
length octet may legitimately be `0x0a` — opt in per pattern with a leading
`(?s)`:

```
ssl,v/TLS 1.0 Client Hello///,(?s)^\x16\x03\x01..\x01...\x03\x01
```

Both PCRE2 (the confirmation pass) and Vectorscan (the prefilter) honour that
inline flag, so the two stay in agreement.

> The Vectorscan port compiled every pattern with `DOTALL`, which made
> `(.*)` in the line-oriented signatures run past its header and swallow the
> next one — a `User-Agent` capture would come out with the following
> `Accept:` header glued onto it. Fixed, and asserted by `ctest`.

### Community ID Flow Correlation

Every flow gets a [community ID](https://github.com/corelight/community-id-spec)
(version 1), the same join key Zeek, Suricata and Arkime emit. It appears as
the last column of the asset log and as `community_id` in the nDPI JSON
stream, so prads output correlates both with itself and with those tools.

The implementation is verified against the reference implementation's full
published baselines (IPv4/IPv6, TCP, UDP, SCTP, ICMP, ICMPv6 and port-less
protocols, seeded and unseeded) — run `ctest` to check.

Set the seed to match your other sensors, either in `prads.conf`:

```ini
community_id_seed=0
```

or via the environment, which takes precedence:

```sh
PRADS_COMMUNITY_ID_SEED=1 prads -r capture.pcap
```

The asset log's `community_id` column is appended after `discovered`, so
existing positional parsers keep working; the bundled Python tools read it
when present and tolerate its absence in older logs.

### nDPI Deep Packet Inspection

An optional nDPI engine runs alongside the native signature engine, adding
TLS/QUIC (SNI, JA4, ALPN, certificate), HTTP, SSH/HASSH and Kerberos metadata
plus nDPI security risk flags.

DPI results go to their **own newline-delimited JSON stream**, not into the
asset CSV. The two engines have incompatible output shapes: prads' native
output is asset-scoped and flat, while nDPI's is flow-scoped, sparse and full
of attacker-controlled strings (hostnames, user agents, certificate DNs)
containing commas, colons and brackets that cannot survive the CSV's unquoted
`[service:application]` column. Keeping them separate also stops the two
engines from overwriting each other in the asset log's single
`(port, proto)` service slot.

Enable it in `prads.conf`:

```ini
ndpi_json=/var/log/prads-ndpi.json
```

Each line is one JSON object, joined to the asset log on `community_id`:

```json
{"ts":1700000004,"cxid":1,"community_id":"1:k3Rzy70dE0nq21gEDp/kffKFQfk=",
 "src_ip":"10.0.0.10","src_port":43210,"dst_ip":"10.0.0.20","dst_port":80,
 "proto":6,"role":"server","final":true,"proto_name":"HTTP","category":"Web",
 "confidence":"DPI","hostname":"www.example.com","http_server":"nginx/1.24.0"}
```

`role` is the direction of the packet the observation came from; the tuple is
always in connection order. Unobserved fields are omitted rather than emitted
empty. Bytes outside printable ASCII are escaped as `\uXXXX`, so the output is
always valid JSON even when nDPI lifts raw non-UTF-8 bytes off the wire.

With `home_nets` set, the asset log only covers hosts in those networks. The
nDPI stream covers every conversation that at least one of them takes part in,
so it also has the addresses of the outside hosts they talk to.

The CMake build fetches nDPI from upstream git and links it **statically by
default**, so the resulting binary is self-contained:

```sh
cmake -S . -B build && cmake --build build -j$(nproc)
```

| Option | Values | Default | Purpose |
| --- | --- | --- | --- |
| `PRADS_ENABLE_NDPI` | `ON` / `OFF` | `ON` | Enable the DPI engine |
| `PRADS_NDPI_PROVIDER` | `BUNDLED` / `SYSTEM` | `BUNDLED` | Build nDPI from upstream git, or use an installed one |
| `PRADS_NDPI_LINK` | `STATIC` / `SHARED` | `STATIC` | Link `libndpi.a` into prads, or against `libndpi.so` |
| `PRADS_NDPI_GIT_TAG` | tag/branch/commit | `5.0` | Pin the upstream nDPI revision |
| `PRADS_NDPI_CONFIGURE_ARGS` | string | *(empty)* | Extra flags for nDPI's `./configure` |

Building the bundled nDPI additionally requires `autoconf`, `automake` and
`libtool`. Confirm DPI is active — prads logs this on startup:

```text
[*] nDPI 5.0.0-1-375f99e initialized (1208 bytes/flow)
```

See [doc/INSTALL](doc/INSTALL) for the full option list.

### Build Improvements

- PF_RING support is now guarded behind a `HAVE_PFRING` preprocessor flag,
  allowing clean builds without PF_RING installed
- CMake build support added alongside the existing Makefile
- nDPI is wired into the CMake build with automatic upstream fetching and
  selectable static/shared linkage

### Python Analysis Tools

Three new tools in `tools/` for working with prads-asset.log output (stdlib only, no pip dependencies):

- **prads-asset-report2** -- Asset report generator with text, ECS JSON, and dict JSON output. Includes an OS inference engine combining TCP fingerprint voting with service banner and User-Agent analysis.
- **prads2snort2** -- IDS host attribute generator for Snort XML, Suricata YAML (host-os-policy, defrag, libhtp personalities), and ECS JSON.
- **prads_utils.py** -- Shared library for log parsing, OS inference, policy mapping, and ECS serialization.
- **nmap2prads** -- Signature converter for generating PRADS passive service signatures from nmap-service-probes with Vectorscan/PCRE2 optimization.

See [tools/README.md](tools/README.md) for full documentation and examples.

### Patches

The `patches/` directory contains the Vectorscan + PCRE2 migration patches for
reference only. The code in this fork already has these changes applied -- you
do **not** need to apply the patches.

## Disclaimer ##

This was developed as part of an autodidactic journey taken with Anthropic's excellent Claude (code) prompted to instruct me.

## As is! ##

This program is provided 'as is'. We take no responsibility for anything :)

## License ##

GPL v2 or later. See [LICENSE](LICENSE).

## Install ##

See [doc/INSTALL](doc/INSTALL)

## Usage ##

There are several ways to use PRADS.
PRADS has many commandline options, see the `prads(1)` man page.

## Example ##

`prads -i eth0 -l prads.log`

If you run the prads service, the assets it sees will be dumped into
`/var/log/prads.log` and look like this:

```text
10.43.2.181,0,54354,6,SYN,[65535:64:1:64:M1460,N,W2,N,N,T,S,E,E:P:MacOS:iPhone OS 3.1.3 (UC):link:ethernet/modem:uptime:1574hrs],0,1300882012
10.43.2.181,0,0,0,ARP (Apple),C8:BC:C8:48:65:CA,0,1300882017
```

This information can be further processed, inserted into an SQL database etc.

The general format of this data is:

```text
asset,vlan,port,proto,service,[service-info],distance,discovered

... where ...

asset        = The ip address of the asset.
vlan         = The virtual lan tag of the asset.
port         = The port number of the detected service.
proto        = The protocol number of the matching fingerprint.
service      = The "Service" detected, like: TCP-SERVICE, UDP-SERVICE, SYN, SYNACK,MAC,.....
service-info = The fingerprint that the match was done on, with info.
distance     = Distance based on guessed initial TTL (service = SYN/SYNACK)
discovered   = The timestamp when the data was collected
```

With `-P`, the DHCP messages of clients are matched against `dhcp.fp`:

```text
10.9.0.41,0,0,17,DHCP,[1:128:53-61-12-60-55-255:1-15-3-6-44-46-47-31-33-121-249-43:MSFT 5.0:Windows:7],0,1700000062,1:t9O1j0qj71O4wJM7gnaHtgmfev8=
```

The service-info has the fields of `dhcp.fp`, with `-` between the options
instead of commas. The asset is the address that the client gets, even though
it sends from 0.0.0.0 until it has it. That also makes the community ID of
these messages the same for all clients.

A client that is not in `dhcp.fp` is logged as `unknown:unknown`, up to 64
different ones for each address:

```text
10.0.0.23,0,0,17,DHCP,[3:64:53-61-50-54-57-60-55-255:1-3-6-15-26-28-51-58-59-43:android-dhcp-9:unknown:unknown],0,1700000062,1:t9O1j0qj71O4wJM7gnaHtgmfev8=
```

The field before `unknown` is the vendor string, and often names the system.
The client can put anything in there, so characters that have a meaning in the
log, and those that are not printable ASCII, appear as `%` and two hex digits.
To add the client to `dhcp.fp`, copy the part between the brackets, change each
`-` in the third and fourth field to a comma, undo any `%`, and replace
`unknown:unknown` with the name and version of the system. This does not work
if the vendor string has a colon (`%3A`), as `dhcp.fp` cannot hold one.

Let it sniff your network for a while and you will be able to do anomaly
detection.

## SNORT (snort.org) ##

The prads2snort script may be used to convert the prads log into a
hosts_attribute.xml file that can be used by snort to decide fragmentation
policies, for better event detection.
http://snort.org/docs/snort_manual/node189.html

## Sguil (sguil.net) ##

You can feed events from PRADS straight into sguil replacing pads by using
the sguil pads agent. PRADS supports the -f fifo argument and the 'fifo:
/path/to/fifo' configuration option to feed events into a FIFO.

## SQL database, WebGUI etc. ##

This is on the agenda. There will be a webgui to the database, for easy
browsing of your network.
