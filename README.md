# Bulwark

**Bulwark** is a self-hosted, network-wide DNS filtering resolver written in Rust — an alternative
to AdGuard Home, designed to run as a DNS resolver inside a [Tailscale](https://tailscale.com)
tailnet. it serves **plain DNS** (UDP/TCP) to your devices and forwards upstream over plain DNS,
**DoH**, **DoT**, or **DoQ**, while blocking ads/trackers and giving you a full web UI with stats
and query logs.

## features

- **web UI for everything** — dashboard, query log, filters, upstreams, clients, and settings. no
  config-file editing required (though the YAML is there if you want it).
- **encrypted upstreams** — plain DNS, DNS-over-TLS (RFC 7858), DNS-over-HTTPS (RFC 8484), and
  DNS-over-QUIC (RFC 9250).
- **polite by design**
  - a query goes to a **single healthy upstream**, usually the fastest. another is asked only once it
    fails or stays silent for a second — queries are never fanned out up front.
  - identical in-flight queries are **coalesced** (single-flight).
  - upstreams are ranked by how fast they answer your actual queries. about 2% of queries go to the
    others to keep their ranking current; only failing upstreams are probed, with backoff.
- **caching** — TTL-respecting positive & negative cache, configurable min/max TTL clamps, and
  optional **optimistic caching** (serve-stale with a single background refresh and a **configurable
  bound on staleness**).
- **filtering** — host-file lists and the DNS-relevant subset of **AdGuard rule syntax**
  (`||domain^`, `@@` exceptions, wildcards, `/regex/`, and the `$important`, `$badfilter`,
  `$dnstype`, `$dnsrewrite`, `$client`, `$ctag`, `$denyallow` modifiers). write your own custom rules
  too.
- **client naming** — map IPs/CIDRs to friendly names and tags; toggle filtering per client.
- **observability** — total/blocked/cached counters, top queried & blocked domains, top clients,
  per-upstream response times, processing-time histogram, and an hourly time series. browse and
  search the **query log**.
- **persistence** — query log and statistics are persisted to disk with **independent, configurable
  retention**. without persistence, the latest part of the query log is kept in memory.

## architecture

a Cargo workspace of focused, independently-tested crates:

| crate | responsibility |
|-------|----------------|
| `bulwark-wire` | reading and editing encoded DNS messages |
| `bulwark-filter` | rule parsing (AdGuard subset + hosts) and fast matching |
| `bulwark-upstream` | UDP/TCP/DoT/DoH/DoQ transports, fastest-upstream selection, single-flight, bootstrap |
| `bulwark-config` | typed config model, defaults, YAML persistence, validation |
| `bulwark-engine` | DNS server (UDP/TCP), cache, client matcher, query log, stats, pipeline |
| `bulwark` (`server/`) | axum REST API + embedded web UI, wiring, background tasks |
| `web/` | Svelte + Vite front-end (built into the binary) |

## quick start

### build

the web UI is embedded into the binary at compile time, but the **web build and the Rust build are
decoupled**: `cargo build` only embeds whatever is already in `web/dist` — it never runs `pnpm`.
build the front-end first, then the binary:

```sh
cd web && pnpm install && pnpm build && cd ..
cargo build --release
```

or, with [`mise`](https://mise.jdx.dev): `mise run install && mise run dist`.

the built bundle (`web/dist`) is generated, **not** committed. if you build without a Node toolchain
(or before building the UI), the server still compiles and runs — it just serves a small "UI not
built" placeholder, and `cargo` prints a warning. iterate on the UI live with `cd web && pnpm dev`
(it proxies `/api` to a running server on `:3000`); in that mode you don't need the embedded bundle
at all.

> **why decoupled?** the front-end's API client is generated from an OpenAPI spec that the server
> emits. if `cargo build` also drove `pnpm build`, building the server would require the web bundle,
> which would require the spec, which would require building the server — a cycle. keeping the steps
> separate makes the pipeline a straight line: spec → client codegen → `pnpm build` → `cargo build`.

### run

```sh
./target/release/bulwark
```

on first run it creates `./data/config.yaml` and listens on:

- **DNS**: `0.0.0.0:53` (UDP + TCP)
- **web UI**: `http://0.0.0.0:3000`

open the web UI, create your admin account, and you're set.

> **binding to port 53** needs privileges. either run as root, or grant the capability once:
>
> ```sh
> sudo setcap 'cap_net_bind_service=+ep' ./target/release/bulwark
> ```
>
> for local testing on unprivileged ports, override the binds:
>
> ```sh
> BULWARK_DNS_BIND=127.0.0.1:5353 BULWARK_HTTP_BIND=127.0.0.1:3000 ./target/debug/bulwark
> ```
>
> if the DNS bind fails, the web UI still starts so you can reconfigure.

### use it as your Tailscale resolver

1. run Bulwark on a machine in your tailnet and note its Tailscale IP (e.g. `100.x.y.z`).
2. in the [Tailscale admin console](https://login.tailscale.com/admin/dns), under **Nameservers**,
   add `100.x.y.z` as a **global nameserver** (optionally enable **Override local DNS**), or add it
   as a split-DNS resolver for specific domains.
3. (recommended) set Bulwark's `dns_bind` to its Tailscale IP, e.g. `100.x.y.z:53`, so it only
   answers tailnet clients. each device then shows up in the query log by its tailnet IP — name them
   on the **Clients** page.

## configuration

everything is editable from the web UI. the underlying file lives at `$BULWARK_DATA_DIR/config.yaml`
(default `./data/config.yaml`).

### environment variables

| variable | default | meaning |
|----------|---------|---------|
| `BULWARK_DATA_DIR` | `./data` | config, filter lists, query log, and stats |
| `BULWARK_DNS_BIND` | — | override DNS listen address (testing) |
| `BULWARK_HTTP_BIND` | — | override web UI listen address (testing) |
| `BULWARK_LOG` | `info` | `tracing` filter (e.g. `bulwark=debug`) |

### upstream spec formats

| form | protocol |
|------|----------|
| `1.1.1.1`, `8.8.8.8:53` | plain DNS over UDP (TCP fallback on truncation) |
| `udp://1.1.1.1` / `tcp://1.1.1.1` | plain DNS, forced transport |
| `tls://dns.google` | DNS-over-TLS (port 853) |
| `https://dns.quad9.net/dns-query` | DNS-over-HTTPS |
| `quic://dns.adguard-dns.com` | DNS-over-QUIC (port 853) |

hostnames for encrypted upstreams are resolved via the **bootstrap** servers (plain DNS,
configurable) so they never loop back through Bulwark.

### filtering rules

Bulwark understands:

- **hosts files**: `0.0.0.0 ads.example.com` (block), `1.2.3.4 host.lan` (rewrite).
- **bare domains**: `doubleclick.net` (blocks the domain and subdomains).
- **AdBlock-style**: `||ads.example.com^`, `@@||allow.example.com^`, `*.tracker.com`,
  `/^ads?\d*\./`.
- **modifiers**: `$important`, `$badfilter`, `$dnstype=A|AAAA`, `$dnsrewrite=…`,
  `$client=10.0.0.0/24|laptop`, `$ctag=device_kids`, `$denyallow=good.example.com`.
- **`$dnsrewrite`** supports response-code keywords (`NOERROR`, `NXDOMAIN`, `REFUSED`, `SERVFAIL`),
  short-form IPs (`1.2.3.4`, `::1`), and full-form `RCODE;TYPE;VALUE` for `A`, `AAAA`, `CNAME`,
  `TXT`, `MX`, `PTR`.

rule priority follows AdGuard: `$important` > `@@` exceptions > basic rules; `$badfilter` cancels a
matching rule; `$denyallow` carves out exceptions.

### AdGuard Home parity

Bulwark supports AdGuard Home's **complete DNS-relevant modifier set** (`$important`, `$badfilter`,
`$dnstype`, `$dnsrewrite`, `$denyallow`, `$ctag`, `$client`) and all DNS rule forms (adblock-style,
hosts, bare domains, wildcards, `/regex/`, and `@@` exceptions). the only intentional gaps are
`$dnsrewrite` to the exotic record types `HTTPS`/`SVCB`/`SRV` (rare; their parameterised values
aren't synthesised yet) and HTTP/cosmetic-only modifiers (`$script`, `$third-party`, element hiding,
…), which are irrelevant to DNS and are safely skipped rather than mis-applied.

## development

```sh
mise run test    # all unit + integration tests
mise run lint    # clippy + svelte-check
mise run fmt     # rustfmt + oxfmt

# live UI dev against a running server (proxies /api to :3000):
mise run dev
```

### API client (OpenAPI)

the server describes its REST API with [`utoipa`](https://github.com/juhaku/utoipa) and emits an
OpenAPI spec; the front-end's typed client (`web/src/api/generated.ts`) is generated from it with
[`oazapfts`](https://github.com/oazapfts/oazapfts). components call the generated functions directly
and unwrap with the `ok()` helper:

```ts
import { ok } from '@oazapfts/runtime';

import * as api from '../api/generated';

const stats = await ok(api.getStats({ top: 10 }));
```

after changing any API handler or its request/response types, regenerate both the spec and the
client:

```sh
mise run client     # = cargo run --bin gen-openapi > web/openapi.json && pnpm gen
```

both `web/openapi.json` and the generated client are committed so the front-end builds without
invoking Cargo.

network-dependent upstream tests are `#[ignore]`d by default:

```sh
cargo test -p bulwark-upstream -- --ignored   # exercises live DoT/DoH/DoQ/UDP
```

## license

MIT. Bulwark studies concepts from projects like Brave's `adblock-rust` but does not copy their
code.
