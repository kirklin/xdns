# xdns

A general-purpose DNS library for Rust: wire codec, caching stub resolver with host configuration tracking, encrypted transports, and a lightweight forwarding server.

![Where it sits](assets/overview.svg)

- Follows host DNS settings via [hostnet](https://crates.io/crates/hostnet): per-interface resolvers, each asked for the domains the host keeps it for (macOS supplemental resolvers, the Windows name resolution policy table, systemd-resolved routing domains), search domains, `/etc/hosts` reloading, and automatic reconfiguration on network changes
- Six client transports: UDP (with TCP fallback on truncation), TCP, DoT, DoH (HTTP/2), DoQ, and HTTP/3; plus a server supporting UDP, TCP, DoT, and DoH
- Caching with negative caching (RFC 2308), serve-stale (RFC 8767), background prefetching, and a configurable memory limit
- Deterministic sans-I/O state machine (`Engine`) and standalone `xdns-wire` codec, with `#![forbid(unsafe_code)]`
- Runtime-agnostic: built-in `Tokio`, `AsyncIo` (thread-backed, no async runtime required), and `Tcpip` backends, or implement `io::Runtime`

## Example

By default, `Resolver::builder().spawn()` runs on the current Tokio runtime and tracks the host's resolvers, search domains, and hosts file:

```rust
use xdns::wire::Type;

async fn example() -> std::io::Result<()> {
    let resolver = xdns::Resolver::builder().spawn()?;

    // Dual-stack address lookup, sorted according to RFC 6724.
    for addr in resolver.lookup_ip("example.com").await? {
        println!("{addr}");
    }

    // Stream addresses as they arrive for Happy Eyeballs (RFC 8305).
    let mut stream = resolver.addresses("example.com");
    while let Some(addr) = stream.next().await {
        println!("try {}", addr?);
    }

    // Typed lookups and raw record queries.
    let answer = resolver.query("example.com", Type::TXT).await?;
    let bindings = resolver.lookup_https("example.com").await?;
    let services = resolver.lookup_srv("_imaps._tcp.example.com").await?;
    Ok(())
}
```

Every query method has a `blocking_` variant (`blocking_lookup_ip`, `blocking_query`, etc.), and `query`, `ask`, and `lookup_ip` also have non-blocking `try_` variants that return `Error::WouldBlock` if the answer is not already known locally or cached. With the `async-io` feature, `Resolver::builder().spawn_thread()` drives the resolver on a dedicated background thread so synchronous programs need no async runtime.

## Upstreams and scopes

Custom upstream servers are grouped into `Scope`s. A scope can match specific domain suffixes (longest suffix wins), set its own search domains, bind sockets to a network interface, or race all servers in parallel instead of querying them in order:

```rust
use xdns::{Resolver, Scope, Server};

async fn example() -> std::io::Result<()> {
    let corp = Scope::new(vec![Server::plain("10.0.0.53".parse().unwrap())])
        .domains(&["corp.example"])
        .search(&["corp.example"])
        .local(true);

    // Requires the `doh` and `doq` features.
    let public = Scope::new(vec![
        Server::https("dns.example").at(&["192.0.2.53".parse().unwrap()]),
        Server::quic("dns.example").at(&["192.0.2.54".parse().unwrap()]),
    ])
    .race();

    let resolver = Resolver::builder()
        .system(false)
        .scope(corp)
        .scope(public)
        .spawn()?;

    let addrs = resolver.lookup_ip("db.corp.example").await?;
    Ok(())
}
```

If an encrypted server is configured by hostname without IP addresses (for example `Server::https("dns.example")`), the engine resolves its address through scopes that have explicit IPs and refreshes it when the TTL expires.

## Server

`serve::Server` handles incoming DNS queries and takes any `serve::Handler` implementation. `Resolver` implements `Handler` directly, turning it into a caching forwarder:

```rust
use xdns::io::{Runtime, Tokio};
use xdns::serve::Server;

async fn example() -> std::io::Result<()> {
    let resolver = xdns::Resolver::builder().spawn()?;
    let server = Server::new(resolver);

    let socket = Tokio.bind_udp("127.0.0.1:5353".parse().unwrap())?;
    server.serve_udp(socket).await
}
```

`serve_tcp` and `serve_stream` are always available; enabling `dot` adds `serve_tls`, and `doh` adds `serve_https` (supporting both POST and GET). The core `Server::answer` method operates purely on byte slices with no network I/O. See [`examples/forward.rs`](examples/forward.rs) for a multi-protocol forwarding server listening on UDP, TCP, DoT, and DoH simultaneously.

## Standards

| Area | Implemented |
| --- | --- |
| Wire & records (`xdns-wire`) | RFC 1035 (compression, case preservation), RFC 3596 (AAAA), RFC 3597 (unknown RR types), RFC 2782 (SRV), RFC 4034 (canonical name order), RFC 4343, RFC 9460 / 9461 (SVCB, HTTPS, `dohpath`) |
| EDNS | RFC 6891 (OPT, extended RCODEs, fallback on FORMERR/NOTIMP), RFC 7828 (TCP keepalive), RFC 7830 / 8467 (block padding), RFC 7871 (client subnet), RFC 7873 (cookies, BADCOOKIE retry), RFC 8914 (extended DNS errors) |
| Resolution & cache | RFC 2308 (negative caching), RFC 5452 (source port/ID validation), RFC 6303 / 7793 / 8375 (locally-served zones), RFC 6724 (address sorting), RFC 6761 / 6762 / 7686 (special-use names), RFC 6840 (AD/CD/DO flags), RFC 8305 (Happy Eyeballs), RFC 8767 (serve-stale) |
| Transports | UDP & TCP (RFC 1035, 7766), DoT (RFC 7858), DoH over HTTP/2 & HTTP/3 (RFC 8484, 9114), DoQ (RFC 9250) |

## Features

| Feature | Default | Description |
| --- | --- | --- |
| `tokio` | yes | `io::Tokio` runtime and `Builder::spawn` |
| `hostnet` | yes | Host resolver/route/hosts tracking via `hostnet`, interface-bound sockets, and `resolv.conf` options |
| `resolved` | no | On Linux with systemd-resolved, the resolvers and routing domains it keeps for each interface, read over D-Bus; enables `hostnet` |
| `async-io` | no | `io::AsyncIo` runtime and `Builder::spawn_thread` (usable without an async runtime) |
| `tcpip` | no | `io::Tcpip` adapter for running the resolver or server on a user-space [tcpip](https://crates.io/crates/tcpip) stack |
| `dot` | no | DNS over TLS (`rustls` + platform verifier) for client and server |
| `doh` | no | DNS over HTTP/2 (`h2`) for client and server; enables `dot` |
| `doq` | no | DNS over QUIC (`quinn`) client; enables `dot` |
| `doh3` | no | DNS over HTTP/3 (`h3` + `h3-quinn`) client; enables `doq` |

With `default-features = false`, the crate has no runtime or transport dependencies and exposes the wire codec, the sans-I/O `engine::Engine`, `serve::Server::answer`, and the `io::Runtime` trait.

## Architecture

![Architecture](assets/architecture.svg)

The workspace contains two crates:

- **`xdns-wire`** (`wire/`): zero-I/O DNS message parser and encoder with strict bounds and backwards-only pointer checks, case-preserving compression, RRset-aware truncation, and block padding.
- **`xdns`**: layered around a pure state machine (`engine::Engine`) that takes requests, raw responses, failures, and timestamps, and emits outgoing exchanges and outcomes. `Driver` is a single future that connects `Engine` to `transport` and `io::Runtime` without spawning background tasks of its own.

## Tests

Run the local unit, integration, and doc tests (loopback only, no external network required):

```bash
cargo test --workspace --all-features --lib --test engine --test loopback --test encrypted --test stack --test threaded
cargo test --workspace --all-features --doc
```

`tests/public.rs` and `tests/public_encrypted.rs` query public DNS resolvers over all six transports when run directly (`cargo test --all-features --test public --test public_encrypted`).

`node scripts/linux.ts` runs the full Linux interoperability suite in Docker: testing the resolver against Knot DNS and BIND over UDP, TCP, DoT, DoH, and DoQ, querying `examples/forward.rs` with `dig` and `kdig`, and verifying live reloads when `/etc/resolv.conf` and `/etc/hosts` change and when systemd-resolved is given resolvers and a routing domain for an interface.

Four libFuzzer targets covering wire parsing, domain names, the server, and the engine state machine live in `fuzz/`.

## License

[MIT](LICENSE)
