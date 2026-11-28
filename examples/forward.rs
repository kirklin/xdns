//! A forwarder that keeps what it is told: a server in front of a resolver.
//!
//! ```text
//! cargo run --example forward --features doh -- udp=127.0.0.1:5300 tcp=127.0.0.1:5300 \
//!     tls=127.0.0.1:5853 https=127.0.0.1:5443 cert=cert.pem key=key.pem upstream=192.0.2.53:53
//! ```
//!
//! Each `udp`, `tcp`, `tls` and `https` is an address to answer on. With `upstream`, the
//! questions go to that server; without, to the resolvers of the host.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use xdns::io::{Runtime, Tokio};
use xdns::serve::Server;
use xdns::{Resolver, Scope};

fn invalid(text: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, text)
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let (mut listen, mut upstreams, mut certificate, mut key) = (Vec::new(), Vec::new(), None, None);
    for argument in std::env::args().skip(1) {
        let (what, value) = argument.split_once('=').ok_or_else(|| invalid(format!("{argument}: not of the form what=value")))?;
        match what {
            "udp" | "tcp" | "tls" | "https" => listen.push((what.to_owned(), value.parse::<SocketAddr>().map_err(|error| invalid(format!("{value}: {error}")))?)),
            "upstream" => upstreams.push(value.parse::<SocketAddr>().map_err(|error| invalid(format!("{value}: {error}")))?),
            "cert" => certificate = Some(value.to_owned()),
            "key" => key = Some(value.to_owned()),
            _ => return Err(invalid(format!("{what}: not one of udp, tcp, tls, https, upstream, cert, key"))),
        }
    }

    let mut builder = Resolver::builder();
    if !upstreams.is_empty() {
        let servers = upstreams.iter().map(|upstream| xdns::Server::plain(upstream.ip()).port(upstream.port())).collect();
        builder = builder.system(false).scope(Scope::new(servers));
    }
    let server = Server::new(builder.spawn()?);

    // The certificate the server shows on the listeners that are encrypted.
    let tls = match (certificate, key) {
        (Some(certificate), Some(key)) => {
            let chain = CertificateDer::pem_file_iter(&certificate).and_then(Iterator::collect::<Result<Vec<_>, _>>).map_err(|error| invalid(format!("{certificate}: {error}")))?;
            let key = PrivateKeyDer::from_pem_file(&key).map_err(|error| invalid(format!("{key}: {error}")))?;
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider())).with_safe_default_protocol_versions().map_err(io::Error::other)?;
            Some(Arc::new(config.with_no_client_auth().with_single_cert(chain, key).map_err(io::Error::other)?))
        }
        _ => None,
    };
    let certified = || tls.clone().ok_or_else(|| invalid("an encrypted listener takes cert= and key=".to_owned()));

    let mut serving = tokio::task::JoinSet::new();
    for (what, address) in listen {
        match what.as_str() {
            "udp" => serving.spawn(server.serve_udp(Tokio.bind_udp(address)?)),
            "tcp" => serving.spawn(server.serve_tcp(Tokio.listen(address)?, Arc::new(Tokio))),
            "tls" => serving.spawn(server.serve_tls(Tokio.listen(address)?, certified()?, Arc::new(Tokio))),
            _ => serving.spawn(server.serve_https(Tokio.listen(address)?, certified()?, "/dns-query", Arc::new(Tokio))),
        };
        println!("{what} {address}");
    }
    // The listeners run until one of them fails.
    match serving.join_next().await {
        Some(ended) => ended.map_err(io::Error::other)?,
        None => Err(invalid("nothing to answer on: give udp=, tcp=, tls= or https=".to_owned())),
    }
}
