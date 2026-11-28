//! The resolver and the server of this library over TLS and over HTTP/2, on the loopback
//! interface, with a certificate that is made for the test.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use xdns::io::{Runtime, Tokio};
use xdns::serve::{Query, Reply, Server as Serving, Via};
use xdns::wire::{Data, EdnsOption, Name, Rcode, Record, Type};
use xdns::{Error, Options, Resolver, Scope, Server};

fn name(text: &str) -> Name {
    text.parse().unwrap()
}

/// A certificate for `localhost` and the loopback address, signed by itself, with its key.
fn certificate() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    (made.cert.der().clone(), PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der())))
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A server that shows the certificate.
fn server_config(certificate: &CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Arc<rustls::ServerConfig> {
    let config = rustls::ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().unwrap().with_no_client_auth();
    Arc::new(config.with_single_cert(vec![certificate.clone()], key).unwrap())
}

/// A client that trusts the certificate and no other.
fn client_config(certificate: &CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    Arc::new(rustls::ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth())
}

/// What a test server was asked: how, by whom, and whether the query was padded to a
/// multiple of 128 bytes.
#[derive(Clone, Default)]
struct Asked(Arc<Mutex<Vec<(Via, SocketAddr, bool)>>>);

impl Asked {
    fn all(&self) -> Vec<(Via, SocketAddr, bool)> {
        self.0.lock().unwrap().clone()
    }
}

/// A server that answers every name with the address 192.0.2.1, except those under
/// `missing.example`, which do not exist.
fn handler(asked: Asked) -> Serving {
    Serving::new(move |query: Query| {
        let padded = query.message.edns.as_ref().is_some_and(|edns| edns.options.iter().any(|option| matches!(option, EdnsOption::Padding(_)))) && query.message.encode().unwrap().len().is_multiple_of(128);
        asked.0.lock().unwrap().push((query.via, query.peer, padded));
        let mut response = query.response();
        let question = query.question();
        if question.name.ends_with(&name("missing.example")) {
            response.rcode = Rcode::NXDOMAIN;
        } else if question.kind == Type::A {
            response.answers.push(Record::new(question.name.clone(), 300, Data::A("192.0.2.1".parse().unwrap())));
        }
        std::future::ready(Reply::Message(response))
    })
}

/// A server over TLS and one over HTTP/2 on the loopback, with a certificate of their own,
/// and a client set up to trust it.
struct Fixture {
    tls: SocketAddr,
    https: SocketAddr,
    trust: Arc<rustls::ClientConfig>,
    asked: Asked,
}

async fn fixture() -> Fixture {
    let (certificate, key) = certificate();
    let config = server_config(&certificate, key);
    let asked = Asked::default();
    let server = handler(asked.clone()).idle(Duration::from_millis(300));
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (tls, https) = (Tokio.listen(loopback).unwrap(), Tokio.listen(loopback).unwrap());
    let addresses = (tls.local_addr().unwrap(), https.local_addr().unwrap());
    tokio::spawn(server.serve_tls(tls, config.clone(), Arc::new(Tokio)));
    tokio::spawn(server.serve_https(https, config, "/dns-query", Arc::new(Tokio)));
    Fixture { tls: addresses.0, https: addresses.1, trust: client_config(&certificate), asked }
}

fn loopback() -> IpAddr {
    "127.0.0.1".parse().unwrap()
}

fn resolver(server: Server, trust: Option<Arc<rustls::ClientConfig>>) -> Resolver {
    let options = Options { timeout: Duration::from_secs(2), attempts: 1, ..Options::default() };
    let mut builder = Resolver::builder().system(false).scope(Scope::new(vec![server])).options(options);
    if let Some(trust) = trust {
        builder = builder.tls(trust);
    }
    let (resolver, driver) = builder.build(Tokio).unwrap();
    tokio::spawn(driver);
    resolver
}

#[tokio::test]
async fn questions_are_answered_over_tls() {
    let fixture = fixture().await;
    let resolver = resolver(Server::tls("localhost").at(&[loopback()]).port(fixture.tls.port()), Some(fixture.trust.clone()));
    let lookups: Vec<_> = (0..30).map(|index| resolver.query(&format!("host{index}.example"), Type::A)).collect();
    for lookup in lookups {
        assert!(lookup.await.unwrap().has_data());
    }
    assert_eq!(resolver.lookup_ip("gone.missing.example").await, Err(Error::NotFound));
    // Every query came under TLS, padded, and all of them on one connection.
    let asked = fixture.asked.all();
    assert_eq!(asked.len(), 32);
    assert!(asked.iter().all(|(via, peer, padded)| *via == Via::Encrypted && *peer == asked[0].1 && *padded), "{asked:?}");

    // The server ends a connection that is idle, and the next question makes a new one.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(resolver.query("later.example", Type::A).await.unwrap().has_data());
    assert_ne!(fixture.asked.all().last().unwrap().1, asked[0].1);
    assert_eq!(resolver.stats().failures, 0);
}

#[tokio::test]
async fn a_server_by_its_address_is_checked_against_its_certificate_too() {
    let fixture = fixture().await;
    let resolver = resolver(Server::tls("127.0.0.1").port(fixture.tls.port()), Some(fixture.trust.clone()));
    assert!(resolver.query("www.example", Type::A).await.unwrap().has_data());
}

#[tokio::test]
async fn a_certificate_that_is_not_trusted_or_not_for_the_name_ends_the_question() {
    let fixture = fixture().await;
    // The certificates the system trusts do not include the one of the test.
    let untrusting = resolver(Server::tls("localhost").at(&[loopback()]).port(fixture.tls.port()), None);
    assert!(matches!(untrusting.query("www.example", Type::A).await, Err(Error::Network(_))));
    // The certificate is for `localhost`, and the server is asked for under another name.
    let misnamed = resolver(Server::tls("dns.example").at(&[loopback()]).port(fixture.tls.port()), Some(fixture.trust.clone()));
    assert!(matches!(misnamed.query("www.example", Type::A).await, Err(Error::Network(_))));
    let over_https = resolver(Server::https("dns.example").at(&[loopback()]).port(fixture.https.port()), Some(fixture.trust.clone()));
    assert!(matches!(over_https.query("www.example", Type::A).await, Err(Error::Network(_))));
    assert_eq!(fixture.asked.all().len(), 0);
}

#[tokio::test]
async fn questions_are_answered_over_http2() {
    let fixture = fixture().await;
    let resolver = resolver(Server::https("localhost").at(&[loopback()]).port(fixture.https.port()), Some(fixture.trust.clone()));
    let lookups: Vec<_> = (0..30).map(|index| resolver.query(&format!("host{index}.example"), Type::A)).collect();
    for lookup in lookups {
        let answer = lookup.await.unwrap();
        assert_eq!(answer.data().count(), 1);
    }
    assert_eq!(resolver.lookup_ip("gone.missing.example").await, Err(Error::NotFound));
    let asked = fixture.asked.all();
    assert_eq!(asked.len(), 32);
    assert!(asked.iter().all(|(via, peer, padded)| *via == Via::Encrypted && *peer == asked[0].1 && *padded), "{asked:?}");

    // The server ends a connection that is idle, and the next question makes a new one.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(resolver.query("later.example", Type::A).await.unwrap().has_data());
    assert_ne!(fixture.asked.all().last().unwrap().1, asked[0].1);
    assert_eq!(resolver.stats().failures, 0);
}

#[tokio::test]
async fn a_path_the_server_does_not_have_ends_the_question() {
    let fixture = fixture().await;
    let resolver = resolver(Server::https("localhost").at(&[loopback()]).port(fixture.https.port()).path("/other"), Some(fixture.trust.clone()));
    assert_eq!(resolver.query("www.example", Type::A).await, Err(Error::Network(std::io::ErrorKind::InvalidData)));
    assert_eq!(fixture.asked.all().len(), 0);
}

#[tokio::test]
async fn a_server_that_speaks_another_protocol_on_the_port_ends_the_question() {
    let fixture = fixture().await;
    // The port of the server over TLS, asked over HTTP/2: the two do not agree on a protocol.
    let resolver = resolver(Server::https("localhost").at(&[loopback()]).port(fixture.tls.port()), Some(fixture.trust.clone()));
    assert!(matches!(resolver.query("www.example", Type::A).await, Err(Error::Network(_))));
    assert_eq!(fixture.asked.all().len(), 0);
}
