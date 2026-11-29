//! What queries over HTTP have in common, whichever version of HTTP carries them (RFC 8484).

use std::io;

use super::Route;
use crate::wire::Message;

/// The media type of a message of the DNS (RFC 8484, section 6).
pub(crate) const MEDIA_TYPE: &str = "application/dns-message";

/// The name of the server as a request names it: with its port where that is not the one of
/// HTTPS, and an IPv6 address in brackets.
pub(crate) fn authority(route: &Route) -> io::Result<String> {
    let name = route.name()?;
    let host = if name.parse::<std::net::Ipv6Addr>().is_ok() { format!("[{name}]") } else { name.to_string() };
    Ok(if route.address.port() == 443 { host } else { format!("{host}:{}", route.address.port()) })
}

/// The address a query is sent to.
pub(crate) fn uri(route: &Route, path: &str) -> io::Result<http::Uri> {
    http::Uri::builder().scheme("https").authority(authority(route)?).path_and_query(path).build().map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

/// The message with the seconds of its records lowered by the age of the response that
/// carried it, which may have waited in a cache on the way (RFC 8484, section 5.1). A message
/// that cannot be read is left as it is, for whoever reads it next to refuse.
pub(crate) fn aged(bytes: Vec<u8>, age: u32) -> Vec<u8> {
    if age == 0 {
        return bytes;
    }
    let Ok(mut message) = Message::parse(&bytes) else { return bytes };
    for record in message.answers.iter_mut().chain(&mut message.authorities).chain(&mut message.additionals) {
        record.ttl = record.ttl.saturating_sub(age);
    }
    message.encode().unwrap_or(bytes)
}

/// The age a response says it has: none where it says nothing that is a number of seconds,
/// and the most this holds where it says more (RFC 9111, section 1.2.2).
pub(crate) fn age(headers: &http::HeaderMap) -> u32 {
    let Some(age) = headers.get(http::header::AGE).and_then(|age| age.to_str().ok()) else { return 0 };
    if age.is_empty() || !age.bytes().all(|digit| digit.is_ascii_digit()) {
        return 0;
    }
    age.parse().unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::engine::Transport;
    use crate::wire::{Data, Question, Record, Type};

    fn route(name: Option<&str>, address: &str) -> Route {
        Route { address: address.parse().unwrap(), transport: Transport::Https, name: name.map(Arc::from), link: None }
    }

    #[test]
    fn a_server_is_named_with_its_port_where_it_is_not_the_usual_one() {
        assert_eq!(authority(&route(Some("dns.example"), "192.0.2.1:443")).unwrap(), "dns.example");
        assert_eq!(authority(&route(Some("dns.example"), "192.0.2.1:8443")).unwrap(), "dns.example:8443");
        assert_eq!(authority(&route(Some("2001:db8::1"), "[2001:db8::1]:443")).unwrap(), "[2001:db8::1]");
        assert_eq!(authority(&route(Some("192.0.2.1"), "192.0.2.1:8443")).unwrap(), "192.0.2.1:8443");
        assert_eq!(authority(&route(None, "192.0.2.1:443")).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(uri(&route(Some("dns.example"), "192.0.2.1:8443"), "/dns-query").unwrap().to_string(), "https://dns.example:8443/dns-query");
        assert_eq!(uri(&route(Some("dns.example"), "192.0.2.1:443"), "no path").unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_response_that_waited_on_the_way_has_fewer_seconds_left() {
        let name: crate::wire::Name = "www.example".parse().unwrap();
        let mut message = Message::response_to(&Message::query(Question::new(name.clone(), Type::A)));
        message.answers = vec![Record::new(name.clone(), 300, Data::A("192.0.2.1".parse().unwrap())), Record::new(name, 20, Data::A("192.0.2.2".parse().unwrap()))];
        let bytes = message.encode().unwrap();
        assert_eq!(aged(bytes.clone(), 0), bytes);
        let later = Message::parse(&aged(bytes, 60)).unwrap();
        assert_eq!(later.answers.iter().map(|record| record.ttl).collect::<Vec<_>>(), [240, 0]);
        assert_eq!(aged(b"no message".to_vec(), 60), b"no message");

        let mut headers = http::HeaderMap::new();
        assert_eq!(age(&headers), 0);
        headers.insert(http::header::AGE, "37".parse().unwrap());
        assert_eq!(age(&headers), 37);
        headers.insert(http::header::AGE, "soon".parse().unwrap());
        assert_eq!(age(&headers), 0);
        headers.insert(http::header::AGE, "-5".parse().unwrap());
        assert_eq!(age(&headers), 0);
        // An age beyond what the number holds is the oldest there is.
        headers.insert(http::header::AGE, "99999999999999999999".parse().unwrap());
        assert_eq!(age(&headers), u32::MAX);
    }
}
