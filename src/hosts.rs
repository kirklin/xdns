//! The names and addresses that are known without asking: what a hosts file holds.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::names;
use crate::wire::Name;

/// Names with their addresses, and addresses with their names.
///
/// ```
/// use xdns::Hosts;
/// let hosts = Hosts::parse("192.0.2.7 printer printer.example # the one upstairs\n::1 localhost");
/// assert_eq!(hosts.addresses(&"PRINTER.example".parse().unwrap()), ["192.0.2.7".parse::<std::net::IpAddr>().unwrap()]);
/// assert_eq!(hosts.names("192.0.2.7".parse().unwrap())[0].to_string(), "printer.");
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hosts {
    by_name: HashMap<Name, Vec<IpAddr>>,
    by_address: HashMap<IpAddr, Vec<Name>>,
}

impl Hosts {
    /// No names.
    pub fn new() -> Hosts {
        Hosts::default()
    }

    /// What the text of a hosts file says: on each line an address and the names it has, the
    /// first of them the one the address is known by; everything behind a `#` is a remark.
    /// A line whose first word is no address is passed over, and so is a word that is no
    /// name. A name with letters outside ASCII is kept in its ASCII form (UTS 46), the form
    /// it is asked for in.
    pub fn parse(text: &str) -> Hosts {
        let mut hosts = Hosts::new();
        for line in text.lines() {
            let mut words = line.split('#').next().unwrap_or_default().split_whitespace();
            // The zone behind a link-local address says which interface, not which host.
            let Some(address) = words.next().and_then(|word| word.split('%').next()).and_then(|word| word.parse::<IpAddr>().ok()) else { continue };
            for (name, _) in words.filter_map(names::named) {
                hosts.insert(name, address);
            }
        }
        hosts
    }

    /// Takes every name and address of `other`, behind the ones that are here.
    pub fn extend(&mut self, other: &Hosts) {
        // An address keeps its names in the order they were given, and a name its addresses:
        // going through both sides gives every pair once in each order.
        for (address, names) in &other.by_address {
            let mine = self.by_address.entry(*address).or_default();
            mine.extend(names.iter().filter(|name| !mine.contains(name)).cloned().collect::<Vec<_>>());
        }
        for (name, addresses) in &other.by_name {
            let mine = self.by_name.entry(name.clone()).or_default();
            mine.extend(addresses.iter().filter(|address| !mine.contains(address)).copied().collect::<Vec<_>>());
        }
    }

    /// Gives a name an address, behind the ones it has, and the address the name, behind the
    /// ones it has.
    pub fn insert(&mut self, name: Name, address: IpAddr) {
        let addresses = self.by_name.entry(name.clone()).or_default();
        if !addresses.contains(&address) {
            addresses.push(address);
        }
        let names = self.by_address.entry(address).or_default();
        if !names.contains(&name) {
            names.push(name);
        }
    }

    /// The addresses of a name, in the order they were given.
    pub fn addresses(&self, name: &Name) -> &[IpAddr] {
        self.by_name.get(name).map_or(&[], Vec::as_slice)
    }

    /// The names of an address, the one it is known by first.
    pub fn names(&self, address: IpAddr) -> &[Name] {
        self.by_address.get(&address).map_or(&[], Vec::as_slice)
    }

    /// Whether there are no names.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_hosts_file_is_read_line_by_line() {
        let text = "\
# a remark
127.0.0.1\tlocalhost
::1             localhost ip6-localhost
fe80::1%lo0     localhost
192.0.2.7 printer printer.example   # upstairs
192.0.2.8 printer
not-an-address  name
192.0.2.9
   192.0.2.10   spaced

192.0.2.11 bad..name good
";
        let hosts = Hosts::parse(text);
        assert_eq!(hosts.addresses(&name("localhost")), [ip("127.0.0.1"), ip("::1"), ip("fe80::1")]);
        assert_eq!(hosts.addresses(&name("printer")), [ip("192.0.2.7"), ip("192.0.2.8")]);
        assert_eq!(hosts.addresses(&name("PRINTER.EXAMPLE.")), [ip("192.0.2.7")]);
        assert_eq!(hosts.names(ip("192.0.2.7")), [name("printer"), name("printer.example")]);
        assert_eq!(hosts.names(ip("::1")), [name("localhost"), name("ip6-localhost")]);
        assert_eq!(hosts.addresses(&name("spaced")), [ip("192.0.2.10")]);
        assert_eq!(hosts.addresses(&name("good")), [ip("192.0.2.11")]);
        assert!(hosts.addresses(&name("name")).is_empty() && hosts.names(ip("192.0.2.9")).is_empty());
        assert!(!hosts.is_empty() && Hosts::parse("# nothing\n\n").is_empty());
    }

    #[test]
    fn a_name_outside_ascii_is_known_in_the_form_it_is_asked_for_in() {
        let hosts = Hosts::parse("192.0.2.20 bücher.example 例子.测试\n192.0.2.21 xn--bcher-kva.example");
        assert_eq!(hosts.addresses(&name("xn--bcher-kva.example")), [ip("192.0.2.20"), ip("192.0.2.21")]);
        assert_eq!(hosts.addresses(&name("xn--fsqu00a.xn--0zwm56d")), [ip("192.0.2.20")]);
        assert_eq!(hosts.names(ip("192.0.2.20")), [name("xn--bcher-kva.example"), name("xn--fsqu00a.xn--0zwm56d")]);
    }

    #[test]
    fn the_names_of_another_come_behind_the_ones_that_are_here() {
        let mut hosts = Hosts::parse("192.0.2.1 a first\n192.0.2.2 b");
        hosts.extend(&Hosts::parse("192.0.2.9 a\n192.0.2.1 a second\n192.0.2.3 c"));
        assert_eq!(hosts.addresses(&name("a")), [ip("192.0.2.1"), ip("192.0.2.9")]);
        assert_eq!(hosts.names(ip("192.0.2.1")), [name("a"), name("first"), name("second")]);
        assert_eq!((hosts.addresses(&name("b")), hosts.addresses(&name("c"))), (&[ip("192.0.2.2")][..], &[ip("192.0.2.3")][..]));
        assert_eq!(hosts.names(ip("192.0.2.9")), [name("a")]);
    }

    #[test]
    fn a_name_is_given_an_address_once() {
        let mut hosts = Hosts::new();
        hosts.insert(name("a"), ip("192.0.2.1"));
        hosts.insert(name("A"), ip("192.0.2.1"));
        hosts.insert(name("a"), ip("192.0.2.2"));
        assert_eq!(hosts.addresses(&name("a")), [ip("192.0.2.1"), ip("192.0.2.2")]);
        assert_eq!(hosts.names(ip("192.0.2.1")), [name("a")]);
    }
}
