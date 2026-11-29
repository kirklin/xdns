//! The order in which what a name has is tried: its addresses (RFC 6724, section 6) and the
//! hosts of its service (RFC 2782).

use std::cmp::Ordering;
use std::net::{IpAddr, Ipv6Addr};

use crate::random::Numbers;
use crate::wire::Srv;

/// The policy table of RFC 6724, section 2.1: prefix, its length, precedence, label.
const POLICY: [(Ipv6Addr, u32, u8, u8); 9] = [
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1), 128, 50, 0),
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 0, 40, 1),
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96, 35, 4),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16, 30, 2),
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32, 5, 5),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7, 3, 13),
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 96, 1, 3),
    (Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10, 1, 11),
    (Ipv6Addr::new(0x3ffe, 0, 0, 0, 0, 0, 0, 0), 16, 1, 12),
];

/// An address as the 128 bits the rules work on: an IPv4 address as its mapped form.
fn bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => address.to_ipv6_mapped().to_bits(),
        IpAddr::V6(address) => address.to_bits(),
    }
}

/// How many bits two addresses have in common from the front.
fn common(a: u128, b: u128) -> u32 {
    (a ^ b).leading_zeros()
}

/// The precedence and the label of an address: those of the longest prefix of the table it
/// lies under.
fn policy(address: IpAddr) -> (u8, u8) {
    let address = bits(address);
    let (_, _, precedence, label) = POLICY.iter().filter(|(prefix, length, ..)| common(address, prefix.to_bits()) >= *length).max_by_key(|(_, length, ..)| *length).expect("the prefix that every address lies under");
    (*precedence, *label)
}

/// How far an address reaches (RFC 6724, section 3.1): 2 for the link, 5 for the site, 14 for
/// the world; for a multicast address, what the address itself says. An IPv4 address in the
/// form of IPv6 reaches as far as the IPv4 address.
fn scope(address: IpAddr) -> u8 {
    let address = match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    };
    match address {
        // IPv4 addresses of the link and of the host reach the link; every other one, private
        // ones included, counts as reaching the world (section 3.2).
        IpAddr::V4(address) if address.is_link_local() || address.is_loopback() => 2,
        IpAddr::V4(_) => 14,
        IpAddr::V6(address) if address.is_multicast() => address.octets()[1] & 0xf,
        IpAddr::V6(address) if address.is_loopback() || address.is_unicast_link_local() => 2,
        IpAddr::V6(address) if address.segments()[0] & 0xffc0 == 0xfec0 => 5,
        IpAddr::V6(_) => 14,
    }
}

/// Puts the addresses of a name into the order a program tries them in (RFC 6724, section 6).
/// `source` says which address the host would send from to reach an address, or nothing
/// where it cannot reach it.
///
/// The rules that need what a resolver does not know are left out: whether an address of the
/// host is deprecated, whether it is a home address, and whether the path is a tunnel. The
/// longest matching prefix decides between IPv6 addresses alone, within the 64 bits of a
/// network: for IPv4 addresses, those in the form of IPv6 among them, the length of the
/// network is not known, and the order of the server stands.
pub fn addresses(addresses: &mut [IpAddr], source: impl Fn(IpAddr) -> Option<IpAddr>) {
    let mut keyed: Vec<(IpAddr, Option<IpAddr>)> = addresses.iter().map(|address| (*address, source(*address))).collect();
    keyed.sort_by(|(a, source_a), (b, source_b)| {
        let prefer = |a_wins: bool, b_wins: bool| match (a_wins, b_wins) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => Ordering::Equal,
        };
        // Rule 1: avoid what cannot be reached.
        let reachable = prefer(source_a.is_some(), source_b.is_some());
        // Rule 2: prefer a destination that reaches as far as the address it is reached from.
        let scoped = |destination: &IpAddr, source: &Option<IpAddr>| source.is_some_and(|source| scope(source) == scope(*destination));
        let scopes = prefer(scoped(a, source_a), scoped(b, source_b));
        // Rule 5: prefer a destination of the same label as the address it is reached from.
        let labelled = |destination: &IpAddr, source: &Option<IpAddr>| source.is_some_and(|source| policy(source).1 == policy(*destination).1);
        let labels = prefer(labelled(a, source_a), labelled(b, source_b));
        // Rule 6: prefer the higher precedence. Rule 8: prefer the smaller scope.
        let precedence = policy(*b).0.cmp(&policy(*a).0);
        let reach = scope(*a).cmp(&scope(*b));
        // Rule 9: prefer the longer prefix in common with the address it is reached from. An
        // IPv4 address of the one form and of the other is one family, which rules 1 to 8 put
        // apart from IPv6 by its precedence: so the rule compares within a family alone, and
        // the order is one throughout.
        let native = |address: &IpAddr| matches!(address, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none());
        let shared = |destination: &IpAddr, source: &Option<IpAddr>| match (destination, source) {
            (IpAddr::V6(_), Some(source @ IpAddr::V6(_))) => common(bits(*destination), bits(*source)).min(64),
            _ => 0,
        };
        let prefix = if native(a) && native(b) { shared(b, source_b).cmp(&shared(a, source_a)) } else { Ordering::Equal };
        // Rule 10: otherwise the order stays, which a sort that is stable sees to.
        reachable.then(scopes).then(labels).then(precedence).then(reach).then(prefix)
    });
    for (slot, (address, _)) in addresses.iter_mut().zip(keyed) {
        *slot = address;
    }
}

/// Puts the hosts of a service into the order a client tries them in (RFC 2782): by rising
/// priority, and among those of one priority drawn at random, each with a chance in
/// proportion to its weight.
pub fn services(services: &mut Vec<Srv>, numbers: &mut Numbers) {
    services.sort_by_key(|service| service.priority);
    let mut ordered = Vec::with_capacity(services.len());
    let mut rest = std::mem::take(services);
    while let Some(first) = rest.first() {
        let priority = first.priority;
        let mut group: Vec<Srv> = rest.extract_if(.., |service| service.priority == priority).collect();
        // Those without weight come first in the list that is drawn from, so that they are
        // drawn only when the number drawn is zero.
        group.sort_by_key(|service| service.weight != 0);
        while !group.is_empty() {
            let total: u64 = group.iter().map(|service| u64::from(service.weight)).sum();
            let drawn = numbers.below(total + 1);
            let mut sum = 0;
            let at = group.iter().position(|service| {
                sum += u64::from(service.weight);
                sum >= drawn
            });
            ordered.push(group.remove(at.expect("a sum that reaches the number drawn")));
        }
    }
    *services = ordered;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Sorts destinations, each given with the address it is reached from.
    fn sorted(pairs: &[(&str, Option<&str>)]) -> Vec<String> {
        let mut destinations: Vec<IpAddr> = pairs.iter().map(|(destination, _)| ip(destination)).collect();
        addresses(&mut destinations, |destination| pairs.iter().find(|(of, _)| ip(of) == destination).and_then(|(_, source)| source.map(ip)));
        destinations.iter().map(IpAddr::to_string).collect()
    }

    /// The examples of RFC 6724, section 10.2.
    #[test]
    fn the_examples_of_the_standard_come_out_as_the_standard_says() {
        // Prefer matching scope.
        assert_eq!(sorted(&[("198.51.100.121", Some("198.51.100.117")), ("2001:db8:1::1", Some("2001:db8:1::2"))]), ["2001:db8:1::1", "198.51.100.121"]);
        assert_eq!(sorted(&[("198.51.100.121", Some("198.51.100.117")), ("2001:db8:1::1", Some("fe80::1"))]), ["198.51.100.121", "2001:db8:1::1"]);
        // Prefer higher precedence.
        assert_eq!(sorted(&[("10.1.2.3", Some("10.1.2.4")), ("2001:db8:1::1", Some("2001:db8:1::2"))]), ["2001:db8:1::1", "10.1.2.3"]);
        // Prefer smaller scope.
        assert_eq!(sorted(&[("2001:db8:1::1", Some("2001:db8:1::2")), ("fe80::1", Some("fe80::2"))]), ["fe80::1", "2001:db8:1::1"]);
        // Prefer matching label.
        assert_eq!(sorted(&[("2002:c633:6401::1", Some("2002:c633:6401::2")), ("2001:db8:1::1", Some("2002:c633:6401::2"))]), ["2002:c633:6401::1", "2001:db8:1::1"]);
        assert_eq!(sorted(&[("2002:c633:6401::1", Some("2002:c633:6401::2")), ("2001:db8:1::1", Some("2001:db8:1::2"))]), ["2001:db8:1::1", "2002:c633:6401::1"]);
        // Avoid unusable destinations.
        assert_eq!(sorted(&[("2001:db8:1::1", None), ("198.51.100.121", Some("198.51.100.117"))]), ["198.51.100.121", "2001:db8:1::1"]);
        // Prefer matching scope over higher precedence.
        assert_eq!(sorted(&[("2001:db8:1::1", Some("fe80::2")), ("fec0::1", Some("fec0::2")), ("fe80::1", Some("fe80::2"))]), ["fe80::1", "fec0::1", "2001:db8:1::1"]);
        // Prefer the longer prefix.
        assert_eq!(sorted(&[("2001:db8:1::1", Some("2001:db8:3ffe::2")), ("2001:db8:3ffe::1", Some("2001:db8:3ffe::2"))]), ["2001:db8:3ffe::1", "2001:db8:1::1"]);
    }

    #[test]
    fn the_order_of_the_server_stands_where_no_rule_decides() {
        let pairs = [("192.0.2.9", Some("192.0.2.1")), ("192.0.2.2", Some("192.0.2.1")), ("203.0.113.5", Some("192.0.2.1"))];
        assert_eq!(sorted(&pairs), ["192.0.2.9", "192.0.2.2", "203.0.113.5"]);
        // Within one network of IPv6, the bits of the host do not decide.
        let pairs = [("2001:db8:1:1::9", Some("2001:db8:1:1::1")), ("2001:db8:1:1::2", Some("2001:db8:1:1::1"))];
        assert_eq!(sorted(&pairs), ["2001:db8:1:1::9", "2001:db8:1:1::2"]);
        assert_eq!(sorted(&[]), Vec::<String>::new());
    }

    #[test]
    fn every_address_has_a_precedence_a_label_and_a_scope() {
        for (address, precedence, label, reach) in [
            ("::1", 50, 0, 2),
            ("2001:db8::1", 40, 1, 14),
            ("192.0.2.1", 35, 4, 14),
            ("10.0.0.1", 35, 4, 14),
            ("169.254.1.1", 35, 4, 2),
            ("127.0.0.1", 35, 4, 2),
            ("2002::1", 30, 2, 14),
            ("2001::1", 5, 5, 14),
            ("fd00::1", 3, 13, 14),
            ("::192.0.2.1", 1, 3, 14),
            ("fec0::1", 1, 11, 5),
            ("3ffe::1", 1, 12, 14),
            ("fe80::1", 40, 1, 2),
            ("ff02::1", 40, 1, 2),
            ("ff0e::1", 40, 1, 14),
            ("::ffff:192.0.2.1", 35, 4, 14),
            ("::ffff:127.0.0.1", 35, 4, 2),
            ("::ffff:169.254.1.1", 35, 4, 2),
        ] {
            assert_eq!((policy(ip(address)), scope(ip(address))), ((precedence, label), reach), "{address}");
        }
    }

    #[test]
    fn ipv4_addresses_in_both_forms_are_put_in_one_order() {
        // An IPv4 address, and IPv4 addresses in the form of IPv6 whose sources share prefixes
        // of different lengths with them: no rule tells them apart, and the order of the
        // server stands.
        let pairs = [("192.0.2.9", Some("192.0.2.1")), ("::ffff:192.0.2.2", Some("::ffff:192.0.2.1")), ("::ffff:203.0.113.5", Some("::ffff:192.0.2.1"))];
        assert_eq!(sorted(&pairs), ["192.0.2.9", "::ffff:192.0.2.2", "::ffff:203.0.113.5"]);
        let mut many: Vec<(String, Option<&str>)> = Vec::new();
        for index in 0..40u8 {
            many.push((format!("192.0.{index}.1"), Some("192.0.2.1")));
            many.push((format!("::ffff:10.{index}.0.1"), Some("::ffff:10.0.0.1")));
            many.push((format!("::ffff:192.0.2.{index}"), Some("::ffff:192.0.2.200")));
        }
        let pairs: Vec<(&str, Option<&str>)> = many.iter().map(|(destination, source)| (destination.as_str(), *source)).collect();
        assert_eq!(sorted(&pairs), pairs.iter().map(|(destination, _)| ip(destination).to_string()).collect::<Vec<_>>());
    }

    fn srv(priority: u16, weight: u16, port: u16) -> Srv {
        Srv { priority, weight, port, target: "host.example".parse().unwrap() }
    }

    #[test]
    fn the_hosts_of_a_service_come_by_priority_and_then_by_chance() {
        let mut numbers = Numbers::new([5; 32]);
        let mut firsts = [0u32; 3];
        for _ in 0..3_000 {
            let mut hosts = vec![srv(20, 1, 9), srv(10, 60, 1), srv(10, 30, 2), srv(10, 10, 3), srv(30, 0, 8)];
            services(&mut hosts, &mut numbers);
            assert_eq!(hosts.iter().map(|service| service.priority).collect::<Vec<_>>(), [10, 10, 10, 20, 30]);
            assert_eq!(hosts.iter().skip(3).map(|service| service.port).collect::<Vec<_>>(), [9, 8]);
            firsts[usize::from(hosts[0].port) - 1] += 1;
        }
        // Six, three and one in ten, give or take what chance does over three thousand draws.
        assert!((1_650..1_950).contains(&firsts[0]) && (780..1_020).contains(&firsts[1]) && (220..380).contains(&firsts[2]), "{firsts:?}");
    }

    #[test]
    fn a_host_without_weight_is_drawn_last_among_those_with() {
        let mut numbers = Numbers::new([6; 32]);
        let mut first = 0;
        for _ in 0..2_000 {
            let mut hosts = vec![srv(1, 100, 1), srv(1, 0, 2)];
            services(&mut hosts, &mut numbers);
            first += u32::from(hosts[0].port == 2);
        }
        // One time in a hundred and one.
        assert!((5..45).contains(&first), "{first}");
        let mut none: Vec<Srv> = Vec::new();
        services(&mut none, &mut numbers);
        assert!(none.is_empty());
        let mut all_zero = vec![srv(1, 0, 1), srv(1, 0, 2), srv(1, 0, 3)];
        services(&mut all_zero, &mut numbers);
        assert_eq!(all_zero.len(), 3);
    }
}
