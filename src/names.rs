//! Names that are not asked for as they come: the names that standards set apart, the names
//! that mean something on the network of the host alone, and the names that get search
//! domains behind them.

use std::sync::OnceLock;

use crate::wire::Name;

/// What a name that standards set apart is answered with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Special {
    /// The name is the host itself: `localhost` and every name under it (RFC 6761, section
    /// 6.3).
    Loopback,
    /// The name does not exist: `invalid` (RFC 6761, section 6.4) and `onion` (RFC 7686), with
    /// every name under them.
    Missing,
    /// The name is looked up among the hosts on the link: `local` and every name under it
    /// (RFC 6762, section 3).
    Link,
}

fn parsed(text: &str) -> Name {
    text.parse().expect("a name")
}

/// The name a text stands for, and whether it was written with the dot of the root; nothing
/// for a text that is no name. A name with letters outside ASCII is turned into its ASCII
/// form first (UTS 46), as the names that are asked for are.
pub(crate) fn named(text: &str) -> Option<(Name, bool)> {
    if text.is_ascii() {
        return Name::from_text(text).ok();
    }
    Name::from_text(&idna::domain_to_ascii(text).ok()?).ok()
}

/// What a name that standards set apart is answered with; nothing for every other name.
pub(crate) fn special(name: &Name) -> Option<Special> {
    static NAMES: OnceLock<[(Name, Special); 4]> = OnceLock::new();
    let names = NAMES.get_or_init(|| [(parsed("localhost"), Special::Loopback), (parsed("invalid"), Special::Missing), (parsed("onion"), Special::Missing), (parsed("local"), Special::Link)]);
    names.iter().find(|(suffix, _)| name.ends_with(suffix)).map(|(_, special)| *special)
}

/// Whether a name means something on the network of the host alone, and is asked of the
/// servers of that network or of none: a name under `home.arpa` (RFC 8375), and the names of
/// the addresses that are not routed between networks (RFC 6303; RFC 7793 for 100.64.0.0/10).
pub(crate) fn stays_local(name: &Name) -> bool {
    static ZONES: OnceLock<Vec<Name>> = OnceLock::new();
    let zones = ZONES.get_or_init(|| {
        let mut zones = vec![parsed("home.arpa")];
        let v4 = ["10", "168.192", "0", "127", "254.169", "2.0.192", "100.51.198", "113.0.203", "255.255.255.255"];
        zones.extend(v4.iter().map(|zone| parsed(&format!("{zone}.in-addr.arpa"))));
        zones.extend((16..32).map(|second| parsed(&format!("{second}.172.in-addr.arpa"))));
        zones.extend((64..128).map(|second| parsed(&format!("{second}.100.in-addr.arpa"))));
        let zeros = "0.".repeat(31);
        let v6 = [format!("0.{zeros}ip6.arpa"), format!("1.{zeros}ip6.arpa"), "d.f.ip6.arpa".to_owned(), "8.e.f.ip6.arpa".to_owned(), "9.e.f.ip6.arpa".to_owned(), "a.e.f.ip6.arpa".to_owned(), "b.e.f.ip6.arpa".to_owned(), "8.b.d.0.1.0.0.2.ip6.arpa".to_owned()];
        zones.extend(v6.iter().map(|zone| parsed(zone)));
        zones
    });
    zones.iter().any(|zone| name.ends_with(zone))
}

/// The names to ask for in place of `name`, in the order they are tried (RFC 1123, section
/// 6.1.4.3, as resolvers have come to do it).
///
/// A name that was written with the dot of the root is asked for as it is. A name with at
/// least `ndots` dots is asked for as it is first, and then with each search domain behind
/// it; a name with fewer dots the other way round. A name that would be too long with a
/// domain behind it is left out.
pub(crate) fn candidates(name: &Name, rooted: bool, search: &[Name], ndots: u8) -> Vec<Name> {
    if rooted || name.is_root() {
        return vec![name.clone()];
    }
    let mut candidates: Vec<Name> = Vec::with_capacity(search.len() + 1);
    let mut add = |candidate: Name| {
        if !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    };
    let dots = name.label_count() - 1;
    if dots >= usize::from(ndots) {
        add(name.clone());
    }
    search.iter().filter_map(|domain| name.join(domain).ok()).for_each(&mut add);
    add(name.clone());
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    fn names(texts: &[&str]) -> Vec<Name> {
        texts.iter().map(|text| name(text)).collect()
    }

    #[test]
    fn the_names_that_standards_set_apart_are_known() {
        for (text, expected) in [
            ("localhost", Some(Special::Loopback)),
            ("LocalHost.", Some(Special::Loopback)),
            ("a.b.localhost", Some(Special::Loopback)),
            ("invalid", Some(Special::Missing)),
            ("x.invalid", Some(Special::Missing)),
            ("abcdefghijklmnop.onion", Some(Special::Missing)),
            ("printer.local", Some(Special::Link)),
            ("local", Some(Special::Link)),
            ("localhost.example", None),
            ("notlocalhost", None),
            ("example.com", None),
            ("test", None),
            (".", None),
        ] {
            assert_eq!(special(&name(text)), expected, "{text}");
        }
    }

    #[test]
    fn the_names_of_one_network_stay_on_it() {
        for local in [
            "nas.home.arpa",
            "home.arpa",
            "1.0.0.10.in-addr.arpa",
            "5.1.16.172.in-addr.arpa",
            "5.1.31.172.in-addr.arpa",
            "1.1.168.192.in-addr.arpa",
            "1.0.0.127.in-addr.arpa",
            "1.1.254.169.in-addr.arpa",
            "1.2.0.192.in-addr.arpa",
            "1.0.64.100.in-addr.arpa",
            "1.0.127.100.in-addr.arpa",
            "255.255.255.255.in-addr.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
        ] {
            assert!(stays_local(&name(local)), "{local}");
        }
        for public in [
            "example.com",
            "printer",
            "printer.example",
            "arpa",
            ".",
            "1.1.1.1.in-addr.arpa",
            "5.1.15.172.in-addr.arpa",
            "5.1.32.172.in-addr.arpa",
            "1.0.128.100.in-addr.arpa",
            "1.0.63.100.in-addr.arpa",
            "8.8.8.8.in-addr.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.ip6.arpa",
            "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
        ] {
            assert!(!stays_local(&name(public)), "{public}");
        }
    }

    #[test]
    fn a_short_name_gets_the_search_domains_first() {
        let search = names(&["corp.example", "example.net"]);
        assert_eq!(candidates(&name("host"), false, &search, 1), names(&["host.corp.example", "host.example.net", "host"]));
        assert_eq!(candidates(&name("host.sub"), false, &search, 1), names(&["host.sub", "host.sub.corp.example", "host.sub.example.net"]));
        assert_eq!(candidates(&name("host.sub"), false, &search, 2), names(&["host.sub.corp.example", "host.sub.example.net", "host.sub"]));
        assert_eq!(candidates(&name("host"), false, &search, 0), names(&["host", "host.corp.example", "host.example.net"]));
    }

    #[test]
    fn a_rooted_name_is_asked_for_as_it_is() {
        let search = names(&["corp.example"]);
        assert_eq!(candidates(&name("host"), true, &search, 1), names(&["host"]));
        assert_eq!(candidates(&Name::root(), false, &search, 1), [Name::root()]);
        assert_eq!(candidates(&name("host"), false, &[], 1), names(&["host"]));
    }

    #[test]
    fn a_name_is_tried_once_and_only_where_it_fits() {
        // The root as a search domain gives the name itself.
        let search = [Name::root(), name("corp.example"), name("CORP.example")];
        assert_eq!(candidates(&name("host"), false, &search, 1), names(&["host", "host.corp.example"]));
        let long = name(&format!("{0}.{0}.{0}.{0}", "a".repeat(60)));
        assert_eq!(candidates(&long, false, &names(&["corp.example"]), 5), std::slice::from_ref(&long));
    }
}
