//! The settings of the host: its resolvers, its search domains and its hosts entries, read
//! and followed as they change.

use std::io;
use std::path::{Path, PathBuf};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use hostnet::resolvers::Resolvers;
use hostnet::{Family, Monitor, Watcher};

use crate::config::{Config, Options, Scope, Server};
use crate::driver::Follow;
use crate::hosts::Hosts;
use crate::io::Runtime;
use crate::names;
use crate::sync::BoxFuture;
use crate::wire::Name;

/// How often the files that the settings of the host are read from are looked at for a
/// change, which the system tells nobody of.
const FILES_CHECK: Duration = Duration::from_secs(5);

/// Where the system keeps its hosts entries.
fn hosts_path() -> PathBuf {
    #[cfg(windows)]
    return PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into())).join("System32\\drivers\\etc\\hosts");
    #[cfg(not(windows))]
    PathBuf::from("/etc/hosts")
}

/// When a file was last written; nothing for a host without the file.
fn written(path: &Path) -> io::Result<Option<SystemTime>> {
    match std::fs::metadata(path) {
        Ok(metadata) => metadata.modified().map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The hosts file as it was read last.
struct HostsFile {
    path: PathBuf,
    modified: Option<SystemTime>,
    hosts: Hosts,
}

impl HostsFile {
    fn read() -> io::Result<HostsFile> {
        let mut file = HostsFile { path: hosts_path(), modified: None, hosts: Hosts::new() };
        file.load()?;
        Ok(file)
    }

    /// Reads the file, and notes when it was written once what was written is read.
    fn load(&mut self) -> io::Result<()> {
        let modified = written(&self.path)?;
        let hosts = match modified {
            Some(_) => Hosts::parse(&String::from_utf8_lossy(&std::fs::read(&self.path)?)),
            None => Hosts::new(),
        };
        (self.modified, self.hosts) = (modified, hosts);
        Ok(())
    }

    /// Reads the file again if it was written since it was read, and says whether it was read
    /// again. A file that cannot be read at that moment keeps the entries it had, and is read
    /// again at the next look.
    fn refresh(&mut self) -> bool {
        matches!(written(&self.path), Ok(written) if written != self.modified) && self.load().is_ok()
    }
}

/// How queries are made on a host that keeps that in `/etc/resolv.conf`: what the file says
/// of the dots a name needs, of the time a server has and of the times the servers are gone
/// through takes the place of what `options` has.
fn options(options: Options) -> Options {
    #[cfg(all(unix, not(target_vendor = "apple")))]
    if let Some(file) = std::fs::read("/etc/resolv.conf").ok().and_then(|text| resolv_conf::Config::parse(text).ok()) {
        // The bounds are those the resolver of the C library keeps these within.
        return Options {
            ndots: file.ndots.min(15) as u8,
            timeout: Duration::from_secs(u64::from(file.timeout.clamp(1, 30))),
            attempts: file.attempts.clamp(1, 5) as u8,
            rotate: file.rotate,
            ..options
        };
    }
    options
}

/// The resolvers of the host as scopes: those of the host as a whole first, then those of the
/// interfaces the default routes leave through, then the others. Each is of the network of
/// the host, asked through its interface, and for the names under the domains the host has
/// it for: the root among those, which hostnet writes as `.`, makes it a scope for every name
/// as well.
fn scopes(mut resolvers: Vec<Resolvers>, monitor: Option<&Monitor>) -> Vec<Scope> {
    let defaults: Vec<u32> = [Family::V4, Family::V6].into_iter().filter_map(|family| monitor?.default_route(family)).map(|route| route.link).collect();
    resolvers.sort_by_key(|resolvers| match resolvers.link {
        None => 0,
        Some(link) => defaults.iter().position(|of| *of == link).map_or(3, |position| 1 + position),
    });
    let names = |domains: &[String]| -> Vec<Name> { domains.iter().filter_map(|domain| names::named(domain)).map(|(name, _)| name).collect() };
    let scope = |resolvers: Resolvers| {
        let domains = names(&resolvers.domains);
        // Resolvers for some domains, of which none is a name, are for no name at all.
        if domains.is_empty() && !resolvers.domains.is_empty() {
            return None;
        }
        Some(Scope { servers: resolvers.servers.iter().map(|server| Server::plain(*server)).collect(), search: names(&resolvers.search), domains, link: resolvers.link, local: true, ..Scope::default() })
    };
    resolvers.into_iter().filter(|resolvers| !resolvers.servers.is_empty()).filter_map(scope).collect()
}

/// The settings of the host, put behind what the program set up itself.
pub(crate) struct System {
    base: Config,
    resolvers: Option<Watcher<Resolvers>>,
    /// The resolvers as the system told of them last.
    known: Vec<Resolvers>,
    monitor: Option<Monitor>,
    hosts: HostsFile,
    /// How queries are made, as the file of the system that says so said it last.
    options: Options,
    /// The timer that has the files looked at again.
    check: Option<BoxFuture<()>>,
}

impl System {
    /// Reads the settings of the host and begins to follow them.
    pub fn new(base: Config) -> io::Result<System> {
        // A system that tells a program nothing of its routes still tells its resolvers.
        let monitor = match Monitor::builder().build() {
            Ok(monitor) => Some(monitor),
            Err(error) if error.kind() == io::ErrorKind::Unsupported => None,
            Err(error) => return Err(error),
        };
        let resolvers = hostnet::resolvers::watch()?;
        let options = options(base.options.clone());
        Ok(System { known: resolvers.snapshot(), resolvers: Some(resolvers), monitor, hosts: HostsFile::read()?, options, check: None, base })
    }

    /// The configuration as the host is now: the scopes and hosts entries of the program in
    /// front of those of the host.
    pub fn config(&self) -> Config {
        let mut config = self.base.clone();
        config.scopes.extend(scopes(self.known.clone(), self.monitor.as_ref()));
        config.hosts.extend(&self.hosts.hosts);
        config.options = self.options.clone();
        config
    }

    /// Looks at the files the settings are read from, and says whether what they say has
    /// changed.
    fn refresh(&mut self) -> bool {
        let hosts = self.hosts.refresh();
        let options = options(self.base.options.clone());
        let changed = options != self.options;
        self.options = options;
        hosts || changed
    }
}

impl Follow for System {
    fn poll_change(&mut self, cx: &mut Context<'_>, runtime: &dyn Runtime) -> Poll<Config> {
        let mut changed = false;
        while let Some(watcher) = &mut self.resolvers {
            match watcher.poll_next(cx) {
                Poll::Ready(Ok(_)) => {
                    self.known = watcher.snapshot();
                    changed = true;
                }
                // The system no longer tells of its resolvers: the ones it told of last stay.
                Poll::Ready(Err(_)) => self.resolvers = None,
                Poll::Pending => break,
            }
        }
        if let Some(monitor) = &mut self.monitor {
            match monitor.poll_changed(cx) {
                Poll::Ready(Ok(())) => changed = true,
                Poll::Ready(Err(_)) => self.monitor = None,
                Poll::Pending => {}
            }
        }
        // The file of the resolvers that has changed may say something else of how queries are
        // made too.
        if changed {
            self.options = options(self.base.options.clone());
        }
        // The files are looked at once each time the timer runs out, and the next timer is set
        // to wake the driver for the next look.
        if self.check.get_or_insert_with(|| runtime.sleep(FILES_CHECK)).as_mut().poll(cx).is_ready() {
            changed |= self.refresh();
            let mut next = runtime.sleep(FILES_CHECK);
            self.check = next.as_mut().poll(cx).is_pending().then_some(next);
        }
        if changed { Poll::Ready(self.config()) } else { Poll::Pending }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Name;

    fn set(link: Option<u32>, servers: &[&str], search: &[&str]) -> Resolvers {
        Resolvers::new(link, &servers.iter().map(|server| server.parse().unwrap()).collect::<Vec<_>>()).search(search)
    }

    #[test]
    fn the_resolvers_of_the_host_come_before_those_of_its_interfaces() {
        let resolvers = vec![set(Some(9), &["192.0.2.9"], &[]), set(Some(4), &[], &["empty.example"]), set(None, &["192.0.2.1", "2001:db8::1"], &["corp.example", "bad..name"]), set(Some(2), &["192.0.2.2"], &["lan.example"])];
        let scopes = scopes(resolvers, None);
        assert_eq!(scopes.iter().map(|scope| scope.link).collect::<Vec<_>>(), [None, Some(9), Some(2)]);
        assert_eq!(scopes[0].servers, [Server::plain("192.0.2.1".parse().unwrap()), Server::plain("2001:db8::1".parse().unwrap())]);
        assert_eq!(scopes[0].search, ["corp.example".parse().unwrap()]);
        assert!(scopes.iter().all(|scope| scope.local && scope.domains.is_empty()));
    }

    #[test]
    fn the_resolvers_of_some_domains_are_asked_for_those_alone() {
        let vpn = set(Some(7), &["10.0.0.53"], &["corp.example"]).domains(&["corp.example", "lab.example"]);
        let both = set(Some(8), &["10.1.0.53"], &[]).domains(&["home.example", "."]);
        let scopes = scopes(vec![set(None, &["192.0.2.1"], &[]), vpn, both], None);
        let domains = |index: usize| scopes[index].domains.iter().map(Name::to_string).collect::<Vec<_>>();
        assert_eq!((domains(0), domains(1), domains(2)), (Vec::<String>::new(), vec!["corp.example.".to_owned(), "lab.example.".to_owned()], vec!["home.example.".to_owned(), ".".to_owned()]));
        assert_eq!(scopes[2].domains[1], Name::root());
    }

    #[test]
    fn resolvers_for_domains_none_of_which_is_a_name_are_for_no_name() {
        let broken = set(Some(7), &["10.0.0.53"], &[]).domains(&["bad..name"]);
        let mixed = set(Some(8), &["10.1.0.53"], &[]).domains(&["bad..name", "corp.example", "bücher.example"]);
        let scopes = scopes(vec![set(None, &["192.0.2.1"], &[]), broken, mixed], None);
        assert_eq!(scopes.iter().map(|scope| scope.link).collect::<Vec<_>>(), [None, Some(8)]);
        assert_eq!(scopes[1].domains, ["corp.example".parse::<Name>().unwrap(), "xn--bcher-kva.example".parse().unwrap()]);
    }

    #[test]
    fn the_resolvers_the_system_told_of_last_stay_when_it_tells_no_more() {
        let mut system = System::new(Config::default()).unwrap();
        let before = system.config();
        // The watcher of the system has failed.
        system.resolvers = None;
        assert_eq!(system.config().scopes, before.scopes);
    }

    /// A runtime whose timers run out as soon as they are set, and which has no network.
    struct Hasty;

    impl Runtime for Hasty {
        fn udp(&self, _: std::net::SocketAddr, _: Option<u32>) -> io::Result<Box<dyn crate::io::Datagram>> {
            Err(io::ErrorKind::Unsupported.into())
        }

        fn tcp(&self, _: std::net::SocketAddr, _: Option<u32>) -> BoxFuture<io::Result<Box<dyn crate::io::Stream>>> {
            Box::pin(std::future::ready(Err(io::ErrorKind::Unsupported.into())))
        }

        fn bind_udp(&self, _: std::net::SocketAddr) -> io::Result<Box<dyn crate::io::Socket>> {
            Err(io::ErrorKind::Unsupported.into())
        }

        fn listen(&self, _: std::net::SocketAddr) -> io::Result<Box<dyn crate::io::Listener>> {
            Err(io::ErrorKind::Unsupported.into())
        }

        fn sleep(&self, _: Duration) -> BoxFuture<()> {
            Box::pin(std::future::ready(()))
        }
    }

    #[test]
    fn the_files_are_looked_at_once_however_quick_the_timers() {
        let mut system = System::new(Config::default()).unwrap();
        let (done, looked) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            for _ in 0..3 {
                let _ = system.poll_change(&mut cx, &Hasty);
            }
            done.send(()).unwrap();
        });
        assert_eq!(looked.recv_timeout(Duration::from_secs(2)), Ok(()));
    }

    #[cfg(unix)]
    #[test]
    fn a_hosts_file_that_cannot_be_read_for_a_moment_is_read_again() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("xdns-hosts-{}", std::process::id()));
        std::fs::write(&path, "192.0.2.1 first.test\n").unwrap();
        let mut file = HostsFile { path: path.clone(), modified: None, hosts: Hosts::new() };
        file.load().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        // The file is written anew, and cannot be read when it is looked at.
        std::fs::write(&path, "192.0.2.2 second.test\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let read = file.refresh();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        // One who may read every file has read it then; anyone else reads it now.
        assert!(read || file.refresh());
        assert_eq!(file.hosts.addresses(&"second.test".parse().unwrap()), ["192.0.2.2".parse::<std::net::IpAddr>().unwrap()]);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn the_interface_of_the_default_route_comes_first_among_the_interfaces() {
        let (monitor, reporter) = Monitor::reported();
        reporter.set(Family::V4, Some(hostnet::DefaultRoute::new(7)));
        reporter.set(Family::V6, Some(hostnet::DefaultRoute::new(3)));
        let resolvers = vec![set(Some(2), &["192.0.2.2"], &[]), set(Some(3), &["192.0.2.3"], &[]), set(Some(7), &["192.0.2.7"], &[]), set(None, &["192.0.2.1"], &[])];
        let scopes = scopes(resolvers, Some(&monitor));
        assert_eq!(scopes.iter().map(|scope| scope.link).collect::<Vec<_>>(), [None, Some(7), Some(3), Some(2)]);
    }

    #[test]
    fn the_settings_of_this_host_are_read() {
        let base = Config { scopes: vec![Scope::new(vec![Server::plain("192.0.2.53".parse().unwrap())])], ..Config::default() };
        let system = System::new(base.clone()).unwrap();
        let config = system.config();
        assert_eq!(config.scopes[0], base.scopes[0]);
        assert!(config.scopes[1..].iter().all(|scope| scope.local && !scope.servers.is_empty()));
        // The hosts entries are those of the file of the system, which may have none: that of
        // Windows names no host unless someone wrote one into it.
        let file = std::fs::read(hosts_path()).map(|text| Hosts::parse(&String::from_utf8_lossy(&text))).unwrap_or_default();
        assert_eq!(config.hosts, file);
    }
}
