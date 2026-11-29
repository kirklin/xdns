// Runs the tests on Linux inside a container: the tests of the workspace, the resolver against
// Knot DNS and BIND over every transport they have, the server asked by dig and kdig, and the
// resolver on a host whose settings are written anew under it, in its files and in
// systemd-resolved.
//
//   node scripts/linux.ts                  everything
//   node scripts/linux.ts peers clients    only these parts, of: tests peers clients
//
// Where a container reaches the network through a proxy alone, CONTAINER_PROXY names it, and
// the packages of the image and the crates are downloaded through it.

import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "..");
const image = "xdns-test";

const volumes = [
  "-v", `${repo}:/src:ro`,
  "-v", "xdns-target:/target",
  "-v", "xdns-cargo:/usr/local/cargo/registry",
];

const proxy = process.env.CONTAINER_PROXY;

const environment = [
  "-e", "CARGO_TARGET_DIR=/target",
  ...(proxy === undefined ? [] : ["-e", `CARGO_HTTP_PROXY=${proxy}`]),
];

function buildImage(): void {
  const through = proxy === undefined ? [] : ["--build-arg", `http_proxy=${proxy}`, "--build-arg", `https_proxy=${proxy}`];
  const result = spawnSync("docker", ["build", "-q", ...through, "-t", image, resolve(here, "linux")], { encoding: "utf8" });
  if (result.status !== 0) {
    throw new Error(`building the image failed:\n${result.stderr}`);
  }
}

// What dig and kdig print for a question, next to what the zone says. `ask` is the command up
// to the name and type.
const check = (title: string, ask: string) => [
  `echo "== ${title}"`,
  `expect "${title} address" "192.0.2.1" ${ask} www.example.test A`,
  `expect "${title} alias" "192.0.2.1 alias.example.test. www.example.test." ${ask} far.example.test A`,
  `expect "${title} mail" "10 mx1.example.test. 20 mx2.example.test." ${ask} mail.example.test MX`,
  `expect "${title} missing" "" ${ask} missing.example.test A`,
];

function main(): void {
  const parts = process.argv.slice(2);
  const wanted = (part: string) => parts.length === 0 || parts.includes(part);
  buildImage();
  // The lines that say how the tests went, with what a failed one says about itself.
  const summary = "grep -E -A3 '^test result|FAILED|panicked|^error' | grep -vE '^(--|note: run with|)$'";
  const setup = [
    // A test that fails fails the run, whatever the filters after it let through.
    "set -eo pipefail",
    "uname -r",

    // The servers show a certificate that is made for this run, signed by an authority that
    // is made for this run too and that the clients are told to trust.
    "mkdir -p /peers /run/knot /run/named /var/lib/knot",
    "cp /src/scripts/linux/knot.conf /src/scripts/linux/named.conf /src/scripts/linux/example.test.zone /peers/",
    "key='-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes'",
    "openssl req -x509 $key -days 2 -subj '/CN=authority of the tests' -keyout /peers/ca.key -out /peers/ca.pem 2>/dev/null",
    "openssl req $key -subj /CN=localhost -keyout /peers/key.pem -out /peers/request.pem 2>/dev/null",
    "printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\\nbasicConstraints=CA:FALSE\\n' > /peers/extensions",
    "openssl x509 -req -in /peers/request.pem -CA /peers/ca.pem -CAkey /peers/ca.key -CAcreateserial -days 2 "
      + "-extfile /peers/extensions -out /peers/cert.pem 2>/dev/null",
    "chmod 644 /peers/key.pem",
    "knotd -c /peers/knot.conf -d",
    "named -c /peers/named.conf -u root",
    "until kdig @127.0.0.1 -p 5301 +short example.test SOA 2>/dev/null | grep -q ns; do sleep 0.1; done",
    "until kdig @127.0.0.1 -p 5302 +short example.test SOA 2>/dev/null | grep -q ns; do sleep 0.1; done",
    "knotd --version && named -v",

    // systemd-resolved keeps the resolvers of each interface, and is asked over the message
    // bus of the system. Neither needs the rest of systemd: the directory systemd-resolved
    // keeps its files in is its own user's, and it is there once it answers.
    "mkdir -p /run/dbus /run/systemd/resolve",
    "chown systemd-resolve:systemd-resolve /run/systemd/resolve",
    "dbus-daemon --system --fork",
    "/lib/systemd/systemd-resolved 2>/dev/null &",
    "until resolvectl status >/dev/null 2>&1; do sleep 0.1; done",
  ];
  // The tests that need no network beyond the loopback.
  const tests = [
    `cargo test --release --locked --workspace --all-features --lib --test engine --test loopback --test encrypted --test stack --test threaded --test descriptors 2>&1 | ${summary}`,
    `cargo test --release --locked --workspace --all-features --doc 2>&1 | ${summary}`,
    `cargo test --release --locked --no-default-features --lib --test engine 2>&1 | ${summary}`,
  ];
  // The resolver against the servers, and on a host whose settings change.
  const peers = [
    `cargo test --release --locked --all-features --test interop --test host -- --ignored --test-threads=1 2>&1 | ${summary}`,
  ];
  // The server of this library in front of Knot DNS, asked by the clients of others.
  const clients = [
    "cargo build --release --locked --all-features --example forward 2>&1 | tail -1",
    "/target/release/examples/forward udp=127.0.0.1:5400 tcp=127.0.0.1:5400 tls=127.0.0.1:5401 https=127.0.0.1:5402 "
      + "cert=/peers/cert.pem key=/peers/key.pem upstream=127.0.0.1:5301 &",
    "until kdig @127.0.0.1 -p 5400 +short example.test SOA 2>/dev/null | grep -q ns; do sleep 0.1; done",
    // One line of what a client prints, and whether it is what the zone says.
    'expect() { title=$1; wanted=$2; shift 2; got=$("$@" | sort | tr "\\n" " " | sed "s/ $//"); '
      + 'if [ "$got" != "$wanted" ]; then echo "FAILED $title: got \\"$got\\", wanted \\"$wanted\\""; exit 1; fi; echo "ok $title"; }',
    ...check("dig over UDP", "dig @127.0.0.1 -p 5400 +short"),
    ...check("dig over TCP", "dig @127.0.0.1 -p 5400 +short +tcp"),
    ...check("dig over TLS", "dig @127.0.0.1 -p 5401 +short +tls +tls-ca=/peers/ca.pem +tls-hostname=localhost"),
    ...check("dig over HTTP/2", "dig @127.0.0.1 -p 5402 +short +https +tls-ca=/peers/ca.pem +tls-hostname=localhost"),
    ...check("dig over HTTP/2 with GET", "dig @127.0.0.1 -p 5402 +short +https-get +tls-ca=/peers/ca.pem +tls-hostname=localhost"),
    ...check("kdig over UDP", "kdig @127.0.0.1 -p 5400 +short"),
    ...check("kdig over TCP", "kdig @127.0.0.1 -p 5400 +short +tcp"),
    ...check("kdig over TLS", "kdig @127.0.0.1 -p 5401 +short +tls +tls-ca=/peers/ca.pem +tls-hostname=localhost"),
    ...check("kdig over HTTP/2", "kdig @127.0.0.1 -p 5402 +short +https +tls-ca=/peers/ca.pem +tls-hostname=localhost"),
    // Eight texts that do not fit into a datagram: the client is told so and asks again on a
    // connection.
    'test "$(dig @127.0.0.1 -p 5400 +short big.example.test TXT | wc -l)" = 8 && echo "ok dig after truncation"',
    'dig @127.0.0.1 -p 5400 +notcp +ignore big.example.test TXT | grep -q "flags:.* tc" && echo "ok truncated over UDP"',
    // What the forwarder was told once it knows, and says so with the seconds that are left.
    "sleep 2",
    'test "$(dig @127.0.0.1 -p 5400 +noall +answer www.example.test A | awk \'{print $2}\')" -lt 300 && echo "ok seconds count down"',
  ];
  const script = [...setup, ...(wanted("tests") ? tests : []), ...(wanted("peers") ? peers : []), ...(wanted("clients") ? clients : []), "echo done"].join("\n");
  const result = spawnSync(
    "docker",
    // Privileged, so that a test can make an interface of its own.
    ["run", "--rm", "--privileged", ...volumes, ...environment, "-w", "/src", image, "bash", "-c", script],
    { stdio: "inherit" },
  );
  process.exit(result.status ?? 1);
}

main();
