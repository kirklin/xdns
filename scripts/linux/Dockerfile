FROM rust:1.100.0
# The servers the resolver is tested against, and the clients the server is tested with: Knot
# DNS and BIND keep a zone over every transport they have, and kdig and dig ask over theirs.
# systemd-resolved keeps resolvers for each interface, and is asked over the message bus;
# installing it leaves the file of the container's resolvers as it is.
RUN apt-get update \
    && apt-get install -y --no-install-recommends bind9 bind9-dnsutils dbus iproute2 knot knot-dnsutils openssl procps systemd-resolved \
    && rm -rf /var/lib/apt/lists/*
