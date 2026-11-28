FROM rust:1.100.0
# The servers the resolver is tested against, and the clients the server is tested with: Knot
# DNS and BIND keep a zone over every transport they have, and kdig and dig ask over theirs.
RUN apt-get update \
    && apt-get install -y --no-install-recommends bind9 bind9-dnsutils knot knot-dnsutils openssl procps \
    && rm -rf /var/lib/apt/lists/*
