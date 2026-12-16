# quellwerk als Container-Image. Gebaut wird mit --locked gegen crates.io
# (Cargo.lock pinnt Versionen und Prüfsummen).
#
#   docker build -t quellwerk:dev .
#   docker build --build-arg RUST_VERSION=1.100.1 -t quellwerk:dev .
#
# Das Image enthaelt keine Geheimnisse, keine Zertifikate und keine Datenbank:
# DATABASE_URL, API-Schluessel der Quellen und das TLS-Paar kommen zur Laufzeit
# (siehe deploy/docker-compose.yml).

ARG RUST_VERSION=1.100.1

FROM rust:${RUST_VERSION}-bookworm AS bau
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p kern -p admin

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /var/lib/quellwerk --shell /usr/sbin/nologin quellwerk \
    && install -d -o quellwerk -g quellwerk /var/lib/quellwerk/roh /var/log/quellwerk /etc/quellwerk/tls
COPY --from=bau /src/target/release/quellwerk /src/target/release/quellwerk-admin /usr/local/bin/
COPY deploy/quellwerk.toml /etc/quellwerk/quellwerk.toml
# Die Beispielkonfiguration nennt eine interne SearXNG-Adresse; im Image steht ein
# Platzhalter. Eigene Konfiguration per Volume nach /etc/quellwerk/quellwerk.toml legen.
RUN sed -i -E 's#https://searxng\.internal\.[^"]*#https://searxng.example.invalid#' /etc/quellwerk/quellwerk.toml
ENV QUELLWERK_KONFIG=/etc/quellwerk/quellwerk.toml
USER quellwerk
EXPOSE 8470
# Standard: der Dienst. Die Oberflaeche startet mit `quellwerk-admin web ...`,
# die Migration mit `quellwerk-admin migrieren`.
CMD ["quellwerk"]
