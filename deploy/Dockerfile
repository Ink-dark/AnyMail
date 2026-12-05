# syntax=docker/dockerfile:1
FROM rust:1.85-bookworm AS builder
WORKDIR /src
ARG BACKEND=backend-direct
COPY . .
RUN cargo build --release --no-default-features --features "${BACKEND}" -p anymail

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system anymail \
 && useradd --system --gid anymail --home-dir /var/lib/anymail anymail \
 && mkdir -p /var/mail/anymail /var/lib/anymail /var/log/anymail /etc/anymail \
 && chown -R anymail:anymail /var/mail/anymail /var/lib/anymail /var/log/anymail
COPY --from=builder /src/target/release/anymail /usr/local/bin/anymail
USER anymail
EXPOSE 25 587 143 993 9100 8080
ENTRYPOINT ["/usr/local/bin/anymail"]
CMD ["--config", "/etc/anymail/anymail.toml", "serve"]
