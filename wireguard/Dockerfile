FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

RUN apk add --no-cache wireguard-tools iproute2 iptables \
    && mkdir -p /config \
    && chmod 0700 /config

COPY --chmod=0755 runtime.sh /usr/local/bin/vault-wireguard

VOLUME ["/config"]
EXPOSE 51820/udp
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/vault-wireguard", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/vault-wireguard"]
CMD ["run"]
