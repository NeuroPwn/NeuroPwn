# Minimal non-root Nmap container for NeuroPwn TCP connect (-sT) and version (-sV) scans.
# Pinned base alpine:3.21 digest verified on build; Alpine 3.21 ships nmap 7.95-r1.
# nmap-nselibs supplies nse_main.lua required by nmap -sV (nmap-scripts is intentionally excluded).
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab

LABEL org.opencontainers.image.title="NeuroPwn Nmap Tool" \
      org.opencontainers.image.version="7.95-r1" \
      org.opencontainers.nmap.version="7.95" \
      org.opencontainers.image.description="Hardened non-root Nmap image (TCP connect/version scan, no NSE scripts)"

RUN apk add --no-cache nmap nmap-nselibs \
    && mkdir -p /usr/share/nmap/scripts \
    && touch /usr/share/nmap/scripts/script.db \
    && addgroup -g 10001 -S neuropwn \
    && adduser -D -H -u 10001 -G neuropwn -S neuropwn \
    && rm -rf /var/cache/apk/* /tmp/*

USER 10001:10001
WORKDIR /tmp
