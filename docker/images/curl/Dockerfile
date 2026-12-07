# Minimal non-root curl container for NeuroPwn bounded HTTP requests (no redirects).
# Pinned base alpine:3.21 digest verified on build; Alpine 3.21 ships curl 8.14.1.
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab

LABEL org.opencontainers.image.title="NeuroPwn Curl Tool" \
      org.opencontainers.image.version="8.14.1-r1" \
      org.opencontainers.curl.version="8.14.1" \
      org.opencontainers.image.description="Hardened non-root curl image for bounded HTTP requests (no redirects)"

RUN apk add --no-cache curl \
    && addgroup -g 10001 -S neuropwn \
    && adduser -D -H -u 10001 -G neuropwn -S neuropwn \
    && rm -rf /var/cache/apk/* /tmp/*

USER 10001:10001
WORKDIR /tmp
