# syntax=docker/dockerfile:1
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache python3=3.12.16-r0
COPY jwt_scan.py /opt/app/jwt_scan.py
RUN printf '%s\n' \
'#!/bin/sh' \
'exec /usr/bin/python3 /opt/app/jwt_scan.py "$@"' > /usr/local/bin/jwt_scan && chmod 0755 /usr/local/bin/jwt_scan
RUN addgroup -g 10001 -S neuropwn && adduser -D -H -u 10001 -G neuropwn -S neuropwn
USER 10001:10001
WORKDIR /tmp
LABEL org.opencontainers.image.source="https://github.com/NeuroPwn/NeuroPwn" \
      org.opencontainers.image.version="1.0.0-r1"
