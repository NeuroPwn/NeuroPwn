# syntax=docker/dockerfile:1
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache ruby ruby-json ruby-nokogiri git ca-certificates \
 && update-ca-certificates \
 && git clone --depth 1 --branch v0.5.5 https://github.com/urbanadventurer/WhatWeb.git /opt/whatweb \
 && rm -rf /opt/whatweb/.git \
 && printf '%s\n' \
'#!/bin/sh' \
'exec /opt/whatweb/whatweb --follow-redirect=never "$@"' > /usr/local/bin/whatweb && chmod 0755 /usr/local/bin/whatweb
RUN addgroup -g 10001 -S neuropwn && adduser -D -H -u 10001 -G neuropwn -S neuropwn
USER 10001:10001
WORKDIR /tmp
LABEL org.opencontainers.image.source="https://github.com/NeuroPwn/NeuroPwn" \
      org.opencontainers.image.version="0.5.5-r1"
