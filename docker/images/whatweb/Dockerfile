# syntax=docker/dockerfile:1
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache ruby=3.3.14-r0 ruby-json=2.7.2-r0 ruby-nokogiri=1.16.7-r0 git=2.47.3-r0 ca-certificates=20261020-r0 \
 && update-ca-certificates \
 && git clone --depth 1 --branch v0.5.5 https://github.com/urbanadventurer/WhatWeb.git /opt/whatweb \
 && rm -rf /opt/whatweb/.git \
 && ln -s /opt/whatweb/whatweb /usr/local/bin/whatweb
RUN addgroup -g 10001 -S neuropwn && adduser -D -H -u 10001 -G neuropwn -S neuropwn
USER 10001:10001
WORKDIR /tmp
LABEL org.opencontainers.image.source="https://github.com/NeuroPwn/NeuroPwn" \
      org.opencontainers.image.version="0.5.5-r1"
