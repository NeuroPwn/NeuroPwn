# syntax=docker/dockerfile:1
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache bind-tools=9.18.50-r0 ca-certificates=20261020-r0
RUN printf '%s\n' \
'#!/bin/sh' \
'ns=""' \
'skip=0' \
'for arg do' \
'  shift' \
'  if [ "$skip" = 1 ]; then skip=0; continue; fi' \
'  case "$arg" in' \
'    --nameserver) ns="@$1"; skip=1 ;;' \
'    *) set -- "$@" "$arg" ;;' \
'  esac' \
'done' \
'if [ -n "$ns" ]; then' \
'  set -- "$ns" "$@"' \
'fi' \
'exec /usr/bin/dig "$@"' > /usr/local/bin/dig && chmod 0755 /usr/local/bin/dig
RUN addgroup -g 10001 -S neuropwn && adduser -D -H -u 10001 -G neuropwn -S neuropwn
USER 10001:10001
WORKDIR /tmp
LABEL org.opencontainers.image.source="https://github.com/NeuroPwn/NeuroPwn" \
      org.opencontainers.image.version="9.18.50-r1"
