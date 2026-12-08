# syntax=docker/dockerfile:1
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache nmap=7.95-r1 nmap-scripts=7.95-r1
RUN printf '%s\n' \
'#!/bin/sh' \
'skip=0' \
'for arg do' \
'  shift' \
'  if [ "$skip" = 1 ]; then skip=0; continue; fi' \
'  case "$arg" in' \
'    --host-timeout)' \
'      v="$1"; skip=1' \
'      case "$v" in' \
'        ""|*[!0-9]*) set -- "$@" "--host-timeout" "$v" ;;' \
'        *) set -- "$@" "--host-timeout" "${v}s" ;;' \
'      esac' \
'      ;;' \
'    *) set -- "$@" "$arg" ;;' \
'  esac' \
'done' \
'exec /usr/bin/nmap "$@"' > /usr/local/bin/nmap && chmod 0755 /usr/local/bin/nmap
RUN addgroup -g 10001 -S neuropwn && adduser -D -H -u 10001 -G neuropwn -S neuropwn
USER 10001:10001
WORKDIR /tmp
LABEL org.opencontainers.image.source="https://github.com/NeuroPwn/NeuroPwn" \
      org.opencontainers.image.version="7.95-r1"
