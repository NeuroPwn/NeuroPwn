# syntax=docker/dockerfile:1
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache python3=3.12.16-r0 git=2.47.3-r0 ca-certificates=20261020-r0 \
 && update-ca-certificates \
 && git clone --depth 1 --branch 1.8.2 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap \
 && rm -rf /opt/sqlmap/.git \
 && printf '%s\n' \
'#!/bin/sh' \
'skip=0' \
'for arg do' \
'  shift' \
'  if [ "$skip" = 1 ]; then skip=0; continue; fi' \
'  case "$arg" in' \
'    --rate-limit)' \
'      n="$1"; skip=1' \
'      d=$(awk -v n="$n" "BEGIN{if (n<1) n=1; printf \"%.2f\", 1/n}")' \
'      set -- "$@" "--delay" "$d"' \
'      ;;' \
'    *) set -- "$@" "$arg" ;;' \
'  esac' \
'done' \
'exec /usr/bin/python3 /opt/sqlmap/sqlmap.py --ignore-redirects "$@"' > /usr/local/bin/sqlmap && chmod 0755 /usr/local/bin/sqlmap
RUN addgroup -g 10001 -S neuropwn && adduser -D -H -u 10001 -G neuropwn -S neuropwn
USER 10001:10001
WORKDIR /tmp
LABEL org.opencontainers.image.source="https://github.com/NeuroPwn/NeuroPwn" \
      org.opencontainers.image.version="1.8.2-r1"
