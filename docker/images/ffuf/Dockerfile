# syntax=docker/dockerfile:1
FROM golang:1.26.11-alpine3.25 AS build
WORKDIR /src
RUN CGO_ENABLED=0 go install -trimpath -ldflags="-s -w" github.com/ffuf/ffuf/v2@v2.1.0
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache ca-certificates=20261020-r0 && update-ca-certificates
COPY --from=build /go/bin/ffuf /opt/bin/ffuf
RUN mkdir -p /opt/wordlists \
 && printf '%s\n' admin login api dashboard upload backup config test .git .env robots.txt sitemap.xml images css js includes > /opt/wordlists/common.txt \
 && printf '%s\n' admin login api dashboard upload backup config test private static assets docs old tmp data > /opt/wordlists/directory-list-small.txt \
 && printf '%s\n' id q search query page user name file url redirect next return callback token debug sort filter limit offset lang theme view action > /opt/wordlists/burp-parameter-names.txt \
 && printf '%s\n' www api dev staging test admin portal mail cdn vpn git jenkins grafana beta demo > /opt/wordlists/subdomains-small.txt \
 && printf '%s\n' \
'#!/bin/sh' \
'wordlist=""' \
'url=""' \
'vhostd=""' \
'skip=0' \
'for arg do' \
'  shift' \
'  if [ "$skip" = 1 ]; then skip=0; continue; fi' \
'  case "$arg" in' \
'    --wordlist) wordlist="$1"; skip=1 ;;' \
'    -u) url="$1"; set -- "$@" "-u" "$1"; skip=1 ;;' \
'    --vhost-domain) vhostd="$1"; set -- "$@" "-H" "Host:FUZZ.$1"; skip=1 ;;' \
'    *) set -- "$@" "$arg" ;;' \
'  esac' \
'done' \
'case "$wordlist" in' \
'  common.txt|directory-list-small.txt|burp-parameter-names.txt|subdomains-small.txt) ;;' \
'  *) echo "unknown wordlist" >&2; exit 2 ;;' \
'esac' \
'if [ -z "$vhostd" ]; then' \
'  case "$url" in' \
'    *FUZZ*) ;;' \
'    *) echo "url must contain the FUZZ marker" >&2; exit 2 ;;' \
'  esac' \
'fi' \
'exec /opt/bin/ffuf -w "/opt/wordlists/$wordlist" "$@"' > /usr/local/bin/ffuf && chmod 0755 /usr/local/bin/ffuf
RUN addgroup -g 10001 -S neuropwn && adduser -D -H -u 10001 -G neuropwn -S neuropwn
USER 10001:10001
WORKDIR /tmp
LABEL org.opencontainers.image.source="https://github.com/NeuroPwn/NeuroPwn" \
      org.opencontainers.image.version="2.1.0-r1"
