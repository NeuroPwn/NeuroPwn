# syntax=docker/dockerfile:1
FROM golang:1.27.4-alpine3.23 AS build
WORKDIR /src
RUN CGO_ENABLED=0 go install -trimpath -ldflags="-s -w" github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.8
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache ca-certificates git && update-ca-certificates \
 && git clone https://github.com/projectdiscovery/nuclei-templates.git /opt/nuclei-templates \
 && cd /opt/nuclei-templates && git checkout 5a7658b3ec70278822cb8f508e3688787a53c3a8 \
 && rm -rf /opt/nuclei-templates/.git
COPY --from=build /go/bin/nuclei /opt/bin/nuclei
RUN printf '%s\n' \
'#!/bin/sh' \
'skip=0' \
'for arg do' \
'  shift' \
'  if [ "$skip" = 1 ]; then skip=0; continue; fi' \
'  case "$arg" in' \
'    -t)' \
'      case "$1" in' \
'        cves|vulnerabilities|misconfigurations|exposures|default-logins|takeovers)' \
'          set -- "$@" "-t" "/opt/nuclei-templates/http/$1" ;;' \
'        *) echo "unknown template category" >&2; exit 2 ;;' \
'      esac' \
'      skip=1' \
'      ;;' \
'    *) set -- "$@" "$arg" ;;' \
'  esac' \
'done' \
'exec env GOMAXPROCS=2 /opt/bin/nuclei -dr -no-interactsh -c 10 -bs 10 "$@"' > /usr/local/bin/nuclei && chmod 0755 /usr/local/bin/nuclei
RUN addgroup -g 10001 -S neuropwn && adduser -D -H -u 10001 -G neuropwn -S neuropwn
USER 10001:10001
WORKDIR /tmp
LABEL org.opencontainers.image.source="https://github.com/NeuroPwn/NeuroPwn" \
      org.opencontainers.image.version="3.3.8-r1"
