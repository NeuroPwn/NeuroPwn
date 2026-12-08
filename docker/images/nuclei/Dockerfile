# syntax=docker/dockerfile:1
FROM golang:1.26.11-alpine3.25 AS build
WORKDIR /src
RUN CGO_ENABLED=0 go install -trimpath -ldflags="-s -w" github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.8
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache ca-certificates=20261020-r0 git=2.47.3-r0 && update-ca-certificates \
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
'exec /opt/bin/nuclei "$@"' > /usr/local/bin/nuclei && chmod 0755 /usr/local/bin/nuclei
RUN addgroup -g 10001 -S neuropwn && adduser -D -H -u 10001 -G neuropwn -S neuropwn
USER 10001:10001
WORKDIR /tmp
LABEL org.opencontainers.image.source="https://github.com/NeuroPwn/NeuroPwn" \
      org.opencontainers.image.version="3.3.8-r1"
