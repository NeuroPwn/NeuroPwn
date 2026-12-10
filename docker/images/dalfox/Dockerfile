# syntax=docker/dockerfile:1
FROM golang:1.27.4-alpine3.23 AS build
WORKDIR /src
RUN CGO_ENABLED=0 go install -trimpath -ldflags="-s -w" github.com/hahwul/dalfox/v2@v2.9.0
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache ca-certificates && update-ca-certificates
COPY --from=build /go/bin/dalfox /opt/bin/dalfox
RUN printf '%s\n' \
'#!/bin/sh' \
'rate=""' \
'user_delay="0"' \
'skip=0' \
'for arg do' \
'  shift' \
'  if [ "$skip" = 1 ]; then skip=0; continue; fi' \
'  case "$arg" in' \
'    --rate-limit) rate="$1"; skip=1 ;;' \
'    --delay) user_delay="$1"; skip=1 ;;' \
'    *) set -- "$@" "$arg" ;;' \
'  esac' \
'done' \
'floor=0' \
'if [ -n "$rate" ]; then' \
'  [ "$rate" -le 0 ] && rate=1' \
'  floor=$((1000 / rate))' \
'  [ "$rate" -gt 1000 ] && floor=0' \
'fi' \
'final="$user_delay"' \
'  [ "$floor" -gt "$final" ] && final="$floor"' \
'exec /opt/bin/dalfox "$@" --delay "$final"' > /usr/local/bin/dalfox && chmod 0755 /usr/local/bin/dalfox
RUN addgroup -g 10001 -S neuropwn && adduser -D -H -u 10001 -G neuropwn -S neuropwn
USER 10001:10001
WORKDIR /tmp
LABEL org.opencontainers.image.source="https://github.com/NeuroPwn/NeuroPwn" \
      org.opencontainers.image.version="2.9.0-r1"
