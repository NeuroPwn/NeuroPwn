# syntax=docker/dockerfile:1
FROM golang:1.26.11-alpine3.25 AS build
WORKDIR /src
RUN CGO_ENABLED=0 go install -trimpath -ldflags="-s -w" github.com/projectdiscovery/httpx/cmd/httpx@v1.13.0
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache ca-certificates=20261020-r0 && update-ca-certificates
COPY --from=build /go/bin/httpx /usr/local/bin/httpx
RUN addgroup -g 10001 -S neuropwn && adduser -D -H -u 10001 -G neuropwn -S neuropwn
USER 10001:10001
WORKDIR /tmp
LABEL org.opencontainers.image.source="https://github.com/NeuroPwn/NeuroPwn" \
      org.opencontainers.image.version="1.13.0-r1"
