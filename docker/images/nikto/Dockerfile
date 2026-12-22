# syntax=docker/dockerfile:1
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache perl perl-net-ssleay perl-io-socket-ssl git ca-certificates \
 && update-ca-certificates \
 && git clone --depth 1 --branch 2.5.0 https://github.com/sullo/nikto.git /opt/nikto \
 && rm -rf /opt/nikto/.git \
 && sed -i 's/\$msg =~ s\/"\/\\\\"\/g;//; s/JSON->new->encode(\$msg)/JSON::PP->new->allow_nonref->encode(\$msg)/; s/\\"msg\\":\\"\$msg\\"/\\"msg\\":\$msg/' /opt/nikto/program/plugins/nikto_report_json.plugin \
 && printf '%s\n' \
'#!/bin/sh' \
'skip=0' \
'for arg do' \
'  shift' \
'  if [ "$skip" = 1 ]; then skip=0; continue; fi' \
'  case "$arg" in' \
'    --rate-limit)' \
'      n="$1"; skip=1' \
'      pause=$(awk -v n="$n" "BEGIN{if (n<1) n=1; printf \"%.2f\", 1/n}")' \
'      set -- "$@" "-Pause" "$pause"' \
'      ;;' \
'    *) set -- "$@" "$arg" ;;' \
'  esac' \
'done' \
'exec /usr/bin/perl /opt/nikto/program/nikto.pl "$@"' > /usr/local/bin/nikto && chmod 0755 /usr/local/bin/nikto
RUN addgroup -g 10001 -S neuropwn && adduser -D -H -u 10001 -G neuropwn -S neuropwn
USER 10001:10001
WORKDIR /tmp
LABEL org.opencontainers.image.source="https://github.com/NeuroPwn/NeuroPwn" \
      org.opencontainers.image.version="2.5.0-r1"
