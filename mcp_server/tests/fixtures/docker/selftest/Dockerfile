# Lightweight non-root busybox/sh fixture for @pytest.mark.docker live tests (P04).
FROM alpine:3.20

RUN adduser -D -u 10001 -g 10001 selftest \
    && mkdir -p /out \
    && chown 10001:10001 /out

USER 10001:10001
WORKDIR /tmp
ENTRYPOINT ["sh"]
