# Used by GoReleaser (dockers_v2): the prebuilt binary is provided in
# $TARGETPLATFORM/ inside the build context. For a from-source build use Dockerfile.dev.
#
# No HEALTHCHECK: the distroless image has no shell or curl. Probe from the
# orchestrator instead: GET /healthz (liveness) or GET /readyz (storage) on the private
# port 9090 (RETYC_PASTE_METRICS_LISTEN). Publish only 8080.
FROM gcr.io/distroless/static-debian13:nonroot

ARG TARGETPLATFORM
COPY ${TARGETPLATFORM}/retyc-paste /usr/bin/retyc-paste
# Pre-create /data owned by nonroot: a fresh named volume inherits it (else root:root 0755).
COPY --chown=nonroot:nonroot packaging/docker/data /data

ENV RETYC_PASTE_DATA_DIR=/data \
    RETYC_PASTE_LISTEN=:8080 \
    RETYC_PASTE_METRICS_LISTEN=:9090
VOLUME /data
EXPOSE 8080 9090
USER nonroot:nonroot
ENTRYPOINT ["/usr/bin/retyc-paste"]
CMD ["serve"]
