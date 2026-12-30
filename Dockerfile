# The watcher's image. CI builds it: the same program as on your computer, and nothing else.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG TARGETARCH
COPY dist/diamondkube-${TARGETARCH} /diamondkube
COPY dist/LICENSES.txt /
ENTRYPOINT ["/diamondkube"]
