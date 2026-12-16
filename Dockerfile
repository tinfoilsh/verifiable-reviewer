FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder

ENV GOTOOLCHAIN=local
WORKDIR /app

# Only production sources enter this context. Let go build fetch just the
# server's dependencies instead of downloading the verifier/tool dependencies.
COPY . .

ARG SOURCE_DATE_EPOCH=0
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath -buildvcs=false -mod=readonly \
    -ldflags="-s -w" \
    -o verifiable-reviewer .

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY --from=builder /app/verifiable-reviewer /verifiable-reviewer
USER 65532:65532

EXPOSE 8080

ENTRYPOINT ["/verifiable-reviewer"]
