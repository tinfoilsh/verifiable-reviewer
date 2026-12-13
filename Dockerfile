FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder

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
