# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/paymos-ntfy ./cmd/paymos-ntfy

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/paymos-ntfy /paymos-ntfy

EXPOSE 8080
USER nonroot:nonroot

ENTRYPOINT ["/paymos-ntfy"]
CMD ["serve", "--listen", "0.0.0.0:8080"]
