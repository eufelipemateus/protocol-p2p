# syntax=docker/dockerfile:1
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/p6dpd ./cmd/p6dpd && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/p6dpctl ./cmd/p6dpctl
FROM alpine:3.22
RUN apk add --no-cache ca-certificates libcap && addgroup -S discovery && adduser -S -G discovery discovery
COPY --from=build /out/p6dpd /usr/local/bin/p6dpd
COPY --from=build /out/p6dpctl /usr/local/bin/p6dpctl
RUN setcap cap_net_bind_service=+ep /usr/local/bin/p6dpd
USER discovery
EXPOSE 11/udp
ENTRYPOINT ["p6dpd"]
