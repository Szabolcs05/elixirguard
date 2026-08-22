# Build the binary and the panel it embeds.
FROM golang:1.25-alpine AS build

WORKDIR /src

# Dependencies first, so a source-only change does not re-download the module
# cache on every build.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
# CGO stays off so the result is a static binary that runs on the distroless
# base below, which has no libc for it to link against.
RUN CGO_ENABLED=0 go build -trimpath \
        -ldflags "-s -w -X main.version=${VERSION}" \
        -o /out/elixirguard ./cmd/elixirguard

# ---------------------------------------------------------------------------

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/elixirguard /usr/local/bin/elixirguard

# Java, Bedrock, voice chat, panel. Host networking is still recommended: a
# bridge network rewrites the source address, which is the one thing this
# proxy exists to preserve.
EXPOSE 25565/tcp 19132/udp 24454/udp 8080/tcp

VOLUME ["/etc/elixirguard", "/var/lib/elixirguard"]

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/elixirguard"]
CMD ["run", "--config", "/etc/elixirguard/config.yml"]
