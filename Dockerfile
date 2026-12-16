FROM rust:alpine AS builder
ARG TARGETARCH
RUN apk add --no-cache musl-dev gcc
WORKDIR /app

RUN case "$TARGETARCH" in \
      amd64) echo "x86_64-unknown-linux-musl" > /target.txt ;; \
      arm64) echo "aarch64-unknown-linux-musl" > /target.txt ;; \
      *) echo "Architecture non supportée: $TARGETARCH" && exit 1 ;; \
    esac

COPY Cargo.toml ./
RUN TARGET=$(cat /target.txt) \
    && mkdir src && echo "fn main() {}" > src/main.rs \
    && cargo build --release --target "$TARGET" \
    && rm -rf src

COPY migrations ./migrations
COPY src ./src
RUN TARGET=$(cat /target.txt) \
    && touch src/main.rs \
    && cargo build --release --target "$TARGET" \
    && cp "target/$TARGET/release/captive-portal" /captive-portal

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /captive-portal /captive-portal

USER 65532:65532
EXPOSE 8080 8081 1812/udp
ENTRYPOINT ["/captive-portal"]
