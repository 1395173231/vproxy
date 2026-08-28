# Build stage
FROM rust:alpine3.23 AS builder

# Install build dependencies
RUN apk add --no-cache musl-dev

# Set the working directory
WORKDIR /app

# Copy the project files
COPY . .

# Build the project
RUN cargo build --release

# Runtime stage
FROM alpine:3.23

# Copy the built binary from the builder stage
COPY --from=builder /app/target/release/vproxy /bin/vproxy

# Iproute2 and procps are needed for the vproxy to work
RUN apk add --no-cache iproute2 procps curl ca-certificates

# Include the local entrypoint and healthcheck used by docker-compose.yml
COPY check_proxy.sh /usr/local/bin/check_proxy.sh
COPY docker/vproxy-entrypoint.sh /usr/local/bin/vproxy-entrypoint.sh
RUN chmod +x /usr/local/bin/check_proxy.sh /usr/local/bin/vproxy-entrypoint.sh

# Keep the upstream image behavior; Compose overrides this with the env-aware wrapper.
ENTRYPOINT ["/bin/vproxy"]
