# Build stage
FROM rust:1.85-slim AS builder
WORKDIR /build
# Cache dependencies
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src
# Build the real binary
COPY . .
RUN touch src/main.rs && cargo build --release

# Runtime stage
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/authforge /usr/local/bin/authforge
# migrations are embedded in the binary via sqlx::migrate!
ENV APP_BASE_URL=http://localhost:8080
EXPOSE 8080
USER 65534:65534
ENTRYPOINT ["authforge"]
