FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY rules rules
COPY src src
RUN cargo build --release --locked

# git is required for the `git` and `staged` subcommands.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home scanner \
    && git config --system --add safe.directory '*'
COPY --from=build /src/target/release/leakscan /usr/local/bin/leakscan
USER 10001
WORKDIR /repo
ENTRYPOINT ["leakscan"]
CMD ["dir", "."]
