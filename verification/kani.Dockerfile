FROM rust:1.100.1-slim-bookworm@sha256:7f55bdacb9854ccd96333fc949abd7a6d8b8eff9e0e50463b4980dd2b30eba57
RUN apt-get update \
    && apt-get install --yes --no-install-recommends curl=7.88.1-10+deb12u15 \
    && rm -rf /var/lib/apt/lists/* \
    && CARGO_BUILD_JOBS=2 cargo install --locked kani-verifier --version 0.68.0 \
    && cargo kani setup
# cargo-mutants lists the mutants of the core crates that `cargo xtask proof-mutants` runs through the harnesses.
RUN CARGO_BUILD_JOBS=2 cargo install --locked cargo-mutants --version 27.1.0
WORKDIR /workspace
