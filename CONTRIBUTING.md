# Contributing

Contributions are welcome under the Apache License 2.0.

## Sign-off (DCO)

Sign off every commit with the Developer Certificate of Origin
(https://developercertificate.org):

    git commit -s

## Before sending a change

    cargo fmt --check
    cargo clippy -p ctnode -- -D warnings
    cargo test -p ctcommon
    cargo test -p ctnode

Keep changes small and include tests. Integration tests need podman and runsc
and run separately (see `README.md`).

Do not commit secrets, tokens or internal hostnames. Report vulnerabilities
privately, see `SECURITY.md`.
