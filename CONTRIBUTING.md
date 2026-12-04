# Contributing to Kiri Forge

Thanks for helping. Issues and pull requests are welcome.

## Before you start

For anything larger than a small fix, open an issue first so we can agree on
what to build and how it should work. Keep at most 3 pull requests open at a
time.

## Building and testing

```sh
cargo test                                         # unit and integration tests
cargo test --test step_cache --features fault-inject
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
```

- **Do not run `cargo fmt`.** Match the formatting of the lines around your
  change instead of reformatting whole files.
- **`cargo clippy --all-targets` must print no warnings.** The `dockerfile`,
  `convert` and `registry` modules forbid `unwrap`, `expect` and `panic`.
- **Same bytes as BuildKit.** Layer tars, digests and image config follow
  BuildKit v0.33.1. Any change to what is written to a layer needs a test that
  checks the resulting bytes, and every bug fix needs a test that fails
  without the fix and passes with it.
- **Test registries.** Tests that pull base images must use
  `public.ecr.aws/docker/library` rather than Docker Hub, whose anonymous rate
  limit is shared across a network.
- **Third-party notices.** Ported code keeps its header comments and licence
  entry in `NOTICE`. Dependency licences must be in the list in `deny.toml`.

## Pull requests

- Keep each pull request to one change, with a clear summary of what it
  changes and how you tested it.
- Sign your commits and accept the [Contributor License Agreement](CLA.md)
  when CLA Assistant asks on your first pull request.

By submitting a contribution you agree it is licensed under Apache-2.0, as
described in `LICENSE` and the Contributor License Agreement.
