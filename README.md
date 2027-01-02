<div align="center">
  <img
    src="./.github/assets/favicon.svg"
    alt="WTransport Logo"
    width="100"
  />

# WebTransport

An async-native WebTransport stack

  <br />

[![Crates.io](https://img.shields.io/crates/v/webtransport)](https://crates.io/crates/webtransport)
[![Rust Version](https://img.shields.io/crates/msrv/webtransport)](https://crates.io/crates/webtransport)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![CI](https://github.com/wtransport/webtransport/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/wtransport/webtransport/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/wtransport/webtransport/branch/main/graph/badge.svg)](https://codecov.io/gh/wtransport/webtransport)
[![Docs](https://img.shields.io/docsrs/webtransport)](https://docs.rs/webtransport)

</div>

## Features

- **Sans-I/O Architecture**: Passive event-effect state machine driven by an autonomous reactor.
- **Transport Primitives**: Full implementation of bidirectional streams, unidirectional streams, and unreliable datagrams.

## Installation

```bash
cargo add webtransport
```

## Crates

- [**`webtransport-protocol`**](https://crates.io/crates/webtransport-protocol): A Sans-I/O WebTransport core
- [**`webtransport-transport`**](https://crates.io/crates/webtransport-transport): A Sans-I/O WebTransport transport
- [**`webtransport-runtime`**](https://crates.io/crates/webtransport-runtime): An autonomous WebTransport runtime
- [**`webtransport`**](https://crates.io/crates/webtransport): An async-native WebTransport stack

## Sponsors

<div>
  <br />
  <a href="https://www.fastly.com/" target="_blank" rel="noopener noreferrer"
    ><img
      src="./.github/assets/sponsor-fastly.svg"
      alt="Fastly"
      width="110"
  /></a>
  &nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://osuosl.org/" target="_blank" rel="noopener noreferrer"
    ><img
      src="./.github/assets/sponsor-osuosl.png"
      alt="OSU Open Source Lab"
      width="90"
  /></a>
</div>

## License

Distributed under the terms of the Apache License 2.0. See [`LICENSE`](./LICENSE) for details.
