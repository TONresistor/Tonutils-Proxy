# Changelog

## Unreleased

- QUIC transfers use adaptive chunks up to 1 MiB. CONNECT uploads batch small writes.
- TON starts independently of ENS and SNS. Sites sharing an ADNL identity reuse cached routes.
- Downloads continue past 100 MiB and 120 seconds while data flows. HEAD skips body downloads.
- HTTP and CONNECT requests get up to five seconds to finish on shutdown.
- Fixed native startup failures and Linux builds without CGO. Logs show the selected transport.

## Releases

- **1.13.0** (2026-12-15) Faster first visits. ENS now requires `contenthash` and no longer reads the `adnl` text record.
- **1.12.0** (2026-11-30) QUIC for TON Sites, RLDP2 fallback and HTTP CONNECT tunnels.
- **1.11.0** (2026-11-05) ENS support for TON Storage bags.
- **1.10.1** (2026-08-26) Improved RLDP error reporting and connection cleanup.
- **1.10.0** (2026-06-20) ENS `contenthash` support and a 32-bit Android build fix.
- **1.9.5** (2026-04-21) More reliable TON DNS lookups.
- **1.9.4** (2026-04-13) Preserved the original Host header for multichain domains.
- **1.9.3** (2026-04-12) Fixed unintended tunnel activation.
- **1.9.2** (2026-04-11) Improved relay discovery, connection timeouts and header privacy.
- **1.9.1** (2026-04-03) Added ENS and SNS resolution.
- **1.9.0** (2026-03-31) Added DHT relay discovery and cross-platform builds.
