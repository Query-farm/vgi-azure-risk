<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">vgi-azure-risk</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-azure-risk/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-azure-risk/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-azure-risk/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-azure-risk?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/azure-risk/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-azure-risk</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

A [VGI](https://query.farm) worker (**Microsoft Entra ID Protection Risk**) for DuckDB. The Microsoft Entra ID Protection risk feed via Microsoft Graph, as three incremental DuckDB table functions: `risky_users` (current per-user risk state), `risky_service_principals` (current per-workload-identity risk state) and `risk_detections` (immutable detection events). Each returns data rows plus a single marker row (`_row_kind = 'marker'`) whose `_watermark_next` is the instant to persist and pass back as `since`; call with no arguments for a full sync. The state tables are the source of truth for the current verdict, so reconcile `risk_detections` against `risky_users` (join `user_id` to `id`).

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/azure-risk/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'azure' AS azure (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-azure-risk'
);

-- Bind risky_users and expose its result columns (credential-free; drop
-- LIMIT 0 and attach an azure_graph secret to sync real data)
SELECT id, user_principal_name, risk_level, risk_state
FROM azure.main.risky_users()
LIMIT 0;

-- Bind risk_detections and expose its result columns (credential-free;
-- attach an azure_graph secret to sync real data)
SELECT id, user_id, risk_event_type, detected_date_time
FROM azure.main.risk_detections()
LIMIT 0;

-- Bind risky_service_principals and expose its result columns (credential-
-- free; attach an azure_graph secret to sync real data)
SELECT id, app_id, display_name, risk_level, risk_state
FROM azure.main.risky_service_principals()
LIMIT 0;
```

## Documentation

- **[Orchard: vgi-azure-risk](https://query.farm/products/orchard/connectors/azure-risk/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/azure-risk/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## Development

```sh
make check   # everything CI runs: lint, unit tests, SQL tests, metadata lint
```

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
