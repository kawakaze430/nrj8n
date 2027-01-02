# F62 streaming benchmark evidence

This is an opt-in synthetic benchmark for the production source-code CSV iterator, not an S3 transfer or full n8n worker. No customer data or internet access is required.

From the repository root with Node 24:

```sh
node packages/core/scripts/nrj8n-f62-stream-benchmark.mjs
```

The harness generates 20,000 repeated 250-byte-row chunks (1,000 rows per chunk) without allocating the entire source, hashes and parses exactly 5,000,000,000 bytes/20,000,000 rows and awaits each batch sink. The sink counts rows, not network I/O. It checks source length, SHA-256 and row count; RSS reports measured Linux process peak, not heap-only or a simulated input.

Local 2027-01-01 observations on the same iterator:
- Node 24 TypeScript-strip worker, 24MiB old space: 5,000,000,000 bytes, 20,000,000 rows, 78,125 batches, 74.03125 MiB max RSS, 90.6046s. **Exceeded 64 MB RSS**.
- Pre-transpiled module, worker 16MiB old space, 1MiB semi-space, optimize-for-size: same 5GB, 20M rows, 78,125 batches, 51.40625 MiB sampled RSS, 52.015625 MiB max RSS (~54.54 MB), 121.7747s, exit 0. **Met <64 MB in this isolated synthetic run**.

These measured results do not establish memory bounds for arbitrary CSV/JSONL contents, a full host process, actual S3/Parquet providers, staged sink networking, or the production SLA. Native adapters, isolated deployment and hosted integration checks remain required.
