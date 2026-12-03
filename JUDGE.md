# JUDGE Verification Guide — Praman StatSeeker Network & Cold-Chain SLA Auditor

1. Run unit tests: `npm test` (2/2 tests: GOLD_99_9 breach at 86.4m -> $2,500 deterministic WASM credit, cold-chain 0m downtime -> $0 credit).
2. Health Check: `GET /api/health` -> confirms `wasmEngine: true`.
3. Live Audit: `POST /api/audit` with `{"domain":"example.com","tier":"GOLD_99_9","monthlyFeeUsd":10000,"downtimeMinutes":86.4}`.
4. Live Telegraph Escrow Proof: `GET /api/telegraph-receipts` -> verifiable Telegraph Engine Escrow receipts.
