# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.66] - 2026-12-29

### Added
- The scanner also reads a request with its disguises folded away: digits standing in for letters ("pr0mpt"), lookalike and fullwidth fonts, and a backslash before every character. The rules and the model see both readings.

### Fixed
- Rules written for replies no longer judge requests.

## [0.2.65] - 2026-12-29

### Fixed
- The image shipped with an old set of 47 rules from March. It now ships with the current free rules, so a proxy that isn't connected to the panel is properly protected, and so is one that has just started.
- The image build stops when it can't download the rules, instead of quietly using the old ones.

## [0.2.64] - 2026-12-29

### Fixed

- The enterprise model that comes with the signatures was loaded and never heard: the names of its
  answers were dropped on the way in, so it scored nothing. It now takes part in every scan.
- Emoji made of several people, and languages such as Persian and Hindi, are no longer flagged as
  hidden text. Invisible characters inside a Latin word still are.

## [0.2.63] - 2026-12-29

### Fixed
- One rule the regex engine can't use no longer switches off all the others. The rule is skipped and logged as an error with its id.
- One malformed rule in a bundle no longer blocks the whole update.
- An update with no usable rules is refused, and the previous rules stay active.

## [0.2.62] - 2026-12-29

### Added
- `/check` accepts an optional `disabled_categories` list, so a service that checks text for many accounts can send each account's own switches.

### Fixed
- Categories switched off in the control-plane policy no longer block. Proxied requests used the default action for them, `/check` ignored the policy, and a match in an off category could hide a match in an enabled one. Response scanning follows the same switches.
- The `harmful-content` switch now covers the `illegal-activities`, `restricted-advice`, `self-harm` and `violence` rules.

## [0.2.61] - 2026-06-20

### Added
- **Response cache — route-level opt-in (#307).** `cost_optimization.response_cache_routes` adds an optional per-route allowlist (fnmatch patterns, e.g. `/openai/*`) on top of the per-policy `response_cache` opt-in. An empty list caches every eligible route (unchanged behavior); a non-empty list caches only requests whose path matches a pattern (query string ignored). Hot-toggleable from the control plane; a malformed (non-list) push preserves the existing allowlist so bad data can never widen scope from route-limited to global caching.

## [0.2.60] - 2026-06-20

### Added
- **Exact-match response caching (#307).** Repeat identical requests are served from a Redis-backed cache, skipping the upstream call entirely. Off by default; inert unless **all** hold: a reachable `cache.redis_url` (+ `cache.enabled`), a policy that opts in via `cost_optimization.response_cache`, and an eligible request. Eligibility (`is_cacheable`): no tools/functions/`tool_choice`, no `response_format`, no streaming, no audio/non-text modalities, no multimodal content, and deterministic generation (`temperature == 0` or a `seed`). The cache key is a SHA-256 of the full canonicalized request body, namespaced per tenant (a hash of the control-plane API key, or explicit `cache.namespace`) + provider + path — so any field affecting output yields a distinct key and tenants can never collide; the cache fails closed (disabled) if no namespace can be derived. TTL is capped at 1h. **Never a policy bypass:** a cached response still runs response scanning before it is served. **Auditable:** a cache hit emits a `usage` telemetry event (`cache_hit=true`, zero real spend; the avoided tokens are priced into response-cache savings by the control plane). Graceful degradation: any Redis error disables the cache for the process (logged once) rather than failing a request. HTTP and TLS-intercept transports both supported. Configured via the new `cache` section + `cost_optimization.response_cache` (env: `AIPROXYGUARD_CACHE_ENABLED`, `AIPROXYGUARD_CACHE_REDIS_URL`, `AIPROXYGUARD_CACHE_TTL_SECONDS`, `AIPROXYGUARD_CACHE_NAMESPACE`, `AIPROXYGUARD_RESPONSE_CACHE`). Requires `redis>=5.0.0`.

## [0.2.59] - 2026-06-18

### Added
- **Optimization-savings provenance on usage telemetry.** Usage events now carry smart-routing provenance (`requested_model` / `routed_model` / `routing_mode`, with correct attribution when an alias falls back across an upstream 5xx), Anthropic prompt-cache reads (`cache_read_input_tokens`, reported apart from `input_tokens` so there is no double-count), and a stable per-event `event_id` (uuid4) for idempotent control-plane ingest across at-least-once retries. All fields are additive and backward-compatible, letting the control plane attribute routing/cache savings on forwarded requests (usage events fire on any billable upstream completion, even if the response is later blocked).

## [0.2.58] - 2026-06-18

### Added
- **Smart model routing — phase 1b (#305): complexity-scored same-provider downgrades.** A deterministic 7-dimension scorer routes simple requests (that did not opt into a `router:<task>` alias) to a cheaper model when a downgrade pair is configured (`routing.downgrades`). Ships **behind dry-run by default** — it emits an `x-aiproxyguard-routing-decision` header without rewriting until explicitly enabled (`routing.dry_run: false`). Short-but-complex prompts (any code/reasoning/analysis/technical signal) are never downgraded; tool/multimodal/streaming/empty-prompt requests are excluded.

## [0.2.57] - 2026-06-17

### Added
- **Smart model routing — phase 1a (#305): `model: "router:<task>"` aliases.** The proxy resolves a task's cheapest-first model pool (`routing.tasks`) to the first capable model, rewrites the model before forwarding, reports the choice via the `x-aiproxyguard-routed-model` header, fails closed (400) on an unknown task, and retries the next pool/fallback model on an upstream 5xx (rescanning each forwarded body). Dormant until the control plane serves a `routing` config section.

## [0.2.56] - 2026-06-17

### Added
- **Policy `scan_request` / `scan_response` runtime toggles (#71).** Previously surfaced as "unrecognized config section" warnings and never honored. `scan_request` gates scanning of proxied requests (HTTP and TLS) independent of the global switch and the manual `/check` endpoint; `scan_response` enables/disables response scanning (reconstructing the response scanner on enable). `version` is now treated as config metadata (no longer warned), falsy scalar sections (e.g. `scan_request: false`) apply, and an explicit `section: null` is skipped.

## [0.2.55] - 2026-06-17

### Fixed
- **Keep the highest entitled ML tier active across model syncs (#69).** Enterprise accounts were running the `pro` sklearn classifier instead of their entitled `enterprise` ONNX model: the proxy applied each entitled bundle's embedded model last-wins, so bundle order `free → enterprise → pro` clobbered the enterprise model. Model selection is now highest-tier-wins, with a per-pass reset so legitimate tier downgrades still take effect. Verified end-to-end against the production control plane.

## [0.2.54] - 2026-06-16

### Added
- **Anthropic prompt-cache injection (first token-saving feature)** — for Anthropic Messages-API requests, the proxy injects `cache_control: {type: ephemeral}` into the top-level `system` prompt (rewriting the string form into a content block), so Anthropic bills that prefix at the cached-token discount on repeat requests. Opt-in via `cost_optimization.anthropic_prompt_cache` (default off; env `AIPROXYGUARD_ANTHROPIC_PROMPT_CACHE`) and runtime-toggleable from the control plane via the `cost_optimization` config section. Runs as a pipeline body mutator (parse → mutate → serialize → scan → forward), so the scanner inspects the exact mutated bytes forwarded. Phase-1 scope: only a top-level `system` string on the `/v1/messages` endpoint; non-Anthropic requests, other Anthropic endpoints, and the array/content-block `system` form are left untouched. Fail-open: parse failures forward the original bytes unchanged.

### Changed
- **Control-plane config sections are now dispatched through a registry** instead of a hardcoded per-section block. Adding a new pushed config section (e.g. `routing`, `cache`, `budget`, `cost_optimization`) is a single `register_section_handler()` call — the dispatcher in `_fetch_and_apply_policy` needs no changes. Each section is applied in isolation (a handler that raises skips only its own section and keeps its previous value, rather than aborting the whole config apply), unrecognized sections are logged with a warning instead of being silently dropped, and boot-only sections (upstreams, TLS, etc.) are ignored quietly. The existing typed setters (`set_logging_update_callback`, etc.) are now thin wrappers over the registry, so behavior is unchanged. Unblocks the cost-optimization feature group (prompt caching, model routing, response caching, token budgets), each of which needs its own config section pushed from the control plane.

## [0.2.53] - 2026-06-14

### Added
- **Billed-token usage accounting on allowed requests** - the proxy now extracts provider-billed token counts (`usage` field; OpenAI and Anthropic shapes) from upstream responses and reports per-request `usage` telemetry events (provider, endpoint, response model, input/output tokens, latency). Previously token counts existed only for blocked requests, so actual spend was invisible. Usage is reported even when the proxy blocks the response after a billable completion. Best-effort and fully off the client response path: a cheap gate skips all work (including parsing the response body) when usage reporting is disabled or the instance isn't registered, and parsing runs in a background task. Controlled by `control_plane.report_usage` (default `true`, env `AIPROXYGUARD_REPORT_USAGE`). Requires a control plane that accepts `usage` events; against older control planes the events are dropped without affecting detection telemetry.
- `tokens.billed_tokens()` - provider-billed count extraction (rejects negatives and bools), kept strictly separate from the tiktoken estimate (`count_tokens()`), which is now explicitly documented as telemetry-only and logs once per unrecognized model when falling back to `cl100k_base`.

### Fixed
- **Telemetry flush could wedge permanently** - the client posted the entire buffer in one request, but the control plane rejects batches over 100 events; a failed flush re-buffered everything, so once the buffer exceeded 100 events telemetry stopped flowing forever. Flushes are now chunked (100 events), permanent rejections (4xx other than 408/429) drop only the affected chunk, transient rejections (408/429) and network/5xx errors re-buffer for retry, and the buffer is capped at 10,000 events (oldest dropped). Usage events are flushed in separate chunks from detection events so a schema rejection can never cost detection telemetry.
- **Flush no longer holds the buffer lock across network I/O** - with usage events making telemetry high-volume, the prior pattern would stall every concurrent reporter behind one in-flight POST to a slow control plane. The buffer lock is now held only for the buffer mutation; network I/O runs lock-free behind a single-flight guard, and the requeue path is cancellation-safe (the guard is always reset, and a cancelled flush drops its in-flight batch at-most-once rather than double-counting a billing event).

## [0.2.52] - 2026-06-10

### Fixed
- **Response-scanner timeout now fails open on both proxy paths**, independent of `failure_mode`. The pipeline unification in 0.2.50 had inadvertently made the HTTP path block the response with a 502 in `failure_mode=closed` when the response scan timed out — a regression, since the original HTTP path always passed the response through on timeout. A response-scan timeout is not a detection, and the upstream response has already succeeded and been billed, so a slow secondary scan must not convert it into an error. `failure_mode` still governs request admission and genuine response *detections*; only the response-scan *timeout* path is affected. Default deployments (`failure_mode: open`) were never impacted.

## [0.2.51] - 2026-06-10

### Changed
- **Deduplicated control-plane callback registration across transports** - the HTTP server and TLS intercept proxy previously wired their seven config-update callbacks (policy, signatures, ML model, logging, scanner, ML classifier, security) with verbatim copy-pasted blocks. Both paths now call a single `register_control_plane_callbacks()` helper, so a new callback type is added in exactly one place and the transports cannot drift apart. Completes the forwarding/wiring unification begun in 0.2.50.

## [0.2.50] - 2026-06-10

### Changed
- **Unified HTTP and TLS forwarding into a shared request pipeline** - `server.py` and `tls_proxy.py` previously implemented forwarding independently and had diverged. Both now use a single transport-agnostic pipeline (parse → mutate → serialize → scan → forward → scan response), so the scanner always inspects the exact bytes forwarded upstream.
- TLS-intercept proxy now resolves per-upstream `auth_header` and `timeout` by hostname instead of a fixed header allowlist and the global timeout. Exactly one auth header is forwarded on both paths.
- Fleet registration and heartbeat metadata now report deployment mode (`http`/`tls`).

### Fixed
- **TLS-intercept mode now reports detections to the control plane** - block, warn, and response detections (including model and token telemetry) were silently dropped on the TLS path, making TLS-mode instances invisible in cloud telemetry and savings dashboards.
- Plain HTTP (non-CONNECT) requests through the TLS proxy now enforce the same upstream host allowlist as CONNECT, closing an open-proxy gap.
- Plain HTTP and TLS response scanning now share one code path (see 0.2.52 for the finalized response-scan timeout semantics).

## [0.2.42] - 2026-04-03

### Fixed
- **Hyperscan large pattern support** - Removed `SOM_LEFTMOST` flag to allow patterns with large quantifiers (`.{0,50}` etc). Trade-off: match start position is estimated (100 chars before end) instead of exact. Full detection accuracy preserved.

## [0.2.41] - 2026-04-03

### Fixed
- **Hyperscan API compatibility** - Updated to use `Database.scan()` directly instead of deprecated `Scanner` class. Fixed detection check to verify `Database.compile/scan` methods exist.
- **Runtime lib installation** - Install `libhyperscan5` and `libre2-*` via apt in final Docker stage with dynamic version detection.

## [0.2.40] - 2026-04-03

### Fixed
- **Docker image missing regex engine libs** - Copy `libre2`/`libhs` shared libs directly from builder stage instead of installing version-specific runtime packages. Fixes 100% CPU and scanner timeouts caused by fallback to Python `re`.

## [0.2.39] - 2026-04-03

### Fixed
- **Docker image missing regex engine libs** (incomplete) - Added build deps but runtime package names varied by Debian version.

## [0.2.38] - 2026-04-02

### Changed
- **Signatures updated to v1.4.3** - Latest detection rules from aiproxyguard-signatures
- Documentation for `/check` endpoint, rate limiting, and sensitivity parameter
- Updated README with detection-only mode example

## [0.2.37] - 2026-04-02

### Added
- **`POST /check` endpoint** - Detection-only scanning without LLM forwarding
  - Returns `{action, category, signature_name, confidence}`
  - Honors `failure_mode` configuration
  - Validates JSON body structure
- **Sensitivity parameter** - Intuitive alternative to threshold (`sensitivity = 1 - threshold`)
  - Higher sensitivity = more strict detection
  - Takes precedence when both threshold and sensitivity are provided
  - Values clamped to [0.0, 1.0] range
- **Rate limiting** - iptables-based DDoS protection (`deploy/rate-limit.sh`)
  - Per-IP rate limiting with hashlimit module
  - Environment variables: `RATE_LIMIT_ENABLED`, `RATE_LIMIT_PORT`, `RATE_LIMIT_RATE`, `RATE_LIMIT_BURST`, `RATE_LIMIT_CONN`, `RATE_LIMIT_WHITELIST`, `RATE_LIMIT_BLOCKLIST`
  - Uses DOCKER-USER chain for Docker compatibility
- **Encoding evasion detection improvements**
  - Zero-width character detection and stripping
  - Hex escape sequence decoding (`\x69` → `i`)
  - ROT13 detection (with noise tolerance)
  - Character insertion detection (emoji, punctuation)
- Root endpoint (`GET /`) returning service name and version

### Fixed
- `/check` endpoint now returns 400 for non-object JSON bodies (arrays, strings)

## [0.2.36] - 2026-03-31

### Added
- Root endpoint returning service name and version

## [0.2.35] - 2026-03-31

### Fixed
- Pass API key header when downloading free tier bundles

## [0.2.34] - 2026-03-31

### Added
- Version check in docker-publish workflow

## [0.2.33] - 2026-03-30

### Fixed
- Correct version reporting in Docker deployments for control plane registration

## [0.2.32] - 2026-03-30

### Security
- **Instance-bound licenses**: Licenses now include `bound_instance_id` to prevent DEK/signature theft
- **Secure cache modes**: New `cache_mode` config option (`full`, `encrypted_only`, `none`)
  - `full`: Default, stores encrypted bundle and DEK for offline use
  - `encrypted_only`: Stores bundle but requires online license refresh for DEK
  - `none`: In-memory only, no disk caching
- **License refresh**: Automatic DEK refresh when using `encrypted_only` mode

### Added
- Instance binding validation in `is_license_valid()`
- `cache_mode` option in `ControlPlaneConfig`
- License refresh flow for cached bundles without DEK

## [0.2.31] - 2026-03-30

### Fixed
- Propagate model metadata through ML model loading chain

## [0.2.30] - 2026-03-30

### Fixed
- Add `brotli` dependency for decoding brotli-compressed responses from OpenAI API

## [0.2.62] - 2026-12-29

### Added
- ML classifier module for semantic prompt classification (Phase 1)
  - `MLClassifier` class with pluggable backend architecture
  - `SklearnBackend` for scikit-learn models (.joblib, .pkl, .pickle)
  - `MLClassifierConfig` for model path, threshold, and action settings
  - Integration with `ScannerPipeline` for seamless detection
  - Unit tests for classifier and sklearn backend (24 tests)
- Model encryption and licensing (Phase 3)
  - AES-256-GCM encryption for ML models
  - Time-limited licenses with Ed25519 signatures
  - License validation and model decryption in proxy
  - Unit tests for license module (9 tests)
- Proxy-cloud ML model sync (Phase 4)
  - `ControlPlaneClient.sync_ml_model()` for automatic model download
  - License caching with automatic refresh on expiration
  - `MLClassifier.load_from_bytes()` for dynamic model loading
  - Support for both encrypted and unencrypted models
- ONNX Runtime backend for Enterprise tier (Phase 5)
  - `ONNXBackend` for transformer models (.onnx)
  - Automatic softmax normalization for logit outputs
  - `load_from_bytes()` for dynamic model loading
  - Unit tests with graceful handling when onnxruntime not installed (7 tests)
- Production hardening with metrics (Phase 6)
  - `MLClassifierMetrics` class for Prometheus-compatible metrics
  - Prediction counters by category and action (block/allow)
  - Model load tracking with success/failure counts
  - License refresh monitoring with expiration countdown
  - Latency percentiles (p50, p90, p99) with rolling window
  - `MLClassifier.health_check()` for monitoring integration
  - Unit tests for metrics module (15 tests)

## [0.2.12] - 2026-03-25

### Added
- DigitalOcean App Platform deployment spec (`do-app.yaml`)
- Comprehensive documentation site with Jekyll RTD theme
- DigitalOcean deployment guide (`docs/digitalocean-guide.md`)
- Example configuration file (`config.example.yaml`)
- Response scanning for TLS proxy
- Scanner timeout support (`scanner_timeout_ms` config)
- Test coverage for control plane, verifier, and decoder modules (118→165 tests)
- Default Docker configuration (`config.docker.yaml`)
- Prompt injection signatures (PI-001 to PI-003)

### Changed
- Scanner now uses O(n) single-pass best-match tracking instead of O(n log n) sort
- Decoder uses lightweight `count_base64_segments()` and `has_url_encoding()` to reduce memory
- Documentation completely rewritten with accurate feature status

### Fixed
- `scanner_timeout_ms` config now properly applies to request and response scanning
- Empty/invalid YAML config files now show clear error messages
- `auth_header` config option now honored when forwarding to upstream
- Test fixtures use dedicated signatures directory

### Security
- Removed hardcoded API key from `config.test.yaml`

## [0.2.11] - 2026-03-25

### Fixed
- Updated Ed25519 public key in `fetch-signatures.sh` for new keypair

## [0.2.10] - 2026-03-25

### Changed
- Certificate cache now uses `OrderedDict` for O(1) LRU operations (was O(n))

## [0.2.9] - 2026-03-25

### Fixed
- Buffered streaming mode now releases chunks immediately after initial scan passes
- Handle missing `category` field in signatures for backwards compatibility

## [0.2.8] - 2026-03-25

### Changed
- Regex scanning now runs in thread pool to avoid blocking async event loop

### Fixed
- Updated Ed25519 public key for signature verification

## [0.2.7] - 2026-03-25

### Security
- **CRITICAL**: Signature patterns no longer leaked in error responses
- **CRITICAL**: Request/response size limits prevent DoS via unbounded buffering
- **CRITICAL**: Client identity spoofing via headers now prevented (X-Forwarded-For requires explicit trust)
- **CRITICAL**: Manifests now cryptographically verified with Ed25519 signatures

### Fixed
- `/metrics` endpoint now respects `enabled: false` config

## [0.2.0] - 2026-03-24

### Added
- Initial open source release
- Multi-provider routing (OpenAI, Anthropic, OpenRouter, Ollama)
- Request scanning with regex and heuristics
- Response scanning for PII/sensitive data
- Policy engine with per-category actions
- Prometheus metrics endpoint
- Structured JSON logging with key redaction
- Control plane integration (beta)
- TLS interception proxy (beta)
- Ed25519 signature verification for manifests
- Health endpoints (`/healthz`, `/readyz`)

### Security
- API keys never logged or sent to control plane
- Signatures cryptographically verified
- Manifest sequence numbers prevent rollback attacks

[Unreleased]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.54...HEAD
[0.2.54]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.53...v0.2.54
[0.2.53]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.52...v0.2.53
[0.2.52]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.51...v0.2.52
[0.2.51]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.50...v0.2.51
[0.2.50]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.48...v0.2.50
[0.2.38]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.37...v0.2.38
[0.2.37]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.36...v0.2.37
[0.2.36]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.35...v0.2.36
[0.2.35]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.34...v0.2.35
[0.2.34]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.33...v0.2.34
[0.2.33]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.32...v0.2.33
[0.2.32]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.31...v0.2.32
[0.2.31]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.30...v0.2.31
[0.2.30]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.12...v0.2.30
[0.2.12]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.11...v0.2.12
[0.2.11]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.10...v0.2.11
[0.2.10]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.9...v0.2.10
[0.2.9]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.8...v0.2.9
[0.2.8]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.7...v0.2.8
[0.2.7]: https://github.com/AInvirion/aiproxyguard/compare/v0.2.0...v0.2.7
[0.2.0]: https://github.com/AInvirion/aiproxyguard/releases/tag/v0.2.0
