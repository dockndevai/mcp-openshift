# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.2] - 2026-11-30

### Maintenance
- Fixed two moderate-severity advisories by picking up the already-in-range patched `hono`/`@hono/node-server` transitive versions (`@modelcontextprotocol/sdk`'s own ranges `^4.11.4` / `^1.19.9 || ^2.0.5` already allow them): GHSA-qv5m-9pm6-hqp3, GHSA-jpvv-r467-5p4w, GHSA-4m76-xfj5-7975, GHSA-h7mg-cq63-vhpq, GHSA-3gg2-335m-rxc6, GHSA-46wx-v44x-9hh2, GHSA-4h7h-rv7c-7m2v (via `npm audit fix`, now `hono@4.13.23` / `@hono/node-server@2.1.11`).
- Bumped `@types/node` 26.6.6 → 26.6.11, `undici` 8.13.1 → 8.14.0, and `vitest` 5.1.1 → 5.1.2 (all patch/minor, in-range). `npm audit` now reports 0 vulnerabilities at both `--omit=dev --audit-level=moderate` and `--audit-level=high`.
- Absorbed open Dependabot PRs #17, #18, #19 (patch) with the bumps above; GitHub Actions workflows were already on current major versions (no changes needed).
- Fixed one critical-severity advisory in transitive dep `cross-spawn` via `npm audit fix` (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f). Bumped `undici` 8.14.0 → 8.14.1 (patch, in-range). `npm audit` now reports 0 vulnerabilities at both thresholds. No open Dependabot PRs; GitHub Actions workflows already on current major pins.

## [0.3.1] - 2026-11-23

### Maintenance
- Bumped `undici` from 8.12.4 to 8.13.1 and `vitest` from 5.1.0 to 5.1.1 (both patch, within existing `^8.12.2` / `^5.0.5` ranges) via `npm update`.
- No `npm audit --audit-level=high` advisories were present; two pre-existing moderate-severity advisories in `hono`/`@hono/node-server` (dev/transitive, GHSA-qv5m-9pm6-hqp3, GHSA-jpvv-r467-5p4w, GHSA-4m76-xfj5-7975, GHSA-h7mg-cq63-vhpq, GHSA-3gg2-335m-rxc6, GHSA-46wx-v44x-9hh2, GHSA-4h7h-rv7c-7m2v) remain and were left as-is since they are below the high/critical threshold for this routine maintenance pass.

## [0.3.0] - 2026-11-11

### Security
- Strict mode (`*_REQUIRE_HUMAN_APPROVAL`) now refuses an action whose target's version cannot be read (it used to proceed unpinned), and the approval prompt no longer calls reversible changes (moves, config changes) irreversible.
- **Approval prompts are fully reviewable.** Arguments are shown in full up to 16 000 characters (previously cut at 1500, so a padded prefix could hide the tail of a long statement); a longer action is refused instead of approved blind. Secret redaction in prompts matches whole words (`bypass`/`tokenizer` are no longer shown as `[redacted]`).
- **Approval no longer fails open on timeout.** The human-approval prompt used the MCP SDK's default
  60 s request timeout, and a timeout fell through to "approved" (the `OPENSHIFT_ALLOW_DELETE` /
  `OPENSHIFT_ALLOW_APPLY` gate had already passed). A prompt nobody answered therefore auto-approved a
  destructive operation. A timeout is now a refusal, and the wait defaults to 5 minutes.
- **Protected-namespace and allowlist checks no longer skipped for a namespace or project.** `delete_resource`
  with kind `namespace` / `project` and no `namespace` argument passed `undefined` to the policy, so
  `kube-system` could be deleted with only admin mode and `OPENSHIFT_ALLOW_DELETE` (a harmless `namespace`
  argument next to a protected name had the same effect). `apply_resource` had the same hole for a `Namespace` /
  `Project` / `ProjectRequest` manifest. The object's own name is now what the policy checks.
- **Secret values leaked from `list_resources`.** Redaction only recognised an object whose own `kind` was
  `Secret`, but the API server omits `kind` on list items, so `list_resources kind=secret` returned every Secret's
  `data` verbatim. Lists are now redacted by the requested kind (and `SecretList`); `stringData` and the
  `kubectl.kubernetes.io/last-applied-configuration` annotation (a copy of the values, also returned by
  `get_resource`) are redacted too; and the object returned by `delete_resource` / `scale` goes through the same
  redaction. Keys and sizes are kept.
- **Credentials in pod specs, ConfigMaps and Routes no longer reach the model.** `get_resource` and
  `list_resources` (and the object returned by `delete_resource` / `scale`) returned the full object, so
  `spec.containers[].env[].value` (and `initContainers`, every pod template under Deployments, DeploymentConfigs,
  StatefulSets, DaemonSets, Jobs, CronJobs, Builds, ...), ConfigMap `data` / `binaryData`, Route `tls.key`,
  command-line arguments such as `--password x`, and the `last-applied-configuration` annotation (a copy of the
  manifest) were returned verbatim. They now pass through `redactObject` (`src/redact.ts`): env values (and probe
  headers, Template parameters) whose name looks secret are replaced by `<redacted, N bytes>` (`valueFrom`
  references stay visible), other values are scrubbed for URL passwords / token shapes / `key=value` pairs / PEM
  keys, ConfigMap entries with secret-shaped keys or credential-looking values are masked, Route `tls.key` and
  BuildConfig webhook secrets are masked, and event messages and API error text are scrubbed. Secrets nested in a
  List or Template are redacted too. Heuristic and by name (see SECURITY.md for what is not caught); on by default,
  `OPENSHIFT_REDACT_OBJECTS=false` turns off everything but the Secret redaction, which is never optional.
- **Pod logs are redacted (best effort).** `pod_logs` returned whatever the workload wrote, so a credential it
  logged reached the model. Logs now pass through a line-oriented, linear-time redactor (`src/redact.ts`) that masks
  PEM private keys, values of keys ending in `password`/`secret`/`token`/`api_key`/... (including
  `Authorization: Bearer ...`), `Bearer` tokens, passwords in `scheme://user:pass@host` URLs, and well-known token
  shapes (JWTs / service-account tokens, OpenShift `sha256~` tokens, AWS access key ids, GCP, GitHub, GitLab, Slack,
  Stripe, npm, Vault, SendGrid). On by default; `OPENSHIFT_REDACT_LOGS=false` disables it. Heuristic defence in
  depth, not a guarantee: a bare random secret with no known shape or key name is not caught. See SECURITY.md for
  the full list and trade-offs.
- `apiVersion` from a manifest is validated (`v1` or `<group>/<version>`) before it is placed in a request path;
  previously a crafted value (`../`, `#`, `?`) could send the apply to a different path than the namespace the
  policy had checked. `apply_resource` also now rejects a namespaced manifest with no `metadata.namespace`.

### Added
- **Approvals are bound to the exact action.** The prompt shows the tool, the full (secret-redacted)
  arguments and a fingerprint; every approval and refusal is written to the audit log as
  `"audit":"approval"` with the fingerprint, resource version and `approvedBy` (`human` / `flag-only`).
  This also applies to the prompts raised by the optional laya-guard integration.
- **Approvals are bound to the target's version.** `delete_resource`, `apply_resource` and `scale` (to 0)
  read the target's `metadata.uid` + `metadata.resourceVersion` before the prompt and again after the human
  answers, and refuse if it changed (including a delete + recreate under the same name).
- `delete_resource` passes the approved uid and resourceVersion to the API server as delete preconditions.
- `OPENSHIFT_REQUIRE_HUMAN_APPROVAL=true` — refuse destructive ops when the client cannot elicit.
- `delete_resource` on a namespace or project asks the human to type its name.

### Changed
- **Unknown kinds fail clearly.** `resolveKind` fell back to core `v1` and a guessed plural for any kind not in
  its table, so e.g. deleting a custom resource addressed the wrong API path. `get_resource`, `list_resources`,
  `delete_resource` and `scale` now return an "Unknown kind" error listing the supported kinds. `apply_resource`
  resolves other kinds (custom resources) by API discovery on the manifest's `apiVersion`.
- Kind lookup also accepts `-es` plurals (`ingresses`) and the documented `pvc` alias (plus `ns`, `sa`, `cm`, `svc`).

Tracking issue: https://github.com/dockndevai/mcp-core/issues/1

## [0.2.5] - 2026-11-09

### Changed
- Routine dependency/security maintenance. `npm audit --audit-level=high` reported 0
  high/critical advisories; no `npm audit fix` was needed.
- Took safe in-range patch bumps: `undici` ^8.12.2 8.12.3 → 8.12.4, `vitest` ^5.0.5
  5.0.5 → 5.1.0.
- No direct dependency crossed a major version boundary; `npm run typecheck`, `npm run build`,
  and `npm test` all pass; final `npm audit` is clean.

## [0.2.4] - 2026-11-02

### Changed
- Routine dependency/security maintenance. `npm audit --audit-level=high` reported 0
  vulnerabilities both before and after this pass (no high/critical advisories to fix).
- Took a safe in-range patch bump: `@types/node` ^26.5.0 26.6.5 → 26.6.6.
- No direct dependency crossed a major version boundary; `npm run typecheck`, `npm run build`,
  and `npm test` all pass; final `npm audit` is clean.

## [0.2.3] - 2026-10-26

### Security
- `npm audit --audit-level=high` reported 1 high (`body-parser` DoS via trailing bytes after a
  compressed request body) and 1 moderate (`fast-uri` scheme/host confusion, multiple advisories).
  `npm audit fix` resolved both via transitive lockfile bumps (`body-parser` 2.3.0 → 2.4.0,
  `fast-uri` 3.1.8 → 3.1.9) — no direct dependency range changed.

### Changed
- Took safe in-range patch bumps (ranges unchanged): `@modelcontextprotocol/sdk` 1.32.1 → 1.32.2,
  `undici` 8.12.2 → 8.12.3.
- No direct dependency crossed a major version boundary; `npm run typecheck`, `npm run build`,
  and `npm test` all pass; final `npm audit` reports 0 vulnerabilities.

## [0.2.2] - 2026-10-19

### Changed
- Routine dependency/security maintenance. `npm audit --audit-level=high` reported 0
  vulnerabilities both before and after this pass (no high/critical advisories to fix).
- Took safe in-range patch bumps: `undici` ^8.10.2 → ^8.12.2, `zod` ^4.6.5 → ^4.6.7,
  `vitest` ^5.0.1 → ^5.0.5.
- No direct dependency crossed a major version boundary; `npm run typecheck`, `npm run build`,
  and `npm test` all pass; final `npm audit` is clean.

## [0.2.1] - 2026-10-12

### Security
- Dependency/security maintenance: `npm audit fix` resolved 6 advisories (1 critical: `proxy-addr`
  IP-spoofing via IPv4-mapped IPv6 trust subnet; 2 high: `@modelcontextprotocol/sdk` OAuth client
  credential-leak to an attacker-chosen authorization server, `source-map-js` event-loop DoS; 3
  moderate: `fast-uri`, `hono`, `ip-address`) via transitive lockfile updates only — no direct
  dependency range changed.
- Routine patch bumps for `@types/node`, `tsx`, `undici`, `vitest`, `zod` within their existing
  semver ranges. `npm audit` now reports 0 vulnerabilities.

## [0.2.0] - 2026-09-27

### Added
- **Optional AI risk guard (laya-guard).** `apply_resource` and `delete_resource` can consult a local
  [laya-guard](https://github.com/dockndevai/laya-guard) daemon that classifies the operation
  allow / confirm / block before it runs. Runs *after* the apply/delete gates and can only *tighten*,
  never grant; fails closed. Off by default (`OPENSHIFT_GUARD_MODE=monitor|enforce`).

## [0.1.0] - 2026-09-19

### Added
- Initial release: a safe-by-default MCP server for OpenShift / Kubernetes. 10 tools across
  read/read-write/admin: `whoami`, `list_projects`, `list_resources`, `get_resource`, `pod_logs`,
  `list_events`; `scale`, `rollout_restart`, `apply_resource`; and `delete_resource`.
- **Two auth methods**, auto-detected: a bearer **token** (`OPENSHIFT_TOKEN`, e.g. from the web
  console's *Copy login command → Display Token*), or **username/password** against the cluster's
  local identity provider (`OPENSHIFT_USERNAME`/`OPENSHIFT_PASSWORD`), which runs the OpenShift OAuth
  request-token flow, caches the token on disk (0600), and re-logs in on expiry. Private-CA and
  insecure-TLS options for real clusters.
- Security model: access modes (read-only/read-write/admin), namespace allowlist and protected
  namespaces (system/`openshift-*` read-only), an **apply gate** (`OPENSHIFT_ALLOW_APPLY`) and a
  **delete gate** (`OPENSHIFT_ALLOW_DELETE`), Kubernetes `dryRun=All` support, JSON audit logging,
  and **Secret redaction**.
- **Human-in-the-loop confirmation** via MCP elicitation on apply, delete, and scale-to-zero.
- Bundled skill `openshift-safe-operations` documenting browser-console/username-password auth, the
  safety rules, and standard triage/operate workflows.
- MCP tool annotations derived from each tool's capability, with a test keeping them consistent.
