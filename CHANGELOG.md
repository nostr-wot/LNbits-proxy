# Changelog

Sections above a release heading are unreleased. On release, the `Unreleased`
heading is renamed to the bare version (`## 1.1.0 — YYYY-MM-DD`): the release
workflow reads the section whose heading is that exact version and refuses a tag
with no such section, so the name matters. Entries from before this convention keep
their descriptive headings.

## 1.0.10 — 2026-12-11

- Update the IP address parser and Nostr libraries used by wallet request validation and signed authentication.

## 1.0.9 — 2026-11-11

- Allow the owner of a signup handle to receive through a connected external wallet’s public Lightning Address.

## 1.0.8 — 2026-11-11

- Reserve a Nostr handle during signup without opening a wallet. Activate its Lightning address when the owner links a hosted payment destination.

## 1.0.7 — 2026-11-11

- Resolve claimed Lightning usernames and active aliases to their Nostr public key, and provide rate-limited username availability checks during signup.

## 1.0.6 — 2026-11-11

- Recover a rotated hosted-wallet key when the signed Nostr account and the saved credential fingerprint match the existing wallet.

## 1.0.5 — 2026-11-11

- Restore signed onboarding with anonymous LNbits registration disabled. Restrict forwarded payment and LNURL inputs to the hosted wallet contract, and verify the existing ownership mapping without importing account profile data.

## 1.0.4 — 2026-11-03

- Run the selected release’s installer after checkout, verify local runtime imports before restart, and restore the previous proxy files if post-deployment checks fail. This prevents new modules being omitted by an older running installer.

## 1.0.3 — 2026-11-03

- Add a short-lived, single-invoice LNURL-withdraw mailbox for Android terminal payments. Payment credentials stay on the phone and each invoice requires approval there.

- Add operator-reserved Lightning Address aliases tied to verified proxy wallet ownership. Reservations survive release and account deletion, preventing other pubkeys from reusing protected names.
- Return Lightning Addresses on a configurable display domain, defaulting to nostrwot.com for the hosted service while preserving the API origin and LNURL callbacks.

## 1.0.2 — 2026-10-08

- Fix the backup pruning added in 1.0.0, which aborted every deploy. It ran
  `ls <glob> | tail` inline under `set -euo pipefail`; a file with no backups yet
  made the glob match nothing, `ls` exited non-zero and `pipefail` propagated it, so
  the deploy stopped after taking its backups and before installing anything. The
  mapping backup and the restart never ran. It is now `scripts/prune-backups.sh`,
  with tests covering no backups, fewer than the limit, more than the limit, several
  files pruned independently, a missing directory and a bad limit.
- Group backups by file rather than pruning the directory as a whole, so a file with
  two copies does not lose them because another file has twelve. Selection is by the
  sortable stamp in the name, not mtime, and avoids bash 4 features so it behaves the
  same on a developer's machine as on the host.

## 1.0.1 — 2026-10-08

- Point `scripts/zaps-autodeploy.service` at `/srv/LNbits-proxy`, the checkout
  `deploy.sh` is actually run from. It named `/srv/zaps-provision/checkout`, a path
  that does not exist on the host, so the timer would have failed on its first tick
  with a missing working directory. Both lines are called out as the thing to change
  if the checkout ever moves.

## 1.0.0 — 2026-10-08

The first tagged release. The service has been running and deploying for some time;
the sections below this one describe what shipped before releases were tagged, and
this release carries all of it. From here a release is a tag, and the box deploys
published releases by itself.

### Releases and deployment

- `.github/workflows/tests.yml` runs `npm test`, `npm run test:cleanup` and
  `npm run check` on Node 24 for every push to `main` and every pull request.
  Superseded runs are cancelled and a tag push does not re-trigger it.
- `.github/workflows/release.yml` turns a `v*` tag into a published GitHub release,
  but only after the suite passes, `scripts/check-release.mjs` confirms the tag,
  `package.json` and `CHANGELOG.md` agree, and the tag is an ancestor of `main`.
  Release notes come from the changelog section.
- `scripts/auto-deploy.sh` with `scripts/zaps-autodeploy.{service,timer}` deploys
  from the box's own side: it polls for the newest published release every 15
  minutes and runs `./deploy.sh --ref <tag>`. Nothing is pushed to the host, so no
  deploy key, no SSH access and no host address exist anywhere in this public
  repository. It refuses drafts, pre-releases, tags that are not `vMAJOR.MINOR.PATCH`,
  tags absent after a fetch, and tags outside `origin/main`; a failed deploy is not
  recorded, so the next tick retries instead of believing a version is live.
- `scripts/backup-provision-db.mjs` copies the pubkey-to-wallet mapping with
  `VACUUM INTO` before the deploy migrates it, verifies the copy opens, keeps the
  newest ten and refuses to proceed if the mapping cannot be read. `deploy.sh`
  previously backed up only code: losing this table hands every returning user a new
  wallet and strands the funds in the old one.
- `deploy.sh` now prunes its own code backups to the newest ten per file. On a timer
  they would otherwise accumulate until the disk filled.

## Liquidity monitoring

- The monitor now watches phoenixd's inbound liquidity (`monitor/liquidity.mjs`). It
  alerts when inbound liquidity is below `LIQUIDITY_MIN_INBOUND_SAT` (200,000 sat) or
  `LIQUIDITY_DEPOSIT_MULTIPLE` (2) times the largest deposit of the last 30 days, when
  there is no channel, or when one is not `Normal`; it reminds every 12 hours and mails
  a recovery.
- Mails when a channel's capacity drops by `LIQUIDITY_CAPACITY_DROP_SAT` (100,000 sat)
  or more between runs, which is how an LSP splice-out of leased liquidity shows up.
- Mails every liquidity purchase phoenixd records, with its fee and the LNbits deposits
  charged for it, and every settled LNbits deposit with a nonzero fee, so the affected
  user can be refunded. Wallet ids and hashes appear as prefixes only.
- Event mail is deduplicated in the state file and retried on the next run if the mail
  provider rejects it. A new Liquidity Audit check fails while the data behind these
  alerts cannot be read.
- The monitor prefers phoenixd's `http-password-limited-access` and honours
  `PHOENIX_URL`. It opens the LNbits database read-only and needs no new permissions.
- RUNBOOK documents the alerts, the phoenixd fee settings that actually bound what a
  user can be charged, buying liquidity deliberately and refunding users.

## Account deletion

- Add `POST /api/v2/delete-account` for in-app account deletion (App Store guideline
  5.1.1(v)). It uses the v2 transaction flow, its own 3/min rate limit and the same
  CORS policy as the other v2 routes. The signer's pubkey is the only identity used.
- Body `{"confirm":"delete-account","acknowledgeBalance":<boolean>}`. 404 `not_found`
  without an account; 409 `balance_not_zero` with `balanceMsat` while a balance is
  unacknowledged; 409 `payment_pending` while an outgoing payment is in flight; 200
  `{"deleted":true}` once done.
- Revokes every NWC grant (expired ones included), releases the Lightning Address,
  re-checks the balance, hard-deletes the LNbits wallet, account and their dependent
  rows, then removes the pubkey mapping. Ordered and idempotent, so a failed call is
  completed by a retry.
- Records each deletion in a new `account_deletions` table holding only a timestamp
  and the forfeited msat. It is created automatically; no migration step.
- The orphaned-wallet error log now carries a 16-character pubkey prefix, like every
  other log line, instead of the full pubkey.

Purely additive to the client surface. LNbits limitations and operator checks are in
[RUNBOOK.md](RUNBOOK.md#account-deletion).

## Wallet fee quotes

- Allow `GET /api/v1/payments/fee-reserve` through the wallet API proxy, so a client
  can read the `fee_limit_msat` ceiling LNbits would apply before sending a payment.
  Wallets that refuse to move a balance on an unknown fee can now quote one.
- Give each wallet API allowlist entry its own permitted verbs. The new path is GET
  only and exactly anchored: `POST` to it, `/api/v1/payments/{hash}`, and every other
  neighbouring path stay 404. `/api/v1/wallet` and `/api/v1/payments` are unchanged,
  including their `POST` support and the shared 120/min limit.
- Keys must still arrive in `X-Api-Key`; a key in the query string is still rejected.

Purely additive to the proxy surface. No existing client needs to change.

## Authentication v2

Companion backend changes for the coordinated Nostr WoT Extension 0.8.7 release.

- Add versioned provisioning, address-claim and address-release authentication with signatures in the Authorization header and a SHA-256 commitment to the exact operation body bytes.
- Bind each 60-second challenge to its URL, method, payload, client scope and a separate transaction-token hash. Consume valid challenges atomically in SQLite to reject replay across processes sharing the database.
- Require unique, well-formed authentication tags, valid signatures and bounded integer timestamps. Reject wrong audiences, modified bodies and queries on the fixed authentication endpoints. Use the configured public origin rather than untrusted forwarding headers.
- Enforce an exact configured HTTPS browser-origin allowlist for v2 identity-based mutations. Define a separately proof/token-authenticated native flow. Preserve public LNURL and existing wallet-key API policies.
- Retire unsafe legacy authentication endpoints with HTTP 426; there is no silent fallback. Coordinate compatible clients and deploy this backend before publishing extension 0.8.7.
- Update monitoring, deployment packaging and coordinated server/monitor rollback instructions.
- Add validator, local HTTP integration and cross-process nonce-consumption tests.

The protocol does not attest a browser or stop a holder of a valid proof and
transaction token from forwarding them to the intended backend before first use.
CORS does not authenticate server-to-server callers. Cross-process nonce safety
is not a claim that every wallet operation supports multi-instance deployment.

Read the [community explanation](https://github.com/nostr-wot/nostr-wot-extension/blob/main/docs/guides/backend-authentication.md),
[authentication API](README.md#authentication) and [deployment runbook](RUNBOOK.md).
