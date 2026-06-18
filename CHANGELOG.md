## [0.1.0] - 2026-06-18 - Initial publish

### Added
- Domain-neutral security primitives: `signature` · `secure_storage` ·
  `cryptography` · `trust_chain` · `audit` · `mutual_auth` · `biometric`,
  plus shared `types` / `error`.
- AppPlayer domain layer: `roles` (SignerRole / TrustRole + MakeMind Root CA
  registry), `events` (AuditEvent catalog), `AppPlayerSecure` facade.
- First publish — merges the former `secure` primitives and `appplayer_secure`
  domain wrapper into one package.
