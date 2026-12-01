# Consequence Layer Changelog

## 2026-08-21 — Yuvin-only extraction

- Reduced the active Python distribution to `yuvin*` and
  `yuvin_passport*`.
- Reduced runtime dependencies to the FastAPI/CLI/governance/cryptography
  closure and retained PostgreSQL only as the `postgres` extra.
- Packaged the operator console plus selected GitHub and Stripe definitions,
  documentation, package manifests, and schemas.
- Removed the retired console script and release dependence on deleted editor,
  dashboard, compatibility, research, and evaluation artifacts.
- Added wheel/sdist content inspection, historical-namespace rejection, and an
  installed-wheel smoke that requires `governance`, `/console` status 200,
  absent chat, and zero non-product imports.
- Rewrote current operation documentation around the sole governance profile,
  canonical lifecycle, selected connectors, operator routes, Passport limits,
  and honest deployment qualification.
- Documented recipient-key sealed-v2 export/import. Import is fresh-target-only;
  an existing or interrupted target must be preserved as required, deleted,
  and recreated as an absent path before a new import.

## Historical releases

Earlier product-era history is retained in Git. The immutable archive branch,
tag, and full source commit are named in
[`docs/YUVIN_EXTRACTION_RELEASE_RECORD.md`](docs/YUVIN_EXTRACTION_RELEASE_RECORD.md).
Historical records are audit evidence, not current operational direction.
