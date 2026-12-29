# Policy Configuration

Policy evaluation behavior is controlled by `cabf_policy.yaml`.

## Core required sections

- `metadata`
- `certificate`
- `key`
- `signature`
- `domains`
- `lint`

## Optional advanced sections (with defaults)

- `dcv`
- `rfc5280`
- `opa`
- `issuance`
- `crypto_transition`
- `trust`

## Key fields

- `certificate.max_validity_days` (`int`) — legacy plain ceiling; still required and used when no schedule is present
- `certificate.max_validity_schedule` (`list`, optional) — SC-081v3 dated phases (`effective`, `max_validity_days`); CAB-BR-6.3.2 selects the phase from certificate `notBefore`, or from CLI `--as-of` when that override is set
- `certificate.require_san` (`bool`)
- `certificate.require_eku` (`bool`, default `true` from 0.2.10) — serverAuth EKU; supports evidence for BR 7.1.2.7.6
- `certificate.required_ekus` (`list[str]`, default `["1.3.6.1.5.5.7.3.1"]`)
- `certificate.require_sct` (`bool`, default `false`)
- `key.minimum_rsa_bits` (`int`)
- `signature.prohibited_algorithms` (`list[str]`)
- `domains.forbid_internal_names` (`bool`)
- `domains.blocked_suffixes` (`list[str]`)
- `lint.enable_zlint` (`bool`)
- `lint.fail_on_error` (`bool`)
- `lint.fail_severities` (`list[str]`, for example `["error", "fatal"]`)
- `lint.enable_asn1parse` (`bool`)
- `lint.fail_on_asn1_error` (`bool`)
- `dcv.required` (`bool`)
- `dcv.allowed_methods` (`list[str]`)
- `dcv.max_age_days` (`int`)
- `rfc5280.require_end_entity_not_ca` (`bool`)
- `rfc5280.require_key_usage` (`bool`)
- `rfc5280.required_key_usages` (`list[str]`)
- `rfc5280.require_subject_key_identifier` (`bool`)
- `rfc5280.require_authority_key_identifier` (`bool`, default `true` from 0.2.10) — supports evidence for BR 7.1.2.7.6
- `rfc5280.allowed_critical_extensions` (`list[str]`, extension OID allowlist)
- `rfc5280.require_path_issuer_subject_match` (`bool`)
- `rfc5280.require_path_aki_ski_match` (`bool`)
- `opa.enabled` (`bool`) — when true, the engine generates Rego from `certificate.max_validity_days`
- `opa.policy_file` (`str`) — default destination for `neakam --mode export-rego`, not a second source of truth
- `issuance.require_hsm_attestation` (`bool`)
- `issuance.min_fips_level` (`int`)
- `crypto_transition.enabled` (`bool`)
- `crypto_transition.target_max_validity_days` (`int`)
- `crypto_transition.target_min_rsa_bits` (`int`)
- `crypto_transition.approved_signature_algorithms` (`list[str]`)
- `trust.scope` (`public`, `private`, or `auto`; default `public`)
- `trust.public_roots` (`str`, file or directory path; empty means unset)

`trust.scope` selects which CA/B Forum public-TLS controls are assessed.
`public` assesses them. `private` reports them as `not_applicable`. `auto`
selects `private` only when a supplied chain verifies offline to a root that
is not in `trust.public_roots` (or `--public-trust-roots`). An explicit
`--trust-scope` overrides this key. Nothing is fetched. See the README
section "Trust scope".

The loader performs validation and raises an explicit error when required keys are missing or typed incorrectly.
