# Task 7 report

## Original extraction

Task 7 completed in `923bde45302698ca93cd3bcfc73d6f2c0ca26bfe` (`refactor: retain only Yuvin GitHub and Stripe connectors`). The manifest-selected GitHub and Stripe provider code and package data moved under `yuvin.connectors`; the product broker and public catalog were reduced to those two providers; Cloud IAM/Jira packages were removed; and prepared-grant, canonical worker bridge, hardened transport, independent source readback, webhook, and VERIFIED invariants remained covered.

The original final gate reported **118 passed, 1 xfailed**, a clean frozen closure verification, successful changed-file compilation, zero retained-product old-provider imports, zero unselected-provider tokens in the selected tree, a clean diff, and a clean worktree.

## Review fix round

### Findings and root causes

1. A fresh `import yuvin.kernel.connectors` failed. The full import chain was `yuvin.kernel.connectors` -> `yuvin.connectors.github.client` -> parent `yuvin.connectors.__init__` -> partially initialized `yuvin.kernel.connectors`; the broker eagerly requested `github_connector_manifest` before the kernel module had reached its provider exports.
2. `yuvin.kernel.connector_contract_registry` retained Cloud IAM/Jira declarations and snapshots after their provider packages were removed. Before the fix, declared/default provider IDs were `cloud_iam`, `fake_payment`, `fake_travel`, `github`, `jira`, `stripe`; incubation also exposed Cloud IAM/Jira; and production resolved `cloud_iam/role_binding.grant` as `connector.action_not_published`, proving that removed providers remained publicly known.

### RED evidence

- The new subprocess cold-import regression failed with the reviewed circular `ImportError` and a partially initialized `yuvin.kernel.connectors` module.
- The new exact registry-surface regression failed because `ALL_DECLARED_CONNECTOR_ACTION_KEYS` still contained `cloud_iam` and `jira`.

### Changes

- `yuvin/connectors/__init__.py` now lazily resolves only its two manifest re-exports. The kernel connector module keeps its canonical provider imports and public symbols unchanged, while both broker-first and kernel-first initialization are safe.
- `yuvin/kernel/connector_contract_registry.py` no longer declares or constructs Cloud IAM/Jira actions. The deterministic fake payment/travel contracts remain in the complete/default and explicit test profiles because retained canonical test/runtime assembly callers require them.
- Production still publishes the same three selected action contracts; incubation now contains the remaining 60 GitHub/Stripe contracts; removed providers are unknown rather than unpublished.
- Registry-boundary expectations were updated from 62 to 60 incubation actions and no longer treat Cloud IAM as a known unpublished provider.

### Verification evidence

- Focused cold-import and exact registry-surface regressions: **2 passed**.
- Selected provider, registry, authority, dispatch-grant, source-readback, real-provider, and webhook gate: **38 passed**.
- Service-container, connector-definition, and built-in catalog gate: **45 passed**.
- Frozen closure, connector inventory, and retained schema gate: **18 passed**.
- Fresh-process imports passed in kernel-first, broker-first, and `from yuvin.kernel.connectors import ...` orders; each returned GitHub and Stripe manifests.
- Registry inventory: declared/default **65** actions across `fake_payment`, `fake_travel`, `github`, `stripe`; incubation **60** actions across GitHub/Stripe; production **3** actions across GitHub/Stripe. Cloud IAM/Jira resolution is `connector.unknown` in all three profiles.
- The retained Stripe external-matrix caller constructed **46/46** unique Stripe action fixture contracts through the default registry.
- Frozen `retained_module_closure.v1.json --verify`: passed.
- Five changed Python files compiled successfully.
- Retained-product old-provider import scan: **0 matches**.
- Selected-tree unselected-provider token scan: **0 matches**.
- `git diff --check`: passed.

## Status

The corrective work is contained in the accompanying fix commit. No merge or push was performed.
