# Security audit: policy arguments must match executed arguments

**Tracking issue:** [#82](https://github.com/Hardalion/agent-delegated-authority/issues/82)  
**Affected component:** `packages/policy-engine/src/evaluator.ts`, consumed by `packages/aap/src/path.ts`  
**Assessment:** High severity authorization-integrity defect  
**Status:** Remediation implemented. Automated CI passed on implementation commit `dc2cc3563ee4692f4001979451cdc329d506acf5` (ADAP CI run #12); the report-only follow-up records that result.

## Executive finding

The policy evaluator previously removed a fixed set of argument names before evaluating every policy condition:

`prompt`, `sourceText`, `jailbreak`, `instruction`, `system`, `systemPrompt`, `messages`, `chat`, `userMessage`, and `inputText`.

The authority path later dispatched the original, verified `intent.parameters` to the executor. This created two different views of one signed intent:

- **Policy view:** parameters after `omitFreeformArgs`.
- **Execution view:** the original parameters, including the filtered fields.

A condition referencing a filtered field resolved to a missing path. Equality against a missing path returns false. If a later, broader rule matched the tool name and returned `ALLOW`, the call could reach the executor despite a matching protective `BLOCK` rule.

## Reproduction and impact

Example policy:

```yaml
defaultAction: BLOCK
rules:
  - ruleId: no_prod_deploy
    action: BLOCK
    condition: "tool.name == 'ops.deploy' && args.system == 'prod'"
    alertSeverity: CRITICAL
  - ruleId: deploy_allow
    action: ALLOW
    condition: "tool.name == 'ops.deploy'"
    alertSeverity: LOW
```

Intent parameters:

```json
{ "service": "billing", "system": "prod" }
```

Expected: `BLOCK`, rule `no_prod_deploy`, executor not called.  
Before remediation: the policy did not see `args.system`; the broad `deploy_allow` rule could win and the executor received the production parameter.

This is an authorization-integrity failure, not merely a logging discrepancy: the policy decision was made over a reduced object while the side-effect boundary received a broader object.

## Root cause

`buildEvaluationContext()` called `omitFreeformArgs()` and assigned the filtered object to both `context.args` and `context.tool.args`. The execution path did not apply the same transformation. The denylist therefore silently changed the semantics of legitimate tool schemas that use common field names such as `system`, `prompt`, or `messages`.

The evaluator is a deterministic expression parser; it does not execute argument strings as code or pass them to a language model. Keeping those values available for exact comparisons does not make them executable instructions to the evaluator.

## Remediation implemented

1. Removed the freeform-argument denylist from the evaluation-context construction.
2. Passed the complete verified argument snapshot to both `args.*` and `tool.args.*`.
3. Preserved existing path-resolution safeguards: own-property traversal and rejection of dangerous property names remain in place.

4. Kept `omitFreeformArgs` for compatibility, but moved its use to `ALLOW` rule evaluation only. `BLOCK` and `REQUIRE_HUMAN` rules receive the full verified parameters.
5. Added policy-engine regression coverage for all ten formerly filtered keys and the `tool.args.system` alias; existing tests continue to prove that freeform text cannot independently satisfy an `ALLOW` condition.
6. Added an authority-path integration regression: `system: prod` must be blocked before executor invocation; `system: staging` remains allowed by the explicit tool rule.
7. Updated the threat model and removed the now-resolved issue from the residual-risk inventory.

The change does not add implicit authorization. Operators must still write explicit rules for sensitive parameters and use `defaultAction: BLOCK` for closed-world policies.

## Validation plan

Required commands in the repository's Node 22 / pnpm environment:

```bash
pnpm install --frozen-lockfile
pnpm --filter adap-policy test
pnpm --filter adap-core test
pnpm typecheck
pnpm build
pnpm test
pnpm test:security
pnpm smoke
```

The new tests are designed to prove:

- Each formerly filtered argument can trigger an explicit `BLOCK` or `REQUIRE_HUMAN`.
- The same fields are visible through `args.*` and `tool.args.*` to restrictive rules.
- Freeform arguments cannot independently satisfy an `ALLOW` rule.
- The production deployment case never invokes the executor.
- A permitted staging deployment still invokes the executor once with the exact parameters.

**Validation integrity:** the GitHub repository-editing interface used to prepare this branch does not execute the repository's Node test suite locally. Do not treat test source addition as a passing test result. The implementation commit passed the PR's GitHub Actions validation (typecheck, unit/integration, security adversarial, build, smoke, authority demo, published proof, attack suite, canonical JSON, dependency audit, PostgreSQL integration, and secret scan).

## Residual risks and boundaries

- A policy only protects fields it explicitly constrains. This fix does not synthesize a universal argument schema or whitelist.
- An explicit `defaultAction: ALLOW` remains an operator-selected default and can allow unmatched calls.
- Prompt injection that changes an agent's choice while remaining inside its grant is a separate documented limitation tracked by [#48](https://github.com/Hardalion/agent-delegated-authority/issues/48). This change does not claim to solve intent provenance.
- Large attacker-controlled strings/arrays can still impose evaluation cost. Input size and request limits remain deployment/API responsibilities.
- This change aligns policy visibility with the verified intent; it does not protect against a compromised executor, host, or credential path that bypasses ADAP.

## Review checklist

- [ ] CI passes on the PR head: build, typecheck, complete test suite, security tests, smoke test.
- [ ] Review confirms the freeform denylist is applied only to `ALLOW` rules, never to `BLOCK` or `REQUIRE_HUMAN` rules.
- [ ] Review confirms policy authors understand that freeform values are now addressable by exact field path.
- [ ] Confirm the deployment uses `defaultAction: BLOCK` for consequential policies.
- [ ] Merge only after the PR is mergeable and required checks are green.
