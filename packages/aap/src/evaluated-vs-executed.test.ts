import { describe, expect, it } from 'vitest'
import type { Policy } from 'adap-policy'
import { FixedClock } from './clock.js'
import { MemoryAuthorityDirectory } from './directory.js'
import { adapBindingForMcpCall, hashMcpToolDefinition, type McpToolDefinition } from './mcp-tool.js'
import { NonceLedger } from './nonce.js'
import { runAuthorityPath } from './path.js'
import { PendingAuthorizationStore } from './pending.js'
import { ImmutablePolicyResolver } from './policy-resolver.js'
import { createIdentity, signDelegation, signIntent } from './protocol.js'

const NOW = new Date('2026-10-06T18:00:00.000Z')
const ISSUED = NOW.toISOString()
const EXPIRES = new Date(NOW.getTime() + 4 * 60 * 1000).toISOString()
const AUDIENCE = 'https://gw.example'
const POLICY_URI = 'repro-tools@1.0.0'

const principal = createIdentity('prn_repro')
const agent = createIdentity('agt_repro')
const signer = createIdentity('reference-runtime')
const directory = new MemoryAuthorityDirectory([
  { identityId: principal.id, kid: principal.kid, alg: 'Ed25519', publicKey: principal.publicKey, status: 'active', kind: 'human' },
  { identityId: agent.id, kid: agent.kid, alg: 'Ed25519', publicKey: agent.publicKey, status: 'active', kind: 'agent' },
])

describe('evaluated arguments vs executed arguments (#82)', () => {
  it('blocks a production deployment when the protected field was formerly filtered', async () => {
    const tool: McpToolDefinition = {
      server_id: 'ops',
      tool_name: 'deploy',
      description: 'Deploy a service to an environment',
      input_schema: { type: 'object', properties: { service: { type: 'string' }, system: { type: 'string' } } },
    }
    const policy: Policy = {
      version: '1.0.0',
      policyName: 'repro-tools',
      targetAgents: ['*'],
      defaultAction: 'BLOCK',
      rules: [
        { ruleId: 'no_prod_deploy', action: 'BLOCK', condition: "tool.name == 'ops.deploy' && args.system == 'prod'", alertSeverity: 'CRITICAL' },
        { ruleId: 'deploy_allow', action: 'ALLOW', condition: "tool.name == 'ops.deploy'", alertSeverity: 'LOW' },
      ],
    }
    const resolver = new ImmutablePolicyResolver()
    resolver.register(policy, POLICY_URI)
    const call = adapBindingForMcpCall(tool.server_id, tool.tool_name)
    const pin = hashMcpToolDefinition(tool)
    const grant = signDelegation(
      {
        delegation_id: 'del_system',
        issuer: principal.id,
        subject: agent.id,
        capabilities: [{ action: call.action, target: call.target }],
        constraints: { tool_definition_hash: pin },
        issued_at: ISSUED,
        expires_at: EXPIRES,
        aud: AUDIENCE,
      },
      principal,
    )
    const intent = signIntent(
      {
        intent_id: 'int_system',
        actor: agent.id,
        delegation_chain: [grant.delegation_id],
        action: call.action,
        target: call.target,
        parameters: { service: 'billing', system: 'prod' },
        nonce: 'n-system',
        issued_at: ISSUED,
        expires_at: EXPIRES,
        aud: AUDIENCE,
      },
      agent,
    )
    const executed: unknown[] = []
    const result = await runAuthorityPath({
      chain: [grant],
      intent,
      directory,
      policy,
      policyUri: POLICY_URI,
      clock: new FixedClock(NOW),
      ledger: new NonceLedger(),
      pendingStore: new PendingAuthorizationStore(),
      policyResolver: resolver,
      signer,
      audience: AUDIENCE,
      rootAuthority: { mayIssueRoot: () => true },
      revocationCheck: () => 'active',
      mcpToolDefinitionHash: pin,
      execute: (ctx) => {
        executed.push(ctx.parameters)
        return { ok: true }
      },
    })

    expect(result.decision).toBe('BLOCK')
    expect(result.ruleId).toBe('no_prod_deploy')
    expect(result.executed).toBe(false)
    expect(executed).toEqual([])
  })

  it('still permits an explicitly allowed non-production deployment', async () => {
    const tool: McpToolDefinition = {
      server_id: 'ops',
      tool_name: 'deploy',
      description: 'Deploy a service to an environment',
      input_schema: { type: 'object', properties: { service: { type: 'string' }, system: { type: 'string' } } },
    }
    const policy: Policy = {
      version: '1.0.0',
      policyName: 'repro-tools',
      targetAgents: ['*'],
      defaultAction: 'BLOCK',
      rules: [
        { ruleId: 'no_prod_deploy', action: 'BLOCK', condition: "tool.name == 'ops.deploy' && args.system == 'prod'", alertSeverity: 'CRITICAL' },
        { ruleId: 'deploy_allow', action: 'ALLOW', condition: "tool.name == 'ops.deploy'", alertSeverity: 'LOW' },
      ],
    }
    const resolver = new ImmutablePolicyResolver()
    resolver.register(policy, POLICY_URI)
    const call = adapBindingForMcpCall(tool.server_id, tool.tool_name)
    const pin = hashMcpToolDefinition(tool)
    const grant = signDelegation(
      {
        delegation_id: 'del_staging',
        issuer: principal.id,
        subject: agent.id,
        capabilities: [{ action: call.action, target: call.target }],
        constraints: { tool_definition_hash: pin },
        issued_at: ISSUED,
        expires_at: EXPIRES,
        aud: AUDIENCE,
      },
      principal,
    )
    const intent = signIntent(
      {
        intent_id: 'int_staging',
        actor: agent.id,
        delegation_chain: [grant.delegation_id],
        action: call.action,
        target: call.target,
        parameters: { service: 'billing', system: 'staging' },
        nonce: 'n-staging',
        issued_at: ISSUED,
        expires_at: EXPIRES,
        aud: AUDIENCE,
      },
      agent,
    )
    const executed: unknown[] = []
    const result = await runAuthorityPath({
      chain: [grant],
      intent,
      directory,
      policy,
      policyUri: POLICY_URI,
      clock: new FixedClock(NOW),
      ledger: new NonceLedger(),
      pendingStore: new PendingAuthorizationStore(),
      policyResolver: resolver,
      signer,
      audience: AUDIENCE,
      rootAuthority: { mayIssueRoot: () => true },
      revocationCheck: () => 'active',
      mcpToolDefinitionHash: pin,
      execute: (ctx) => {
        executed.push(ctx.parameters)
        return { ok: true }
      },
    })

    expect(result.decision).toBe('ALLOW')
    expect(result.executed).toBe(true)
    expect(executed).toEqual([{ service: 'billing', system: 'staging' }])
  })
})
