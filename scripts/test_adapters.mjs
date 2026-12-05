#!/usr/bin/env node
import assert from 'node:assert/strict';
import { DexmondClient } from '../packages/sdk/index.mjs';
import {
  toAnthropicTools,
  toGeminiFunctionDeclarations,
  toOpenAITools,
  handleAnthropicToolUse,
  handleGeminiFunctionCall,
  handleOpenAIToolCall,
} from '../packages/sdk/adapters.mjs';

// 1. Live Module Discovery against https://dexmond.com/api/v1/modules.php (zero API key required)
const liveClient = new DexmondClient({ apiKey: '' });
const registry = await liveClient.modules.list();
assert.equal(registry.ok, true);
assert.equal(registry.model_agnostic, true);
assert.ok(registry.module_count >= 10, `Expected >=10 modules, got ${registry.module_count}`);

const sentinelMod = await liveClient.modules.get('sentinel');
assert.equal(sentinelMod?.module_id, 'sentinel');

// 2. Model-agnostic schema generation for Claude, Gemini, and OpenAI
const claudeTools = toAnthropicTools(registry);
const geminiTools = toGeminiFunctionDeclarations(registry);
const openaiTools = toOpenAITools(registry);
assert.ok(claudeTools.some((t) => t.name === 'dexmond__sentinel__policy_compile' && t.input_schema?.type === 'object'));
assert.ok(geminiTools[0].functionDeclarations.some((t) => t.name === 'dexmond__prolab__apk_inspect'));
assert.ok(openaiTools.some((t) => t.type === 'function' && t.function.name === 'dexmond__shield__prompt_guard'));

// 3. Read-only filtering excludes mutating/authorized ops
const roOnly = toAnthropicTools(registry, { readOnlyOnly: true });
assert.ok(!roOnly.some((t) => t.name === 'dexmond__r3d__authorized_assessment'));
assert.ok(!roOnly.some((t) => t.name === 'dexmond__orchestrator__run_workflow'));

// 4. Dispatchers for Claude, Gemini, OpenAI + confirmation gate enforcement
const calls = [];
const mockClient = {
  async call(service, operation, input) {
    calls.push({ service, operation, input });
    return { ok: true, service, operation, echoed: input };
  },
};

const cRes = await handleAnthropicToolUse(mockClient, {
  id: 'toolu_1',
  name: 'dexmond__sentinel__policy_compile',
  input: { default_inbound: 'deny', rules: [] },
});
assert.equal(cRes.type, 'tool_result');
assert.equal(cRes.tool_use_id, 'toolu_1');
assert.equal(JSON.parse(cRes.content).service, 'sentinel');

const gRes = await handleGeminiFunctionCall(mockClient, {
  name: 'dexmond__prolab__apk_inspect',
  args: { apk_base64: 'UEs=', filename: 'test.apk' },
});
assert.equal(gRes.functionResponse.name, 'dexmond__prolab__apk_inspect');
assert.equal(gRes.functionResponse.response.service, 'prolab');

const oRes = await handleOpenAIToolCall(mockClient, {
  id: 'call_1',
  function: { name: 'dexmond__shield__prompt_guard', arguments: JSON.stringify({ text: 'hello' }) },
});
assert.equal(oRes.role, 'tool');
assert.equal(oRes.tool_call_id, 'call_1');

// 5. Mutating / authorized operations MUST fail closed unless confirmAction: true
await assert.rejects(
  () => handleAnthropicToolUse(mockClient, { id: 'toolu_2', name: 'dexmond__r3d__authorized_assessment', input: { domain: 'example.com' } }),
  /requires explicit customer authorization/
);
const confirmed = await handleAnthropicToolUse(
  mockClient,
  { id: 'toolu_3', name: 'dexmond__r3d__authorized_assessment', input: { domain: 'example.com' } },
  { confirmAction: true }
);
assert.equal(JSON.parse(confirmed.content).echoed.confirm_action, true);

console.log(`JS LLM ADAPTERS PASS: live /api/v1/modules.php (${registry.module_count} modules) -> Claude (${claudeTools.length}), Gemini (${geminiTools[0].functionDeclarations.length}), OpenAI (${openaiTools.length}) + confirmation guard verified`);
