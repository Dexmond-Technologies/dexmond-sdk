/**
 * @dexmond/sdk/adapters — Model-Agnostic LLM Tool-Calling Adapters
 * Connect Anthropic Claude, Google Gemini, OpenAI, or local OpenAI-compatible LLMs
 * directly to Dexmond's specialized operational modules discovered from /api/v1/modules.php.
 */

const OPERATION_SCHEMAS = {
  'sentinel.policy_compile': {
    type: 'object',
    required: ['rules'],
    properties: {
      default_inbound: { type: 'string', description: 'Default inbound policy: deny or allow' },
      rules: {
        type: 'array',
        description: 'Firewall rules with action, protocol, port, source_cidr, comment',
        items: { type: 'object' },
      },
    },
  },
  'prolab.apk_inspect': {
    type: 'object',
    required: ['apk_base64'],
    properties: {
      apk_base64: { type: 'string', description: 'Base64-encoded APK bytes' },
      filename: { type: 'string', description: 'APK filename' },
    },
  },
  'shield.prompt_guard': {
    type: 'object',
    required: ['text'],
    properties: {
      text: { type: 'string', description: 'Prompt or untrusted text to inspect for OWASP LLM01 injection' },
    },
  },
  'shield.dlp_scan': {
    type: 'object',
    required: ['text'],
    properties: {
      text: { type: 'string', description: 'Text to scan and redact for secrets and PII' },
      include_pii: { type: 'boolean', description: 'Include GDPR PII detectors (IBAN, email, cards)' },
    },
  },
  'shield.domain_audit': {
    type: 'object',
    required: ['domain'],
    properties: { domain: { type: 'string', description: 'Public domain name to audit' } },
  },
  'sqlalpha.audit': {
    type: 'object',
    required: ['sql'],
    properties: { sql: { type: 'string', description: 'SQL migration or query to audit for SQLi and RLS' } },
  },
  'law.gdpr_screen': {
    type: 'object',
    required: ['text'],
    properties: { text: { type: 'string', description: 'Privacy policy, DPA, or AI spec to screen' } },
  },
  'ai.security_review': {
    type: 'object',
    required: ['code'],
    properties: {
      code: { type: 'string', description: 'Source code snippet to audit against 17 CWE/OWASP rules' },
      language: { type: 'string', description: 'Language hint (javascript, python, php, auto)' },
    },
  },
  'mie.hash_reputation': {
    type: 'object',
    required: ['hash'],
    properties: { hash: { type: 'string', description: 'MD5, SHA-1, or SHA-256 hex digest' } },
  },
  'mie.scan_static': {
    type: 'object',
    required: ['text'],
    properties: { text: { type: 'string', description: 'Script or payload text for static YARA/malware scan' } },
  },
};

function flattenOperations(modulesOrResponse, options = {}) {
  const modules = Array.isArray(modulesOrResponse)
    ? modulesOrResponse
    : Array.isArray(modulesOrResponse?.modules)
      ? modulesOrResponse.modules
      : [];
  const onlyReadOnly = Boolean(options.readOnlyOnly);
  const allowedModules = Array.isArray(options.modules) ? new Set(options.modules) : null;
  const ops = [];

  for (const mod of modules) {
    if (allowedModules && !allowedModules.has(mod.module_id)) continue;
    for (const op of mod.operations || []) {
      if (onlyReadOnly && op.access_class !== 'read_only') continue;
      if (op.operation && String(op.operation).includes('.')) {
        const [service, operation] = String(op.operation).split('.');
        if (!service || !operation) continue;
        const toolName = `dexmond__${service}__${operation}`;
        const schema = OPERATION_SCHEMAS[op.operation] || {
          type: 'object',
          properties: { input: { type: 'object', description: `Parameters for ${op.operation}` } },
        };
        const tag = `[${op.access_class || 'read_only'} | ${op.credit_cost ?? '?'} cr]`;
        ops.push({
          toolName,
          service,
          operation,
          accessClass: op.access_class || 'read_only',
          requiresConfirmation: Boolean(op.requires_explicit_confirmation),
          description: `${tag} ${op.summary || op.operation}`,
          schema,
        });
      } else if (op.service_id && op.slug) {
        // Unified API v1.4 `/v1/modules` operation entry
        const toolName = op.tool_name || `dexmond_${String(op.slug).replace(/-/g, '_')}`;
        const aliasKey = Array.isArray(op.aliases) ? op.aliases.find((a) => OPERATION_SCHEMAS[a]) : null;
        const schema = (aliasKey && OPERATION_SCHEMAS[aliasKey]) || {
          type: 'object',
          properties: {},
          additionalProperties: true,
        };
        const tag = `[${op.service_id} | ${op.access_class || 'read_only'} | ${op.credits ?? '?'} cr]`;
        ops.push({
          toolName,
          service: op.service_id,
          operation: op.slug,
          accessClass: op.access_class || 'read_only',
          requiresConfirmation: Boolean(op.requires_confirmation),
          description: `${tag} ${op.name || op.slug}`,
          schema,
        });
      }
    }
  }
  return ops;
}

/** Convert Dexmond /api/v1/modules.php registry into Anthropic Claude `tools` array. */
export function toAnthropicTools(modulesOrResponse, options = {}) {
  return flattenOperations(modulesOrResponse, options).map((op) => ({
    name: op.toolName,
    description: op.description,
    input_schema: op.schema,
  }));
}

/** Convert Dexmond /api/v1/modules.php registry into Google Gemini `tools` (`functionDeclarations`). */
export function toGeminiFunctionDeclarations(modulesOrResponse, options = {}) {
  return [
    {
      functionDeclarations: flattenOperations(modulesOrResponse, options).map((op) => ({
        name: op.toolName,
        description: op.description,
        parameters: op.schema,
      })),
    },
  ];
}

/** Convert Dexmond /api/v1/modules.php registry into OpenAI / Local-LLM `tools` array. */
export function toOpenAITools(modulesOrResponse, options = {}) {
  return flattenOperations(modulesOrResponse, options).map((op) => ({
    type: 'function',
    function: {
      name: op.toolName,
      description: op.description,
      parameters: op.schema,
    },
  }));
}

export function parseDexmondToolName(toolName) {
  const m = String(toolName || '').match(/^dexmond__([a-z0-9_]+)__([a-z0-9_]+)$/i);
  if (!m) throw new Error(`Invalid Dexmond tool name: ${toolName}`);
  return { service: m[1].toLowerCase(), operation: m[2].toLowerCase() };
}

/**
 * Execute a model-generated Dexmond tool call with optional strict confirmation guard
 * for state_mutating / authorized_target_required / async_isolated_sandbox operations.
 */
export async function executeLlmToolCall(client, toolName, args = {}, options = {}) {
  const { service, operation } = parseDexmondToolName(toolName);
  const full = `${service}.${operation}`;
  const sensitiveOps = new Set(['r3d.authorized_assessment', 'sandbox.exec', 'orchestrator.run_workflow']);
  if (sensitiveOps.has(full) && options.requireConfirmation !== false && !options.confirmAction) {
    throw new Error(
      `Operation '${full}' requires explicit customer authorization (pass { confirmAction: true }).`
    );
  }
  const payload = args && typeof args === 'object' ? { ...args } : {};
  if (options.confirmAction) payload.confirm_action = true;
  if (options.requireConfirmation !== false && sensitiveOps.has(full)) {
    payload.require_confirmation = true;
  }
  return client.call(service, operation, payload);
}

/** Execute an Anthropic Claude `tool_use` block and return a Claude `tool_result` block. */
export async function handleAnthropicToolUse(client, toolUseBlock, options = {}) {
  const result = await executeLlmToolCall(client, toolUseBlock.name, toolUseBlock.input || {}, options);
  return {
    type: 'tool_result',
    tool_use_id: toolUseBlock.id,
    content: JSON.stringify(result),
  };
}

/** Execute a Google Gemini `functionCall` and return a Gemini `functionResponse` part. */
export async function handleGeminiFunctionCall(client, functionCall, options = {}) {
  const result = await executeLlmToolCall(client, functionCall.name, functionCall.args || {}, options);
  return {
    functionResponse: {
      name: functionCall.name,
      response: result,
    },
  };
}

/** Execute an OpenAI / Local-LLM `tool_call` and return a `role: "tool"` message. */
export async function handleOpenAIToolCall(client, toolCall, options = {}) {
  const rawArgs = toolCall?.function?.arguments;
  const parsedArgs = typeof rawArgs === 'string' ? JSON.parse(rawArgs || '{}') : (rawArgs || {});
  const result = await executeLlmToolCall(client, toolCall?.function?.name, parsedArgs, options);
  return {
    role: 'tool',
    tool_call_id: toolCall.id,
    content: JSON.stringify(result),
  };
}
