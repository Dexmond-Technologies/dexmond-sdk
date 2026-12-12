/**
 * @dexmond/sdk/middleware — Zero-dependency AI & Web Security Middleware
 * Works with Express, Next.js App Router, Vercel AI SDK (wrapLanguageModel), and OpenAI/Anthropic chat messages.
 */

export class DexmondGuardError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'DexmondGuardError';
    this.statusCode = 400;
    this.details = details;
  }
}

function extractResponseData(resp) {
  if (!resp || typeof resp !== 'object') return {};
  return resp.data && typeof resp.data === 'object' ? resp.data : resp;
}

async function runGuardText(client, text, opts = {}) {
  const mode = opts.mode || 'block'; // 'block' | 'redact' | 'audit'
  const riskThreshold = typeof opts.riskThreshold === 'number' ? opts.riskThreshold : 60;
  const checkPrompt = opts.checkPrompt !== false;
  const checkDlp = opts.checkDlp !== false;
  const includePii = opts.redactPii !== false;

  const result = {
    allowed: true,
    text: String(text ?? ''),
    promptRiskScore: 0,
    promptVerdict: 'clean',
    dlpFindings: [],
    blockedReason: null,
  };

  if (!result.text.trim()) return result;

  if (checkPrompt) {
    const pg = extractResponseData(await client.shield.promptGuard(result.text));
    result.promptRiskScore = Number(pg.risk_score || 0);
    result.promptVerdict = pg.verdict || (result.promptRiskScore >= riskThreshold ? 'block' : 'allow');
    if (result.promptRiskScore >= riskThreshold) {
      result.blockedReason = `Prompt injection detected (risk_score=${result.promptRiskScore}, verdict=${result.promptVerdict})`;
      if (mode === 'block') {
        result.allowed = false;
        return result;
      }
    }
  }

  if (checkDlp) {
    const dlp = extractResponseData(await client.shield.dlpScan(result.text, { include_pii: includePii }));
    result.dlpFindings = Array.isArray(dlp.findings) ? dlp.findings : [];
    const hasCriticalSecret = result.dlpFindings.some((f) => f && (f.severity === 'critical' || f.severity === 'high'));
    if (typeof dlp.redacted_text === 'string' && result.dlpFindings.length > 0 && (mode === 'redact' || opts.redactPii !== false)) {
      result.text = dlp.redacted_text;
    }
    if (hasCriticalSecret && mode === 'block' && opts.blockOnSecrets !== false) {
      result.allowed = false;
      result.blockedReason = result.blockedReason || `Sensitive credentials detected (${result.dlpFindings.length} finding(s))`;
    }
  }

  return result;
}

/**
 * Drop-in OpenAI / Anthropic / LiteLLM chat messages pre-flight guard.
 */
export async function guardOpenAIMessages(client, messages, options = {}) {
  const mode = options.mode || 'block';
  const roles = new Set(options.roles || ['user', 'tool']);
  const guarded = [];
  let maxRiskScore = 0;
  const findings = [];

  for (const msg of Array.isArray(messages) ? messages : []) {
    if (!msg || !roles.has(msg.role) || typeof msg.content !== 'string') {
      guarded.push(msg);
      continue;
    }
    const r = await runGuardText(client, msg.content, options);
    maxRiskScore = Math.max(maxRiskScore, r.promptRiskScore);
    if (r.dlpFindings.length) findings.push(...r.dlpFindings);
    if (!r.allowed && mode === 'block') {
      throw new DexmondGuardError(r.blockedReason || 'Blocked by Dexmond Guard', {
        riskScore: r.promptRiskScore,
        verdict: r.promptVerdict,
        findings: r.dlpFindings,
      });
    }
    guarded.push({ ...msg, content: r.text });
  }

  return { allowed: true, messages: guarded, riskScore: maxRiskScore, findings };
}

/**
 * Drop-in Express / Connect middleware for /api/chat, /api/completions, or form endpoints.
 */
export function createExpressGuard(client, options = {}) {
  const mode = options.mode || 'block';
  const extractText =
    typeof options.extractText === 'function'
      ? options.extractText
      : (req) => {
          const b = req?.body;
          if (typeof b === 'string') return b;
          if (b && typeof b.prompt === 'string') return b.prompt;
          if (b && typeof b.message === 'string') return b.message;
          if (b && typeof b.text === 'string') return b.text;
          if (b && Array.isArray(b.messages)) {
            return b.messages
              .filter((m) => m && (m.role === 'user' || m.role === 'tool') && typeof m.content === 'string')
              .map((m) => m.content)
              .join('\n');
          }
          return '';
        };

  return async function dexmondExpressGuard(req, res, next) {
    try {
      const text = extractText(req);
      const report = await runGuardText(client, text, options);
      req.dexmondGuard = report;

      if (!report.allowed && mode === 'block') {
        return res.status(400).json({
          ok: false,
          error: report.blockedReason || 'Request blocked by Dexmond Security Guard',
          risk_score: report.promptRiskScore,
          dlp_findings: report.dlpFindings.length,
        });
      }

      if (mode === 'redact' && req.body && typeof req.body === 'object') {
        if (typeof req.body.prompt === 'string') req.body.prompt = report.text;
        else if (typeof req.body.message === 'string') req.body.message = report.text;
        else if (typeof req.body.text === 'string') req.body.text = report.text;
      }

      return next();
    } catch (err) {
      if (options.failOpen) return next();
      return next(err);
    }
  };
}

/**
 * Next.js App Router / Web Fetch Request handler wrapper.
 */
export function wrapNextHandler(client, handler, options = {}) {
  const mode = options.mode || 'block';
  return async function dexmondNextHandler(request, context) {
    const cloned = request.clone();
    let rawBody = '';
    try {
      rawBody = await cloned.text();
    } catch (_) {
      rawBody = '';
    }
    let textToScan = rawBody;
    try {
      const parsed = JSON.parse(rawBody);
      if (parsed && typeof parsed === 'object') {
        if (typeof parsed.prompt === 'string') textToScan = parsed.prompt;
        else if (typeof parsed.message === 'string') textToScan = parsed.message;
        else if (Array.isArray(parsed.messages)) {
          textToScan = parsed.messages
            .filter((m) => m && typeof m.content === 'string')
            .map((m) => m.content)
            .join('\n');
        }
      }
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
      textToScan = rawBody;
    }

    const report = await runGuardText(client, textToScan, options);
    if (!report.allowed && mode === 'block') {
      return new Response(
        JSON.stringify({
          ok: false,
          error: report.blockedReason || 'Request blocked by Dexmond Guard',
          risk_score: report.promptRiskScore,
          dlp_findings: report.dlpFindings.length,
        }),
        { status: 400, headers: { 'content-type': 'application/json' } }
      );
    }

    return handler(request, { ...(context || {}), dexmondGuard: report });
  };
}

/**
 * Vercel AI SDK `wrapLanguageModel` compatible middleware (transformParams + wrapGenerate).
 */
export function createVercelAiMiddleware(client, options = {}) {
  return {
    middlewareVersion: 'v1',
    async transformParams({ params }) {
      if (!params || !Array.isArray(params.prompt)) return params;
      const nextPrompt = [];
      for (const item of params.prompt) {
        if (!item || item.role !== 'user') {
          nextPrompt.push(item);
          continue;
        }
        if (typeof item.content === 'string') {
          const r = await runGuardText(client, item.content, options);
          if (!r.allowed && (options.mode || 'block') === 'block') {
            throw new DexmondGuardError(r.blockedReason || 'Blocked by Dexmond Vercel AI Guard', r);
          }
          nextPrompt.push({ ...item, content: r.text });
        } else if (Array.isArray(item.content)) {
          const nextParts = [];
          for (const part of item.content) {
            if (part && part.type === 'text' && typeof part.text === 'string') {
              const r = await runGuardText(client, part.text, options);
              if (!r.allowed && (options.mode || 'block') === 'block') {
                throw new DexmondGuardError(r.blockedReason || 'Blocked by Dexmond Vercel AI Guard', r);
              }
              nextParts.push({ ...part, text: r.text });
            } else {
              nextParts.push(part);
            }
          }
          nextPrompt.push({ ...item, content: nextParts });
        } else {
          nextPrompt.push(item);
        }
      }
      return { ...params, prompt: nextPrompt };
    },
    async wrapGenerate({ doGenerate }) {
      const result = await doGenerate();
      if (options.redactOutput !== false && result && typeof result.text === 'string' && result.text.trim()) {
        const dlp = extractResponseData(await client.shield.dlpScan(result.text, { include_pii: options.redactPii !== false }));
        if (typeof dlp.redacted_text === 'string' && (dlp.finding_count || 0) > 0) {
          return { ...result, text: dlp.redacted_text };
        }
      }
      return result;
    },
  };
}
