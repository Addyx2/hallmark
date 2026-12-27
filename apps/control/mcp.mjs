// MCP over Streamable HTTP, without sessions. Speaks 2026-07-28 and the older
// `initialize` versions. Only what a tools server needs.

export const CURRENT = '2026-07-28';
const OLDER = ['2025-11-25', '2025-06-18', '2025-03-26'];
const VERSION_KEY = 'io.modelcontextprotocol/protocolVersion';
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

const plain = (v) => {
  const m = /^=\?base64\?([A-Za-z0-9+/]*={0,2})\?=$/.exec(v ?? '');
  return m ? Buffer.from(m[1], 'base64').toString('utf8') : v;
};

/**
 * `tools(caller)` lists tool definitions; `callTool(caller, name, args)` returns
 * an object, or throws an error with `expected: true` for a normal refusal.
 */
export function createMcp({ serverInfo, instructions, tools, callTool }) {
  return async function handle(headers, message, caller) {
    const id = message.id;
    const reply = (result) => ({ status: 200, body: { jsonrpc: '2.0', id, result } });
    const fail = (status, code, text, data) => ({ status, body: { jsonrpc: '2.0', ...(id === undefined ? {} : { id }), error: { code, message: text, ...(data ? { data } : {}) } } });

    if (message.jsonrpc !== '2.0' || typeof message.method !== 'string'
        || !(id === undefined || typeof id === 'string' || Number.isSafeInteger(id))
        || !(message.params === undefined || isObject(message.params))) return fail(400, -32600, 'Invalid Request');
    const { method, params = {} } = message;
    const header = headers['mcp-protocol-version'];
    const inBody = params._meta?.[VERSION_KEY];
    const asked = inBody ?? header;
    const modern = method !== 'initialize' && asked !== undefined && !OLDER.includes(asked);

    if (modern) {
      if (header !== inBody) return fail(400, -32020, 'Header mismatch: MCP-Protocol-Version does not match the request body');
      if (asked !== CURRENT) return fail(400, -32022, 'Unsupported protocol version', { supported: [CURRENT, ...OLDER], requested: asked });
      if (headers['mcp-method'] !== method) return fail(400, -32020, 'Header mismatch: Mcp-Method does not match the request body');
      if (method === 'tools/call' && (headers['mcp-name'] === undefined || plain(headers['mcp-name']) !== params.name)) return fail(400, -32020, 'Header mismatch: Mcp-Name does not match the request body');
    }
    if (id === undefined) return { status: 202 };
    const done = (result) => reply(modern ? { resultType: 'complete', ...result } : result);

    if (method === 'server/discover') {
      return done({
        supportedVersions: [CURRENT, ...OLDER], capabilities: { tools: {} }, instructions, ttlMs: 300000, cacheScope: 'private',
        _meta: { 'io.modelcontextprotocol/serverInfo': serverInfo },
      });
    }
    if (method === 'initialize') {
      return reply({ protocolVersion: OLDER.includes(params.protocolVersion) ? params.protocolVersion : OLDER[0], capabilities: { tools: {} }, serverInfo, instructions });
    }
    if (method === 'ping' && !modern) return reply({});
    if (method === 'tools/list') return done({ tools: tools(caller), ...(modern ? { ttlMs: 60000, cacheScope: 'private' } : {}) });
    if (method === 'tools/call') {
      if (!tools(caller).some((t) => t.name === params.name)) return fail(modern ? 400 : 200, -32602, `Unknown tool: ${String(params.name).slice(0, 100)}`);
      if (params.arguments !== undefined && !isObject(params.arguments)) return fail(modern ? 400 : 200, -32602, 'arguments must be an object');
      const content = (text, isError) => done({ content: [{ type: 'text', text }], isError });
      try {
        const out = await callTool(caller, params.name, params.arguments ?? {});
        const result = content(JSON.stringify(out), false);
        result.body.result.structuredContent = out;
        return result;
      } catch (e) {
        if (!e.expected) throw e;
        return content(e.message, true);
      }
    }
    return fail(modern ? 404 : 200, -32601, 'Method not found');
  };
}
