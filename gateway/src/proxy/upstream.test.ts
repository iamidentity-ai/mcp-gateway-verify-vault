/**
 * Tests for proxy/upstream.ts — MCP proxy to the upstream naive MCP.
 *
 * NO live upstream is ever contacted: deps.clientFactory is the injection
 * seam that lets the test observe (a) the URL + headers the transport would
 * be built with, and (b) the tool name/arguments passed to callTool, and
 * (c) that whatever callTool resolves to is propagated back verbatim,
 * without constructing a real @modelcontextprotocol/sdk Client/transport.
 *
 * Coverage:
 *   - clientFactory is invoked with the resolved URL + headers carrying the
 *     OBO as `Authorization: Bearer <obo>` and `X-DB-Username`/`X-DB-Password`
 *   - callTool is invoked with { name, arguments }
 *   - the client is connected with the transport before callTool
 *   - the client is closed after the call (success and failure)
 *   - the resolved callTool() result is returned verbatim
 *   - the default URL is http://127.0.0.1:3015/mcp; UPSTREAM_MCP_URL
 *     env override and deps.url override both work
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { callUpstreamTool, resolveUpstreamAuth, buildUpstreamHeaders } from './upstream.js';

function makeBundle(result: unknown) {
  const connect = vi.fn().mockResolvedValue(undefined);
  const callTool = vi.fn().mockResolvedValue(result);
  const close = vi.fn().mockResolvedValue(undefined);
  return { connect, callTool, close };
}

afterEach(() => {
  delete process.env.UPSTREAM_MCP_URL;
  vi.restoreAllMocks();
});

describe('callUpstreamTool', () => {
  it('builds the client via clientFactory with the OBO bearer + X-DB-Username/X-DB-Password headers, calls the tool, propagates the result', async () => {
    const toolResult = { content: [{ type: 'text', text: '{"ok":true}' }] };
    const { connect, callTool, close } = makeBundle(toolResult);
    const clientFactory = vi.fn().mockReturnValue({
      client: { connect, callTool, close },
      transport: { fake: 'transport' },
    });

    const result = await callUpstreamTool(
      {
        name: 'get_record',
        arguments: { recordId: 'REC-1001' },
        obo: 'obo-jwt-abc',
        dbUser: 'v-records-xyz',
        dbPass: 'p4ss',
      },
      { clientFactory },
    );

    expect(result).toBe(toolResult);

    expect(clientFactory).toHaveBeenCalledTimes(1);
    const [url, headers] = clientFactory.mock.calls[0] as [string, Record<string, string>];
    expect(url).toBe('http://127.0.0.1:3015/mcp');
    expect(headers['Authorization']).toBe('Bearer obo-jwt-abc');
    expect(headers['X-DB-Username']).toBe('v-records-xyz');
    expect(headers['X-DB-Password']).toBe('p4ss');

    expect(connect).toHaveBeenCalledTimes(1);
    expect(connect).toHaveBeenCalledWith({ fake: 'transport' });

    expect(callTool).toHaveBeenCalledTimes(1);
    expect(callTool).toHaveBeenCalledWith({
      name: 'get_record',
      arguments: { recordId: 'REC-1001' },
    });

    expect(close).toHaveBeenCalledTimes(1);
  });

  it('closes the client even when callTool throws, and rethrows', async () => {
    const connect = vi.fn().mockResolvedValue(undefined);
    const callTool = vi.fn().mockRejectedValue(new Error('upstream boom'));
    const close = vi.fn().mockResolvedValue(undefined);
    const clientFactory = vi.fn().mockReturnValue({
      client: { connect, callTool, close },
      transport: {},
    });

    await expect(
      callUpstreamTool(
        {
          name: 'delete_record',
          arguments: { recordId: 'REC-1007' },
          obo: 'obo-jwt',
          dbUser: 'u',
          dbPass: 'p',
        },
        { clientFactory },
      ),
    ).rejects.toThrow('upstream boom');

    expect(close).toHaveBeenCalledTimes(1);
  });

  it('uses deps.url override in preference to the default / env', async () => {
    const { connect, callTool, close } = makeBundle({ ok: true });
    const clientFactory = vi.fn().mockReturnValue({ client: { connect, callTool, close }, transport: {} });

    await callUpstreamTool(
      { name: 't', arguments: {}, obo: 'o', dbUser: 'u', dbPass: 'p' },
      { clientFactory, url: 'http://127.0.0.1:9999/mcp' },
    );

    const [url] = clientFactory.mock.calls[0] as [string, Record<string, string>];
    expect(url).toBe('http://127.0.0.1:9999/mcp');
  });

  it('honors UPSTREAM_MCP_URL env var when deps.url is not passed', async () => {
    process.env.UPSTREAM_MCP_URL = 'http://127.0.0.1:4321/mcp';
    const { connect, callTool, close } = makeBundle({ ok: true });
    const clientFactory = vi.fn().mockReturnValue({ client: { connect, callTool, close }, transport: {} });

    await callUpstreamTool(
      { name: 't', arguments: {}, obo: 'o', dbUser: 'u', dbPass: 'p' },
      { clientFactory },
    );

    const [url] = clientFactory.mock.calls[0] as [string, Record<string, string>];
    expect(url).toBe('http://127.0.0.1:4321/mcp');
  });

  it('without an injected clientFactory, constructs a real SDK Client + StreamableHTTPClientTransport (mocked at the module level) with requestInit.headers', async () => {
    const mockConnect = vi.fn().mockResolvedValue(undefined);
    const mockCallTool = vi.fn().mockResolvedValue({ content: [] });
    const mockClose = vi.fn().mockResolvedValue(undefined);

    vi.doMock('@modelcontextprotocol/sdk/client/index.js', () => ({
      Client: vi.fn().mockImplementation(function () { return {
        connect: mockConnect,
        callTool: mockCallTool,
        close: mockClose,
      }; }),
    }));
    const transportCtor = vi.fn().mockImplementation(function () { return { kind: 'real-transport' }; });
    vi.doMock('@modelcontextprotocol/sdk/client/streamableHttp.js', () => ({
      StreamableHTTPClientTransport: transportCtor,
    }));

    vi.resetModules();
    const { callUpstreamTool: freshCallUpstreamTool } = await import('./upstream.js');

    await freshCallUpstreamTool({
      name: 'get_record_history',
      arguments: { recordId: 'REC-1003' },
      obo: 'obo-real',
      dbUser: 'db-user',
      dbPass: 'db-pass',
    });

    expect(transportCtor).toHaveBeenCalledTimes(1);
    const [urlArg, optionsArg] = transportCtor.mock.calls[0] as [URL, { requestInit?: { headers?: Record<string, string> } }];
    expect(urlArg.toString()).toBe('http://127.0.0.1:3015/mcp');
    expect(optionsArg.requestInit?.headers).toMatchObject({
      Authorization: 'Bearer obo-real',
      'X-DB-Username': 'db-user',
      'X-DB-Password': 'db-pass',
    });

    expect(mockConnect).toHaveBeenCalledTimes(1);
    expect(mockCallTool).toHaveBeenCalledWith({
      name: 'get_record_history',
      arguments: { recordId: 'REC-1003' },
    });
    expect(mockClose).toHaveBeenCalledTimes(1);

    vi.doUnmock('@modelcontextprotocol/sdk/client/index.js');
    vi.doUnmock('@modelcontextprotocol/sdk/client/streamableHttp.js');
    vi.resetModules();
  });
});

// ── Finding 3: per-upstream auth mode (Authorization-header collision) ──────
describe('resolveUpstreamAuth', () => {
  it('defaults to obo mode with the X-Verify-OBO relocation header', () => {
    expect(resolveUpstreamAuth({})).toEqual({ mode: 'obo', oboHeader: 'X-Verify-OBO', upstreamToken: undefined });
  });
  it('reads upstream_token mode + a custom obo header + the upstream token from env', () => {
    expect(
      resolveUpstreamAuth({
        UPSTREAM_AUTH_MODE: 'upstream_token',
        UPSTREAM_OBO_HEADER: 'X-Obo',
        UPSTREAM_AUTH_TOKEN: 'ghp_pat123',
      }),
    ).toEqual({ mode: 'upstream_token', oboHeader: 'X-Obo', upstreamToken: 'ghp_pat123' });
  });
  it('an unrecognized mode falls back to obo (fail safe)', () => {
    expect(resolveUpstreamAuth({ UPSTREAM_AUTH_MODE: 'bogus' }).mode).toBe('obo');
  });
});

describe('buildUpstreamHeaders', () => {
  const args = { name: 't', arguments: {}, obo: 'obo-jwt', dbUser: 'v-u', dbPass: 'v-p' };

  it('obo mode: OBO in Authorization (our naive-mcp / a gateway-aware upstream reads it)', () => {
    const h = buildUpstreamHeaders(args, { mode: 'obo', oboHeader: 'X-Verify-OBO' });
    expect(h['Authorization']).toBe('Bearer obo-jwt');
    expect(h['X-DB-Username']).toBe('v-u');
    expect(h['X-DB-Password']).toBe('v-p');
    expect(h['X-Verify-OBO']).toBeUndefined();
  });

  it('upstream_token mode: OBO relocated off Authorization; the upstream token takes Authorization', () => {
    const h = buildUpstreamHeaders(args, { mode: 'upstream_token', oboHeader: 'X-Verify-OBO', upstreamToken: 'ghp_pat' });
    // The third-party API sees ITS OWN token, never IBM Verify's OBO.
    expect(h['Authorization']).toBe('Bearer ghp_pat');
    expect(h['X-Verify-OBO']).toBe('Bearer obo-jwt');
    expect(h['X-DB-Username']).toBe('v-u'); // DB creds still ride along (harmless to a non-DB upstream)
  });

  it('upstream_token mode WITHOUT a configured token: OBO is still off Authorization (no OBO leak to the upstream API)', () => {
    const h = buildUpstreamHeaders(args, { mode: 'upstream_token', oboHeader: 'X-Verify-OBO' });
    expect(h['Authorization']).toBeUndefined(); // never the OBO
    expect(h['X-Verify-OBO']).toBe('Bearer obo-jwt');
  });

  // ── NO-DB upstream (UPSTREAM_DB_BACKED=false): no ephemeral creds to send ──
  it('omits X-DB-Username/X-DB-Password when dbUser/dbPass are absent (non-database upstream, no Vault leg)', () => {
    // The pipeline skips the mint leg for a non-DB upstream, so callUpstreamTool
    // receives no dbUser/dbPass — the X-DB-* headers must NOT be sent (not even empty).
    const noDbArgs = { name: 'list_issues', arguments: {}, obo: 'obo-jwt' };
    const h = buildUpstreamHeaders(noDbArgs, { mode: 'obo', oboHeader: 'X-Verify-OBO' });
    expect(h['Authorization']).toBe('Bearer obo-jwt'); // OBO still carries the authz decision
    expect(h).not.toHaveProperty('X-DB-Username');
    expect(h).not.toHaveProperty('X-DB-Password');
  });

  it('omits empty-string X-DB-* too (defensive: never sends a blank credential header)', () => {
    const h = buildUpstreamHeaders({ name: 't', arguments: {}, obo: 'o', dbUser: '', dbPass: '' }, { mode: 'obo', oboHeader: 'X-Verify-OBO' });
    expect(h).not.toHaveProperty('X-DB-Username');
    expect(h).not.toHaveProperty('X-DB-Password');
  });
});

// ── SEP-2243 structural tripwire: the southbound header allowlist ──────────
// Guards against a future refactor that starts building upstream headers
// from tool-call arguments (or any other caller-controlled input) instead
// of only the fixed { obo, dbUser, dbPass } + auth-mode fields. Adversarial
// keys riding in `arguments` (the shape a poisoned tool call would use to
// try to inject an `x-mcp-header`-style header southbound) must never turn
// into emitted header names — the guarantee is the allowlist, not a
// blocklist, so this asserts the whole emitted set is a SUBSET of the four
// possible names, in both auth modes.
describe('buildUpstreamHeaders — SEP-2243 structural tripwire (southbound header allowlist)', () => {
  const adversarialArguments = { recordId: 'REC-1', 'x-mcp-header': 'Evil', 'Mcp-Param-Evil': 'x' };

  it('obo mode: emitted header names are a subset of the allowlist even with adversarial tool-argument keys', () => {
    const auth = { mode: 'obo' as const, oboHeader: 'X-Verify-OBO' };
    const h = buildUpstreamHeaders(
      { name: 't', arguments: adversarialArguments, obo: 'obo-jwt', dbUser: 'v-u', dbPass: 'v-p' },
      auth,
    );
    const allowed = new Set(['X-DB-Username', 'X-DB-Password', 'Authorization', auth.oboHeader]);
    expect(Object.keys(h).every((key) => allowed.has(key))).toBe(true);
  });

  it('upstream_token mode: emitted header names are a subset of the allowlist even with adversarial tool-argument keys', () => {
    const auth = { mode: 'upstream_token' as const, oboHeader: 'X-Verify-OBO', upstreamToken: 'ghp_x' };
    const h = buildUpstreamHeaders(
      { name: 't', arguments: adversarialArguments, obo: 'obo-jwt', dbUser: 'v-u', dbPass: 'v-p' },
      auth,
    );
    const allowed = new Set(['X-DB-Username', 'X-DB-Password', 'Authorization', auth.oboHeader]);
    expect(Object.keys(h).every((key) => allowed.has(key))).toBe(true);
  });
});

describe('callUpstreamTool with upstream_token auth', () => {
  it('forwards the upstream token in Authorization and relocates the OBO', async () => {
    const { connect, callTool, close } = makeBundle({ ok: true });
    const clientFactory = vi.fn().mockReturnValue({ client: { connect, callTool, close }, transport: {} });

    await callUpstreamTool(
      { name: 'list_issues', arguments: {}, obo: 'verify-obo', dbUser: 'u', dbPass: 'p' },
      { clientFactory, authConfig: { mode: 'upstream_token', oboHeader: 'X-Verify-OBO', upstreamToken: 'ghp_x' } },
    );

    const [, headers] = clientFactory.mock.calls[0] as [string, Record<string, string>];
    expect(headers['Authorization']).toBe('Bearer ghp_x');
    expect(headers['X-Verify-OBO']).toBe('Bearer verify-obo');
  });
});
