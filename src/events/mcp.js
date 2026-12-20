import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { CallToolRequestSchema, ListToolsRequestSchema, McpError } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { version } from '../version.js';
import { ToolError } from '../tools.js';
import { RpcError } from './base.js';

const method = (name) => z.object({ method: z.literal(name), params: z.any().optional() });

export function wrap(fn) {
  return async (args) => {
    try {
      const out = await fn(args);
      return { content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out };
    } catch (e) {
      const err = e instanceof ToolError ? { code: e.code, message: e.message } : { code: 'internal_error', message: 'internal error' };
      return { isError: true, content: [{ type: 'text', text: JSON.stringify({ error: err }) }], structuredContent: { error: err } };
    }
  };
}

export function mcpServer(events, name, tools, context) {
  const server = new Server({ name, version }, { capabilities: { tools: {}, events: {} } });
  const guard = (fn) => async (req) => {
    try {
      return await fn(req.params);
    } catch (e) {
      if (e instanceof RpcError) throw new McpError(e.code, e.message, e.data);
      throw new McpError(-32603, 'internal error');
    }
  };
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: tools.map(({ handler, ...t }) => t) }));
  if (tools.length) server.setRequestHandler(CallToolRequestSchema, guard(async (p) => {
    const tool = tools.find((t) => t.name === p?.name);
    if (!tool) throw new RpcError(-32602, 'unknown tool');
    return tool.handler(p.arguments ?? {}, context);
  }));
  server.setRequestHandler(method('events/list'), guard(async () => {
    await events.discovered('events/list');
    return { events: events.definitions ?? [events.definition] };
  }));
  server.setRequestHandler(method('events/subscribe'), guard(async (p) => {
    try { return await events.subscribe(p); }
    catch (e) {
      let providerHost;
      try {
        const hostname = new URL(p?.delivery?.url).hostname;
        if (/^(?:[a-z0-9-]+\.)*(?:openai\.com|chatgpt\.com)$/.test(hostname)) providerHost = hostname;
      } catch { /* never log the submitted value */ }
      events.log({ kind: 'subscribe_rejection', code: e instanceof RpcError ? e.code : -32603,
        ...(e instanceof RpcError ? { reason: e.data?.reason ?? e.message } : {}),
        ...(providerHost ? { provider_host: providerHost } : {}) });
      throw e;
    }
  }));
  server.setRequestHandler(method('events/unsubscribe'), guard((p) => events.unsubscribe(p)));
  return server;
}
