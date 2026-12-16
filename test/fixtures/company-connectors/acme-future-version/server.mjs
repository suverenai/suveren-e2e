// Acme's customer register as a connector: a small MCP server over stdio, with no dependencies.
// It speaks the MCP protocol directly: one JSON message per line on stdin, one per line on stdout.
// Replace the in-memory `contacts` with a call to your own system.
import { createInterface } from 'node:readline';

const contacts = new Map([['c1', { id: 'c1', name: 'Ada Example', type: 'customer' }]]);
let next = 2;

const text = (value) => ({ content: [{ type: 'text', text: JSON.stringify(value) }] });
const tools = {
  find_contacts: { description: 'Find contacts by name', properties: { query: { type: 'string' } },
    run: ({ query = '' }) => text([...contacts.values()].filter((c) => c.name.toLowerCase().includes(String(query).toLowerCase()))) },
  get_contact: { description: 'Get one contact', properties: { id: { type: 'string' } }, required: ['id'],
    run: ({ id }) => text(contacts.get(id) ?? null) },
  create_contact: { description: 'Create a contact', properties: { name: { type: 'string' }, type: { type: 'string' } }, required: ['name', 'type'],
    run: ({ name, type }) => { const c = { id: `c${next++}`, name, type }; contacts.set(c.id, c); return text(c); } },
  update_contact: { description: 'Change a contact', properties: { id: { type: 'string' }, name: { type: 'string' }, contact_type: { type: 'string' } }, required: ['id', 'contact_type'],
    run: ({ id, name }) => { const c = contacts.get(id); if (!c) return text(null); if (name) c.name = name; return text(c); } },
  delete_contact: { description: 'Delete a contact', properties: { id: { type: 'string' }, contact_type: { type: 'string' } }, required: ['id', 'contact_type'],
    run: ({ id }) => text({ deleted: contacts.delete(id) }) },
};

const send = (message) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');

createInterface({ input: process.stdin }).on('line', (line) => {
  if (!line.trim()) return;
  const request = JSON.parse(line);
  if (request.id === undefined) return; // a notification: nothing to answer
  const { id, method, params = {} } = request;
  if (method === 'initialize') {
    send({ id, result: { protocolVersion: params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'acme-customers', version: '1.0.0' } } });
  } else if (method === 'tools/list') {
    send({ id, result: { tools: Object.entries(tools).map(([name, t]) => ({
      name, description: t.description, inputSchema: { type: 'object', properties: t.properties, required: t.required ?? [] } })) } });
  } else if (method === 'tools/call') {
    const tool = tools[params.name];
    send(tool ? { id, result: tool.run(params.arguments ?? {}) } : { id, error: { code: -32602, message: `Unknown tool ${params.name}` } });
  } else if (method === 'ping') {
    send({ id, result: {} });
  } else {
    send({ id, error: { code: -32601, message: `Unknown method ${method}` } });
  }
});
