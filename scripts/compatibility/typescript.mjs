// Run from a directory where the official SDK is installed (see README.md).
import assert from 'node:assert/strict';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';

const transport = () => new StreamableHTTPClientTransport(new URL(process.env.MCP_TEST_URL), {
  requestInit: { headers: { Authorization: `Bearer ${process.env.MCP_TEST_BEARER}` } },
});

// `legacy` opens with the initialize handshake and a session; a pin to
// 2026-07-28 sends every request on its own, with no session.
async function check(label, versionNegotiation, era) {
  const connect = async name => {
    const client = new Client({ name, version: '1.0.0' }, { versionNegotiation });
    await client.connect(transport());
    assert.equal(client.getProtocolEra(), era);
    return client;
  };
  const client = await connect('gitea-compatibility');
  try {
    const tools = await client.listTools();
    assert(tools.tools.some(tool => tool.name === 'api_read'));
    for (const tool of tools.tools) {
      assert.equal(tool.inputSchema.type, 'object');
      for (const keyword of ['oneOf', 'anyOf', 'allOf']) assert(!(keyword in tool.inputSchema));
    }
    const version = await client.callTool({ name: 'server_version', arguments: {} });
    assert.equal(version.structuredContent.version, '1.26.4');
    const catalog = await client.readResource({ uri: 'gitea-catalog:/index' });
    assert(catalog.contents.length);
    const logs = await client.callTool({ name: 'api_read', arguments: {
      operation_id: 'downloadActionsRunJobLogs', arguments: { owner: 'fixture', repo: 'fixture', job_id: 1 },
    }});
    assert.equal(logs.structuredContent.payload.retained, true);
    const uri = logs.structuredContent.payload.resource_uri;
    assert.equal((await client.readResource({ uri })).contents[0].text, 'fixture log line\n'.repeat(8192));
    const other = await connect('other-client');
    try {
      assert.equal((await other.readResource({ uri })).contents[0].text, 'fixture log line\n'.repeat(8192));
    } finally {
      await other.close();
    }
    console.log(`TypeScript SDK ${label}: tool schemas, upstream read, catalog, retained resources, retrieval from a second client PASS`);
  } finally {
    await client.close();
  }
}

await check('2025-11-25', { mode: 'legacy' }, 'legacy');
await check('2026-07-28', { mode: { pin: '2026-07-28' } }, 'modern');
