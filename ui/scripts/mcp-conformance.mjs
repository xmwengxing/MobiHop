import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { connect, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const binary = process.env.MOBIHOP_BIN
  ?? join(root, 'target', 'debug', process.platform === 'win32' ? 'mobihop.exe' : 'mobihop');

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

async function freePort() {
  const server = createServer();
  await new Promise((done, fail) => server.listen(0, '127.0.0.1', done).once('error', fail));
  const port = server.address().port;
  await new Promise((done) => server.close(done));
  return port;
}

async function waitForPort(port) {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const ok = await new Promise((done) => {
      const socket = connect(port, '127.0.0.1');
      socket.once('connect', () => {
        socket.destroy();
        done(true);
      });
      socket.once('error', () => {
        socket.destroy();
        done(false);
      });
    });
    if (ok) return;
    await sleep(50);
  }
  throw new Error(`MCP HTTP 桥接未在 10 秒内监听 127.0.0.1:${port}`);
}

async function assertServer(client, label, file) {
  const init = client.getServerVersion();
  assert.equal(init?.name, 'mobihop-mcp-bridge', `${label}: serverInfo 不正确`);
  const capabilities = client.getServerCapabilities();
  // D-7：桥接器现在**有** list_changed 广播通道（工具注册/注销即推送），
  // 因此必须如实声明 true —— 旧断言是「没有通道就不许虚报」。
  assert.equal(capabilities?.tools?.listChanged, true, `${label}: 声明 listChanged 必须与真实广播能力一致`);

  await client.ping();

  const tools = await client.listTools();
  const names = tools.tools.map((tool) => tool.name);
  assert.ok(names.includes('fs_read'), `${label}: tools/list 缺少 fs_read（${names.join(', ')}）`);

  const ok = await client.callTool({ name: 'fs_read', arguments: { path: file } });
  assert.equal(ok.isError, false, `${label}: fs_read 成功调用被标记为错误`);
  assert.equal(ok.content?.[0]?.type, 'text', `${label}: 成功结果缺少文本内容块`);
  // D-P1-01：fs_read 先给一行状态头（声明区间/截断/编码），正文从第二行开始。
  const [header, ...rest] = ok.content[0].text.split('\n');
  assert.match(
    header,
    /^\[fs_read\] offset=0 delivered=9 total=9 next_offset=9 truncated=false encoding=utf8$/,
    `${label}: fs_read 状态头不正确（${header}）`,
  );
  assert.equal(rest.join('\n'), 'hello-mcp', `${label}: fs_read 内容不正确`);

  const bad = await client.callTool({ name: 'fs_read', arguments: { path: 'does-not-exist.txt' } });
  assert.equal(bad.isError, true, `${label}: 不存在的文件应返回 isError=true`);
  assert.equal(bad.content?.[0]?.type, 'text', `${label}: 错误结果缺少文本内容块`);
  assert.ok(bad.content[0].text.length > 0, `${label}: 错误结果 text 不能为空`);
}

const work = await mkdtemp(join(tmpdir(), 'mobihop-mcp-conformance-'));
const file = join(work, 'hello.txt');
await writeFile(file, 'hello-mcp');
let server;
try {
  const port = await freePort();
  server = spawn(binary, [
    'mcp-bridge', 'http',
    '--listen', `127.0.0.1:${port}`,
    '--data-dir', work,
    '--allow-dir', work,
    '--node-alias', 'conformance',
  ], { cwd: root, stdio: ['ignore', 'ignore', 'pipe'] });
  let stderr = '';
  server.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
  server.once('exit', (code) => {
    if (code !== 0 && !server.killed) process.stderr.write(`MCP bridge exited ${code}: ${stderr}\n`);
  });
  await waitForPort(port);

  // 独立 MCP HTTP 强制 Bearer 与回环 Host/Origin：先验证负向请求被拒绝，再让官方 SDK 带 token 连接。
  const token = (await readFile(join(work, 'mcp-http.token'), 'utf8')).trim();
  assert.ok(token.length >= 32, 'HTTP: mcp-http.token 未生成或长度非法');
  const initBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  const unauth = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: initBody,
  });
  assert.equal(unauth.status, 401, 'HTTP: 缺少 Bearer 的请求必须返回 401');
  // Node fetch 会按规范丢弃自定义 Host 头，这里用原始 TCP 发送伪造 Host 才能真实验证服务端拦截。
  const badHostStatus = await new Promise((done, fail) => {
    const socket = connect(port, '127.0.0.1');
    let response = '';
    socket.on('connect', () => {
      socket.write(
        `POST /mcp HTTP/1.1\r\nHost: attacker.example\r\nAuthorization: Bearer ${token}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(initBody)}\r\nConnection: close\r\n\r\n${initBody}`,
      );
    });
    socket.on('data', (chunk) => { response += chunk.toString(); });
    socket.once('error', fail);
    socket.once('end', () => {
      const match = /^HTTP\/1\.1 (\d{3})/.exec(response);
      done(match ? Number(match[1]) : 0);
    });
  });
  assert.equal(badHostStatus, 403, 'HTTP: 非回环 Host（DNS Rebinding 形态）必须返回 403');

  const httpTransport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), {
    requestInit: { headers: { Authorization: `Bearer ${token}` } },
  });
  const httpClient = new Client({ name: 'mobihop-conformance', version: '1.0.0' });
  await httpClient.connect(httpTransport);
  assert.ok(httpTransport.protocolVersion, 'HTTP: 未完成 MCP 协议版本协商');
  await assertServer(httpClient, 'HTTP', file);
  await httpClient.close();

  const stdioTransport = new StdioClientTransport({
    command: binary,
    args: ['mcp-bridge', '--data-dir', work, '--allow-dir', work, '--node-alias', 'conformance'],
    cwd: root,
    stderr: 'pipe',
  });
  const stdioClient = new Client({ name: 'mobihop-conformance', version: '1.0.0' });
  await stdioClient.connect(stdioTransport);
  await assertServer(stdioClient, 'stdio', file);
  await stdioClient.close();

  console.log('MCP conformance passed: official SDK over Streamable HTTP + stdio, initialize/tools/list/tools/call/error/ping');
} finally {
  if (server) {
    server.kill();
    await sleep(100);
  }
  await rm(work, { recursive: true, force: true });
}
