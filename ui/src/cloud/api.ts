/**
 * 云控制台 API 客户端。
 *
 * 与本地 WebUI（`src/api/client.ts`）的区别：
 * - 鉴权走**会话 Cookie**（`mh_session`，HttpOnly/Secure/SameSite=Strict），同源自动携带；
 * - 所有写操作必须带 `X-CSRF-Token`（从 `GET /auth/me` 获取）；
 * - **不使用**本地 Bearer Token localStorage 机制（那是 mhopd 本地 API 专用的）。
 *
 * 契约在 `crates/mobihop-control/src/api.rs`，服务端强制 RBAC（viewer/operator/admin）。
 */

export interface Me {
  username: string;
  role: 'viewer' | 'operator' | 'admin';
  mustChangePassword: boolean;
  csrfToken: string;
}

export interface Summary {
  devicesTotal: number;
  devicesOnline: number;
  devicesDegraded: number;
  devicesOffline: number;
  devicesPending: number;
  devicesRevoked: number;
  alertsOpen: number;
  alertsHigh: number;
  aclVersion: number;
  networks: number;
  enrollmentActive: number;
  commandsPending: number;
  sessions: number;
  versionDistribution: Record<string, number>;
  generatedAtMs: number;
}

export interface DeviceView {
  nodeId: string;
  alias: string;
  hostname: string;
  osArch: string;
  platform: string;
  version: string;
  status: string;
  online: string;
  virtualIpv4: string | null;
  virtualIpv6: string | null;
  registeredAtMs: number;
  approvedAtMs: number | null;
  revokedAtMs: number | null;
  lastSeenMs: number | null;
  lastOkMs: number | null;
  lastIp: string | null;
  consecutiveMiss: number;
  tags: string[];
  blocked: boolean;
  notes: string | null;
  openAlerts: number;
}

export interface DeviceDetail {
  device: DeviceView;
  supportedActions?: string[];
  commands: CommandView[];
  alerts: AlertView[];
  logs: string[];
  aclVersion: number;
  aclDefaultAction: string | null;
}

export interface NetworkView {
  id: string;
  name: string;
  ipv4Pool: string;
  ipv6Pool: string | null;
  description: string | null;
  createdAtMs: number;
  archived: boolean;
  memberCount: number;
  aclVersion: number;
}

export interface EnrollmentToken {
  id: string;
  networkId: string;
  createdBy: string | null;
  createdAtMs: number;
  expiresAtMs: number;
  maxUses: number;
  usedCount: number;
  revoked: boolean;
  note: string | null;
  expired: boolean;
}

export interface CommandView {
  id: string;
  nodeId: string;
  action: string;
  payload: string;
  issuedAtMs: number;
  expiresAtMs: number;
  state: string;
  result: string | null;
  updatedAtMs: number;
  expired: boolean;
}

export interface AlertView {
  id: string;
  kind: string;
  severity: string;
  nodeId: string | null;
  message: string;
  detail: string | null;
  openedAtMs: number;
  closedAtMs: number | null;
  ackedAtMs: number | null;
}

export interface AuditView {
  id: number;
  atMs: number;
  actor: string;
  action: string;
  target: string | null;
  detail: string;
  kind: string;
}

export interface AuditPage {
  entries: AuditView[];
  nextCursor: string | null;
}

export interface UserView {
  id: string;
  username: string;
  role: string;
  createdAtMs: number;
  disabled: boolean;
  mustChangePassword: boolean;
}

export class CloudApiError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(message: string, status: number, code = '') {
    super(message);
    this.name = 'CloudApiError';
    this.status = status;
    this.code = code;
  }
}

let csrfToken = '';

export function setCsrf(token: string): void {
  csrfToken = token;
}

export function getCsrf(): string {
  return csrfToken;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }
  const response = await fetch(path, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let parsed: unknown = undefined;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = undefined;
    }
  }
  if (!response.ok) {
    const err = (parsed ?? {}) as { code?: string; message?: string };
    throw new CloudApiError(
      err.message || `请求失败（HTTP ${response.status}）`,
      response.status,
      err.code || '',
    );
  }
  return parsed as T;
}

export const get = <T>(path: string) => request<T>('GET', path);
export const post = <T>(path: string, body?: unknown) => request<T>('POST', path, body);
export const patch = <T>(path: string, body?: unknown) => request<T>('PATCH', path, body);

/* ---------------- 认证 ---------------- */

export const bootstrapStatus = () =>
  get<{ initialized: boolean; bootstrapRequired: boolean }>('/api/v1/bootstrap-status');
export const health = () => get<{ ok: boolean; schema: number }>('/api/v1/health');

export async function login(username: string, password: string): Promise<Me> {
  const me = await post<Me>('/api/v1/auth/login', { username, password });
  setCsrf(me.csrfToken);
  return me;
}

export async function fetchMe(): Promise<Me> {
  const me = await get<Me>('/api/v1/auth/me');
  setCsrf(me.csrfToken);
  return me;
}

export const logout = () => post<{ ok: boolean }>('/api/v1/auth/logout', {});

export const changePassword = (currentPassword: string, newPassword: string) =>
  post<{ ok: boolean }>('/api/v1/auth/password', { currentPassword, newPassword });

/* ---------------- 总览 / 设备 ---------------- */

export const summary = () => get<Summary>('/api/v1/dashboard/summary');
export const devices = (status?: string, q?: string) => {
  const params = new URLSearchParams();
  if (status) params.set('status', status);
  if (q) params.set('q', q);
  const qs = params.toString();
  return get<{ devices: DeviceView[] }>(`/api/v1/devices${qs ? `?${qs}` : ''}`);
};
export const deviceDetail = (nodeId: string) =>
  get<DeviceDetail>(`/api/v1/devices/${encodeURIComponent(nodeId)}`);
export const patchDevice = (
  nodeId: string,
  body: Partial<Pick<DeviceView, 'alias' | 'tags' | 'notes' | 'blocked'>>,
) => patch<DeviceView>(`/api/v1/devices/${encodeURIComponent(nodeId)}`, body);
export const approveDevice = (nodeId: string) =>
  post(`/api/v1/devices/${encodeURIComponent(nodeId)}/approve`, {});
export const revokeDevice = (nodeId: string, reason: string) =>
  post(`/api/v1/devices/${encodeURIComponent(nodeId)}/revoke`, { reason });
export const deviceCommands = (nodeId: string) =>
  get<{ commands: CommandView[] }>(
    `/api/v1/devices/${encodeURIComponent(nodeId)}/commands?limit=50`,
  );

/* ---------------- 网络 / 接入 / 动作 ---------------- */

export const networks = () => get<{ networks: NetworkView[] }>('/api/v1/networks');
export const createNetwork = (body: {
  name: string;
  ipv4Pool?: string;
  ipv6Pool?: string;
  description?: string;
}) => post<NetworkView>('/api/v1/networks', body);
export const networkDetail = (id: string) =>
  get<NetworkView>(`/api/v1/networks/${encodeURIComponent(id)}`);

export const tokens = () => get<{ tokens: EnrollmentToken[] }>('/api/v1/enrollment-tokens');
export const createToken = (body: {
  networkId?: string;
  ttlMinutes?: number;
  maxUses?: number;
  note?: string;
}) =>
  post<{
    id: string;
    token: string;
    joinCommand: string;
    expiresAtMs: number;
    maxUses: number;
  }>('/api/v1/enrollment-tokens', body);
export const revokeToken = (id: string) =>
  post(`/api/v1/enrollment-tokens/${encodeURIComponent(id)}/revoke`, {});

export const commands = () => get<{ commands: CommandView[] }>('/api/v1/commands?limit=100');
export const createCommand = (body: {
  nodeId: string;
  action: string;
  payload?: Record<string, unknown>;
  ttlSeconds?: number;
}) => post<CommandView>('/api/v1/commands', body);

/* ---------------- 告警 / 审计 / 用户 / 备份 ---------------- */

export const alerts = () => get<{ alerts: AlertView[] }>('/api/v1/alerts?limit=200');
export const ackAlert = (id: string) => post(`/api/v1/alerts/${encodeURIComponent(id)}/ack`, {});

export const audit = (limit = 100, cursor?: string, kind?: string) => {
  const params = new URLSearchParams();
  params.set('limit', String(limit));
  if (cursor) params.set('cursor', cursor);
  if (kind && kind !== 'all') params.set('kind', kind);
  return get<AuditPage>(`/api/v1/audit?${params}`);
};
export const exportAuditUrl = (kind?: string) =>
  `/api/v1/audit/export?limit=5000${kind && kind !== 'all' ? `&kind=${kind}` : ''}`;

export const users = () => get<{ users: UserView[] }>('/api/v1/auth/users');
export const createUser = (body: {
  username: string;
  role: string;
  password?: string;
}) => post<{ ok: boolean; username: string; initialPassword?: string }>('/api/v1/auth/users', body);
export const patchUser = (id: string, disabled: boolean) =>
  patch(`/api/v1/auth/users/${encodeURIComponent(id)}`, { disabled });

export const backup = () =>
  post<{ ok: boolean; file: string | null; bytes: number }>('/api/v1/settings/backup', {});

export interface BackupView {
  name: string;
  bytes: number;
  createdAtMs: number;
  devices: number;
  aclVersion: number;
}
export interface RestoreResult {
  restoredFrom: string;
  snapshotBefore: string;
  bytes: number;
  requiresRestart: boolean;
}
export const backups = () => get<{ backups: BackupView[] }>('/api/v1/settings/backups');
export const verifyBackup = (name: string) =>
  get<{ ok: boolean; name: string }>(
    `/api/v1/settings/backups/${encodeURIComponent(name)}/verify`,
  );
export const restoreBackup = (name: string) =>
  post<RestoreResult>('/api/v1/settings/restore', { name, confirm: true });

export const currentAcl = () =>
  get<unknown>('/api/v1/acl');
