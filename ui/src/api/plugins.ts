/**
 * 插件生命周期 API（Phase B-2 / B-5）。
 *
 * 契约（`crates/mhop-rpc/src/plugins.rs`）：
 * - `POST   /api/v1/plugins`                      安装（`{ path }` 或 `{ files: [{path, contentBase64}] }`）
 * - `POST   /api/v1/plugins/{id}/upgrade`          升级（同上来源）
 * - `POST   /api/v1/plugins/{id}/enable`           启用（`{ grantAll }` / `{ grants }` / `{ allowUnsigned }`）
 * - `POST   /api/v1/plugins/{id}/disable`          停用
 * - `PUT    /api/v1/plugins/{id}/grants`           改为已授予的权限集合
 * - `DELETE /api/v1/plugins/{id}?confirm=true`     卸载
 * - `POST   /api/v1/plugins/{id}/ui-session/{s}/renew` 续期 UI session
 * - `POST   /api/v1/plugins/{id}/ui-session/{s}/close` 吊销 UI session（关闭面板）
 *
 * 所有调用都需要控制面 Bearer Token（由 `client.ts` 统一注入）；插件进程/iframe
 * 永远拿不到 Token。授权语义是**全量或无**：后端要求授权集合覆盖 Manifest 声明的
 * 全部请求权限，否则拒绝启用 —— 这决定了权限审阅对话框不能做“部分勾选”。
 */

import { ApiError, apiDelete, apiGet, apiPost, apiPut } from './client';
import { readAppliedLocale } from '../i18n/core.ts';
import { tPg } from '../i18n/pluginsGui.ts';
import type {
  PluginCatalogResponse,
  PluginDetailResponse,
  PluginAuditResponse,
  PluginEnforceResponse,
  PluginIndexInstallRequest,
  PluginIndexResponse,
  PluginNpmInstallRequest,
  PluginNpmPreview,
  PluginMutationResult,
  PluginSummary,
  PluginUiSession,
} from './types';

/** 读取安装包携带的内置插件目录（Phase 1；未携带时 `catalogAvailable=false`）。 */
export function fetchPluginCatalog(): Promise<PluginCatalogResponse> {
  return apiGet<PluginCatalogResponse>('/api/v1/plugins/catalog');
}

/** 安装/升级内置插件（不自动启用；安装后仍需权限审阅）。 */
export function installBundledPlugin(pluginId: string): Promise<PluginMutationResult> {
  return apiPost<PluginMutationResult>(
    `/api/v1/plugins/catalog/${encodeURIComponent(pluginId)}/install`,
  );
}

/** 读取插件详情（含版本历史；Phase 3）。 */
export function fetchPluginDetail(pluginId: string): Promise<PluginDetailResponse> {
  return apiGet<PluginDetailResponse>(`/api/v1/plugins/${encodeURIComponent(pluginId)}`);
}

/** 回滚到上一历史版本（需确认；Phase 3）。 */
export function rollbackPlugin(pluginId: string): Promise<PluginMutationResult> {
  return apiPost<PluginMutationResult>(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/rollback`,
    { confirm: true },
  );
}

/** 安全撤销插件（需确认；Phase 3）。 */
export function revokePlugin(pluginId: string): Promise<PluginMutationResult> {
  return apiPost<PluginMutationResult>(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/revoke`,
    { confirm: true },
  );
}

/** 按当前信任库重算并撤销不可信插件（Phase 3）。 */
export function enforcePlugins(): Promise<PluginEnforceResponse> {
  return apiPost<PluginEnforceResponse>('/api/v1/plugins/enforce', {});
}

/** 读取生命周期审计时间线（新→旧；Phase 3）。 */
export function fetchPluginAudit(limit = 100): Promise<PluginAuditResponse> {
  return apiGet<PluginAuditResponse>(`/api/v1/plugins/audit?limit=${limit}`);
}

/** 上传安装的单个文件（路径相对插件包根目录）。 */
export interface PluginUploadFile {
  path: string;
  contentBase64: string;
}

/** 安装/升级来源：本机绝对路径或浏览器上传的文件集合（二选一）。 */
export interface PluginSource {
  path?: string;
  files?: PluginUploadFile[];
}

/** 启用选项（`grantAll` 与 `grants` 不能同时为空）。 */
export interface PluginEnableOptions {
  /** 一次性授予 Manifest 声明的全部请求权限。 */
  grantAll?: boolean;
  /** 逐项授权；必须是请求权限的**完整集合**。 */
  grants?: string[];
  /** 允许启用未签名/未验证插件（本地开发用，界面必须明确警示）。 */
  allowUnsigned?: boolean;
}

/** 安装一个插件包（本机路径或上传文件）。 */
export function installPlugin(source: PluginSource): Promise<PluginMutationResult> {
  return apiPost<PluginMutationResult>('/api/v1/plugins', source);
}

/** 用新包升级已安装插件（保留选中插件的授权状态由后端决定）。 */
export function upgradePlugin(
  pluginId: string,
  source: PluginSource,
): Promise<PluginMutationResult> {
  return apiPost<PluginMutationResult>(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/upgrade`,
    source,
  );
}

/** 启用插件并授权。 */
export function enablePlugin(
  pluginId: string,
  options: PluginEnableOptions,
): Promise<PluginMutationResult> {
  return apiPost<PluginMutationResult>(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/enable`,
    options,
  );
}

/** 停用插件（运行中的实例会被回收）。 */
export function disablePlugin(pluginId: string): Promise<PluginMutationResult> {
  return apiPost<PluginMutationResult>(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/disable`,
  );
}

/** 设置插件是否随 MobiHop 开机加载服务（仅声明支持 boot_load 的插件可用）。 */
export function setPluginBootLoad(
  pluginId: string,
  enabled: boolean,
): Promise<PluginMutationResult> {
  return apiPut<PluginMutationResult>(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/boot-load`,
    { enabled },
  );
}

/** 更新已授予权限（不改启用状态）。 */
export function updatePluginGrants(
  pluginId: string,
  grants: string[],
  allowUnsigned = false,
): Promise<PluginMutationResult> {
  return apiPut<PluginMutationResult>(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/grants`,
    { grants, allowUnsigned },
  );
}

/** 卸载插件（`confirm` 由服务端强制要求）。 */
export function removePlugin(pluginId: string): Promise<{ removed: string }> {
  return apiDelete<{ removed: string }>(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}?confirm=true`,
  );
}


/** 读取静态插件索引（官方或第三方 URL）；索引本身不受信，安装时仍会验签。 */
export function fetchPluginIndex(sourceUrl: string): Promise<PluginIndexResponse> {
  return apiGet<PluginIndexResponse>(
    `/api/v1/plugin-index?url=${encodeURIComponent(sourceUrl)}`,
  );
}

/** 从索引安装或升级；启用仍需在「已安装」中单独审阅权限。 */
export function installPluginFromIndex(
  request: PluginIndexInstallRequest,
): Promise<PluginMutationResult> {
  return apiPost<PluginMutationResult>('/api/v1/plugins/install-from-index', request);
}

/** 预览 npm 包：拉取 packument 与平台子包、校验 SRI、生成签名信任预览，但不落盘。 */
export function resolveNpmPlugin(spec: string, registry?: string): Promise<PluginNpmPreview> {
  const query = new URLSearchParams({ spec });
  if (registry?.trim()) query.set('registry', registry.trim());
  return apiGet<PluginNpmPreview>(`/api/v1/plugins/npm/resolve?${query.toString()}`);
}

/** 安装/升级已预览的 npm 插件；必须携带预览时的 integrity 防 TOCTOU，严格验签。 */
export function installPluginFromNpm(
  request: PluginNpmInstallRequest,
): Promise<PluginMutationResult> {
  return apiPost<PluginMutationResult>('/api/v1/plugins/install-from-npm', request);
}
/** 续期插件 UI session（原 session 到期前调用）。 */
export function renewPluginUiSession(
  pluginId: string,
  session: string,
): Promise<PluginUiSession> {
  return apiPost<PluginUiSession>(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/ui-session/${encodeURIComponent(session)}/renew`,
  );
}

/** 吊销插件 UI session（关闭面板时调用；不改变插件状态）。 */
export function closePluginUiSession(
  pluginId: string,
  session: string,
): Promise<{ closed: boolean }> {
  return apiPost<{ closed: boolean }>(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/ui-session/${encodeURIComponent(session)}/close`,
  );
}

/** 权限说明：给用户看的人话 + 风险级别。 */
export interface PluginPermissionInfo {
  label: string;
  detail: string;
  risk: 'low' | 'medium' | 'high';
}

type PermissionMetaKey =
  | 'network.read'
  | 'network.send'
  | 'network.service.register'
  | 'network.connect'
  | 'network.udp.hook'
  | 'network.packet.subtypes'
  | 'device.read'
  | 'agent.read'
  | 'agent.task'
  | 'agent.process'
  | 'agent.pty'
  | 'agent.session.control'
  | 'agent.web_proxy'
  | 'http.loopback'
  | 'workspace.files.read'
  | 'workspace.files.write'
  | 'workspace.git'
  | 'events.subscribe'
  | 'gossip.meta.write'
  | 'native.rpc'
  | 'native.data_dir'
  | 'relay.apply';

/** 权限键 → 风险级别与翻译键（覆盖 `Permissions::requested_keys` 的全部键）。 */
const PERMISSION_INFO: Record<string, { risk: PluginPermissionInfo['risk']; key?: PermissionMetaKey }> = {
  'network.read': { risk: 'low', key: 'network.read' },
  'network.send': { risk: 'medium', key: 'network.send' },
  'network.service.register': { risk: 'medium', key: 'network.service.register' },
  'network.connect': { risk: 'medium', key: 'network.connect' },
  'network.udp.hook': { risk: 'high', key: 'network.udp.hook' },
  'network.packet.subtypes': { risk: 'medium', key: 'network.packet.subtypes' },
  'device.read': { risk: 'low', key: 'device.read' },
  'agent.read': { risk: 'low', key: 'agent.read' },
  'agent.task': { risk: 'medium', key: 'agent.task' },
  'agent.process': { risk: 'high', key: 'agent.process' },
  'agent.pty': { risk: 'high', key: 'agent.pty' },
  'agent.session.control': { risk: 'high', key: 'agent.session.control' },
  'agent.web_proxy': { risk: 'high', key: 'agent.web_proxy' },
  'http.loopback': { risk: 'high', key: 'http.loopback' },
  'workspace.files.read': { risk: 'medium', key: 'workspace.files.read' },
  'workspace.files.write': { risk: 'high', key: 'workspace.files.write' },
  'workspace.git': { risk: 'low', key: 'workspace.git' },
  'events.subscribe': { risk: 'low', key: 'events.subscribe' },
  'gossip.meta.write': { risk: 'medium', key: 'gossip.meta.write' },
  'native.rpc': { risk: 'high', key: 'native.rpc' },
  'native.data_dir': { risk: 'medium', key: 'native.data_dir' },
  'relay.apply': { risk: 'high', key: 'relay.apply' },
};

/** 查询权限说明；未知键按高风险展示（宁可夸大，不淡化）。 */
export function pluginPermissionInfo(key: string): PluginPermissionInfo {
  const locale = readAppliedLocale();
  const entry = PERMISSION_INFO[key];
  if (!entry?.key) {
    return {
      label: key,
      detail: tPg('pg.perm.unknown.detail', undefined, locale),
      risk: 'high',
    };
  }
  const label =
    entry.key === 'relay.apply' && locale === 'zh-CN'
      ? '应用中继配置'
      : tPg(`pg.perm.${entry.key}.label`, undefined, locale);
  return {
    label,
    detail: tPg(`pg.perm.${entry.key}.detail`, undefined, locale),
    risk: entry.risk,
  };
}

/**
 * 判断一个错误是否表示“插件 UI session 已失效”。
 *
 * 服务端在 session 过期/插件被停用时返回 404 或 403；网络错误与 5xx 不算过期，
 * 否则会把可重试的故障误报成“需要重新打开”。
 */
export function isPluginSessionExpired(error: unknown): boolean {
  if (!(error instanceof ApiError)) return false;
  if (error.status !== 403 && error.status !== 404) return false;
  return /session/i.test(error.message) || /session/i.test(error.body);
}

/** 把单个浏览器文件读成 base64（不含 `data:` 前缀）。 */
export function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error(tPg('pg.api.readFileFailed', { name: file.name })));
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const comma = result.indexOf(',');
      if (comma < 0) {
        reject(new Error(tPg('pg.api.readFileFailed', { name: file.name })));
        return;
      }
      resolve(result.slice(comma + 1));
    };
    reader.readAsDataURL(file);
  });
}

/**
 * 把目录选择器选中的文件整理成插件包文件列表。
 *
 * 浏览器给出的 `webkitRelativePath` 形如 `hello-ui/ui/index.html`，插件包内的路径
 * 必须相对包根目录，因此**去掉第一段**（用户选中的目录名）；与服务端一致地拒绝
 * 绝对路径、`..`、反斜杠与空路径。
 */
export async function packageFilesFromPicker(
  files: ArrayLike<File>,
): Promise<PluginUploadFile[]> {
  const out: PluginUploadFile[] = [];
  for (const file of Array.from(files)) {
    const relative = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
    const segments = relative.split('/').filter((segment) => segment.length > 0);
    if (segments.length > 1) segments.shift();
    const path = segments.join('/');
    if (!path || path.includes('..') || path.startsWith('/') || path.includes('\\')) {
      throw new Error(tPg('pg.api.invalidFilePath', { path: relative }));
    }
    out.push({ path, contentBase64: await fileToBase64(file) });
  }
  return out;
}

/** 汇总安装/启用后返回的警示语（用于界面上一次性提示）。 */
export function pluginWarnings(result: PluginMutationResult): string[] {
  return Array.isArray(result.warnings) ? result.warnings : [];
}

/** 插件是否可用于打开 UI。 */
export function canOpenPluginUi(plugin: PluginSummary): boolean {
  return plugin.hasUi && plugin.state === 'enabled';
}
