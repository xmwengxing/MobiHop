/**
 * `useNetworkProfiles` —— 网络配置档案的读取与写操作。
 *
 * 纪律：
 * - 所有写操作都走 `api/client.ts` 的真实端点（不在这里拼配置、不伪造结果）；
 * - 创建 / 删除 / 激活成功后立即重载目录，页面永远显示服务端事实；
 * - `canWrite` 来自能力目录（`profiles.write`），能力未知时不可写。
 */

import { useCallback, useEffect, useState } from 'react';
import {
  activateNetworkProfile,
  clearOrphanNetwork,
  createNetworkProfile,
  deactivateNetworkProfile,
  deleteNetworkProfile,
  fetchNetworkProfiles,
  updateNetworkProfile,
} from '../api/client';
import type {
  NetworkProfile,
  NetworkProfileActivateResult,
  NetworkProfileCreateRequest,
  NetworkProfileUpdateRequest,
  NetworkProfileUpdateResult,
} from '../api/types';
import { useApi } from './useApi';
import { useCapabilities } from './useCapabilities';

export type ProfileAction = 'create' | 'delete' | 'activate' | 'deactivate' | 'update' | null;

/**
 * 档案变更广播。
 *
 * 同一页面里可能有多个部件读档案（概览的启动条、网络管理的管理器），
 * 一份档案被创建 / 激活 / 删除后它们必须一起刷新，否则会出现
 * 「刚建的档案在概览里看不到」这类分裂状态。
 */
type Listener = () => void;
const listeners = new Set<Listener>();

/** 通知所有已挂载的档案视图重新拉取目录。 */
export function notifyProfilesChanged(): void {
  for (const listener of listeners) listener();
}

function subscribeProfiles(listener: Listener): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export interface UseNetworkProfilesResult {
  catalog: ReturnType<typeof useApi<Awaited<ReturnType<typeof fetchNetworkProfiles>>>>['data'];
  query: ReturnType<typeof useApi<Awaited<ReturnType<typeof fetchNetworkProfiles>>>>;
  /** 是否允许写（能力 `profiles.write`）。 */
  canWrite: boolean;
  /** 进行中的动作。 */
  pending: ProfileAction;
  error: string | null;
  notice: string | null;
  clearMessages: () => void;
  create: (request: Omit<NetworkProfileCreateRequest, 'confirm'>) => Promise<NetworkProfile | null>;
  remove: (id: string, wasActive?: boolean) => Promise<boolean>;
  clearOrphan: () => Promise<boolean>;
  activate: (id: string, expectedRevision?: string | null) => Promise<NetworkProfileActivateResult | null>;
  /** 编辑任意档案（未激活也可）；激活档案返回 apply 说明生效范围。 */
  update: (id: string, request: Omit<NetworkProfileUpdateRequest, 'confirm'>) => Promise<NetworkProfileUpdateResult | null>;
  /** 禁用当前激活网络：停组网并清空本机网络身份，档案保留。 */
  disable: (id: string) => Promise<boolean>;
  reload: () => void;
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function useNetworkProfiles(): UseNetworkProfilesResult {
  const caps = useCapabilities();
  const query = useApi(() => fetchNetworkProfiles());
  const [pending, setPending] = useState<ProfileAction>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const canWrite = caps.canWrite('profiles.write');

  useEffect(() => subscribeProfiles(query.reload), [query.reload]);

  const clearMessages = useCallback(() => {
    setError(null);
    setNotice(null);
  }, []);

  const create = useCallback(
    async (request: Omit<NetworkProfileCreateRequest, 'confirm'>) => {
      if (!canWrite) {
        setError('当前控制面未宣告「网络配置档案」写入能力');
        return null;
      }
      setPending('create');
      setError(null);
      setNotice(null);
      try {
        const profile = await createNetworkProfile({ ...request, confirm: true });
        setNotice(
          `已创建网络配置「${profile.name}」：网段 ${profile.virtualIpv4}${
            profile.pskConfigured ? '，入网凭据已生成' : ''
          }。`,
        );
        return profile;
      } catch (err) {
        setError(messageOf(err));
        return null;
      } finally {
        setPending(null);
        notifyProfilesChanged();
      }
    },
    [canWrite],
  );

  const remove = useCallback(
    async (id: string, wasActive = false) => {
      if (!canWrite) {
        setError('当前控制面未宣告「网络配置档案」写入能力');
        return false;
      }
      setPending('delete');
      setError(null);
      setNotice(null);
      try {
        await deleteNetworkProfile(id);
        setNotice(
          wasActive
            ? '已删除当前激活档案：节点已停止并清空入网配置。'
            : '已删除该未激活档案；当前运行网络不受影响。',
        );
        return true;
      } catch (err) {
        setError(messageOf(err));
        return false;
      } finally {
        setPending(null);
        notifyProfilesChanged();
      }
    },
    [canWrite],
  );

  const clearOrphan = useCallback(async () => {
    if (!canWrite) {
      setError('当前控制面未宣告「网络配置档案」写入能力');
      return false;
    }
    setPending('delete');
    setError(null);
    setNotice(null);
    try {
      await clearOrphanNetwork();
      setNotice('已清空未归档网络配置并停止节点。');
      return true;
    } catch (err) {
      setError(messageOf(err));
      return false;
    } finally {
      setPending(null);
      notifyProfilesChanged();
    }
  }, [canWrite]);

  const activate = useCallback(
    async (id: string, expectedRevision?: string | null) => {
      if (!canWrite) {
        setError('当前控制面未宣告「网络配置档案」写入能力');
        return null;
      }
      setPending('activate');
      setError(null);
      setNotice(null);
      try {
        const result = await activateNetworkProfile(id, expectedRevision);
        const profileName =
          result.catalog.profiles.find((item) => item.id === id)?.name ??
          result.snapshot.networkName;
        setNotice(`已切换到「${profileName}」（网络标识 ${result.snapshot.networkName}）。${result.apply.note}`);
        return result;
      } catch (err) {
        setError(messageOf(err));
        return null;
      } finally {
        setPending(null);
        notifyProfilesChanged();
      }
    },
    [canWrite],
  );

  const update = useCallback(
    async (id: string, request: Omit<NetworkProfileUpdateRequest, 'confirm'>) => {
      if (!canWrite) {
        setError('当前控制面未宣告「网络配置档案」写入能力');
        return null;
      }
      setPending('update');
      setError(null);
      setNotice(null);
      try {
        const result = await updateNetworkProfile(id, { ...request, confirm: true });
        setNotice(
          result.apply
            ? `已保存档案「${result.profile.name}」：${result.apply.note}`
            : `已更新未激活档案「${result.profile.name}」，当前正在运行的网络不受影响。`,
        );
        return result;
      } catch (err) {
        setError(messageOf(err));
        return null;
      } finally {
        setPending(null);
        notifyProfilesChanged();
      }
    },
    [canWrite],
  );

  const disable = useCallback(
    async (id: string) => {
      if (!canWrite) {
        setError('当前控制面未宣告「网络配置档案」写入能力');
        return false;
      }
      setPending('deactivate');
      setError(null);
      setNotice(null);
      try {
        await deactivateNetworkProfile(id);
        setNotice('已禁用网络：本机已退出该网络并停止组网，档案保留，可随时重新切换启用。');
        return true;
      } catch (err) {
        setError(messageOf(err));
        return false;
      } finally {
        setPending(null);
        notifyProfilesChanged();
      }
    },
    [canWrite],
  );

  return {
    catalog: query.data,
    query,
    canWrite,
    pending,
    error,
    notice,
    clearMessages,
    create,
    remove,
    clearOrphan,
    activate,
    update,
    disable,
    reload: query.reload,
  };
}
