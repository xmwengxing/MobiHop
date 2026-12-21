//! N3：临时协助会话的读取与「断开 / 轮换 / 结束」操作。
//!
//! 全部走真实控制 API；未知能力（未宣告 `invite.control`）时不可写。

import { useCallback, useEffect, useState } from 'react';
import {
  disconnectInviteGuest,
  endTemporaryNetwork,
  fetchInviteSessions,
  revokeInviteSession,
  rotateNetworkKey,
  unblockInviteGuest,
} from '../api/client';
import { useApi } from './useApi';
import { useCapabilities } from './useCapabilities';
import { notifyProfilesChanged } from './useNetworkProfiles';

export type InviteAction =
  | 'disconnect'
  | 'unblock'
  | 'revoke'
  | 'rotate'
  | 'end-temporary'
  | null;

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function useInviteSessions(readSessions = true) {
  const caps = useCapabilities();
  const query = useApi(() => readSessions ? fetchInviteSessions() : Promise.resolve(null), [readSessions]);
  const [pending, setPending] = useState<InviteAction>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const canWrite = caps.canWrite('invite.control');

  // 邀请会话没有推送通道：挂载期间每 8 秒拉一次，让新加入/离线的设备及时出现。
  useEffect(() => {
    if (!readSessions) return;
    const timer = window.setInterval(() => query.reload(), 8_000);
    return () => window.clearInterval(timer);
  }, [query.reload, readSessions]);

  const clearMessages = useCallback(() => {
    setError(null);
    setNotice(null);
  }, []);

  const run = useCallback(
    async (
      action: Exclude<InviteAction, null>,
      task: () => Promise<string>,
      touchedProfiles = false,
    ) => {
      if (!canWrite) {
        setError('当前控制面未宣告「临时协助与断开」能力');
        return false;
      }
      setPending(action);
      setError(null);
      setNotice(null);
      try {
        setNotice(await task());
        return true;
      } catch (err) {
        setError(messageOf(err));
        return false;
      } finally {
        setPending(null);
        query.reload();
        if (touchedProfiles) notifyProfilesChanged();
      }
    },
    [canWrite, query],
  );

  const disconnect = useCallback(
    (sessionId: string, nodeId: string) =>
      run(
        'disconnect',
        async () => (await disconnectInviteGuest(sessionId, nodeId)).message,
      ),
    [run],
  );

  const unblock = useCallback(
    (sessionId: string, nodeId: string) =>
      run('unblock', async () => (await unblockInviteGuest(sessionId, nodeId)).message),
    [run],
  );

  const revoke = useCallback(
    (sessionId: string) =>
      run('revoke', async () => {
        await revokeInviteSession(sessionId);
        return '已撤销邀请记录；已发送的链接未被作废，已连接的设备不会因此断开。';
      }),
    [run],
  );

  const rotateKey = useCallback(
    () => run('rotate', async () => (await rotateNetworkKey()).message),
    [run],
  );

  const endTemporary = useCallback(
    () =>
      run(
        'end-temporary',
        async () => (await endTemporaryNetwork()).message,
        true,
      ),
    [run],
  );

  return {
    sessions: query.error ? [] : query.data?.sessions ?? [],
    loading: query.loading,
    error: error ?? query.error,
    notice,
    pending,
    canWrite,
    clearMessages,
    reload: query.reload,
    disconnect,
    unblock,
    revoke,
    rotateKey,
    endTemporary,
  };
}
