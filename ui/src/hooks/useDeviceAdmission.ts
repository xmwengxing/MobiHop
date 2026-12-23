//! ADR-0022：按设备吊销的读取与操作。
//!
//! 全部走真实控制 API；未知能力（未宣告 `device.revoke`）时不可写。
//! **写入口唯一**：只有 WebUI 暴露吊销（专业操作会扩大访问边界，
//! 按「专业开关只进 WebUI」纪律不进快速面板）。

import { useCallback, useEffect, useRef, useState } from 'react';
import {
  approveDevice,
  fetchDeviceApprovals,
  fetchDeviceRevocations,
  rejectDevice,
  revokeDevice,
  setApprovalPolicy,
} from '../api/client';
import type { ApprovalInfo, RevocationInfo } from '../api/types';
import { useCapabilities } from './useCapabilities';
import { subscribeRefresh } from '../api/fallback';

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** 入网审批 + 定点吊销的控制状态（可由页面共享给多张卡片，避免重复轮询）。 */
export type DeviceAdmissionController = ReturnType<typeof useDeviceAdmission>;

export function useDeviceAdmission(poll = true) {
  const caps = useCapabilities();
  const [data, setData] = useState<RevocationInfo | null>(null);
  const [approvals, setApprovals] = useState<ApprovalInfo | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const canWrite = caps.canWrite('device.revoke');
  const canApprove = caps.canWrite('device.approval');
  const inFlightRef = useRef(false);

  const reload = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setLoading(true);
    try {
      // 两个端点各自失败不互相拖累：吊销账本不可用时审批队列仍应可见；
      // 但失败原因必须暴露到 error，不能像以前那样被 catch(() => null) 静默吞掉。
      const failures: string[] = [];
      const [revocations, approvalInfo] = await Promise.all([
        fetchDeviceRevocations().catch((err) => {
          failures.push(`吊销列表读取失败：${messageOf(err)}`);
          return null;
        }),
        fetchDeviceApprovals().catch((err) => {
          failures.push(`审批队列读取失败：${messageOf(err)}`);
          return null;
        }),
      ]);
      if (revocations) setData(revocations);
      if (approvalInfo) setApprovals(approvalInfo);
      setError(failures.length > 0 ? failures.join('；') : null);
    } finally {
      setLoading(false);
      inFlightRef.current = false;
    }
  }, []);

  useEffect(() => {
    if (!poll) return;
    void reload();
    const timer = window.setInterval(() => {
      if (!document.hidden) void reload();
    }, 8_000);
    const onVisibility = () => {
      if (!document.hidden) void reload();
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [reload, poll]);

  useEffect(() => {
    if (!poll) return;
    return subscribeRefresh(() => void reload());
  }, [poll, reload]);

  const revoke = useCallback(
    async (nodeId: string) => {
      if (!canWrite) {
        setError('当前控制面未宣告「按设备吊销」能力');
        return false;
      }
      setPending(true);
      setError(null);
      setNotice(null);
      try {
        const result = await revokeDevice(nodeId);
        setNotice(result.message);
        await reload();
        return true;
      } catch (err) {
        setError(messageOf(err));
        return false;
      } finally {
        setPending(false);
      }
    },
    [canWrite, reload],
  );

  return {
    revocations: data,
    approvals,
    loading,
    error,
    notice,
    pending,
    canWrite,
    canApprove,
    reload,
    revoke,
    approve: useCallback(
      async (nodeId: string, identityPubkey: string) => {
        if (!canApprove) {
          setError('当前控制面未宣告「入网审批」能力');
          return false;
        }
        setPending(true);
        setError(null);
        setNotice(null);
        try {
          const result = await approveDevice(nodeId, identityPubkey);
          setNotice(result.message);
          await reload();
          return true;
        } catch (err) {
          setError(messageOf(err));
          return false;
        } finally {
          setPending(false);
        }
      },
      [canApprove, reload],
    ),
    reject: useCallback(
      async (nodeId: string) => {
        if (!canApprove) {
          setError('当前控制面未宣告「入网审批」能力');
          return false;
        }
        setPending(true);
        setError(null);
        setNotice(null);
        try {
          const result = await rejectDevice(nodeId);
          setNotice(result.message);
          await reload();
          return true;
        } catch (err) {
          setError(messageOf(err));
          return false;
        } finally {
          setPending(false);
        }
      },
      [canApprove, reload],
    ),
    switchPolicy: useCallback(
      async (policy: 'auto' | 'manual') => {
        if (!canApprove) {
          setError('当前控制面未宣告「入网审批」能力');
          return false;
        }
        setPending(true);
        setError(null);
        setNotice(null);
        try {
          const result = await setApprovalPolicy(policy);
          setNotice(result.message);
          await reload();
          return true;
        } catch (err) {
          setError(messageOf(err));
          return false;
        } finally {
          setPending(false);
        }
      },
      [canApprove, reload],
    ),
    clearMessages: useCallback(() => {
      setError(null);
      setNotice(null);
    }, []),
  };
}
