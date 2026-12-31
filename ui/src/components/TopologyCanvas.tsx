/**
 * `TopologyCanvas` —— 无界节点网格的 **Canvas 2D** 渲染引擎（两种模式共用）。
 *
 * 设计约束：
 * - 不引入 Three.js / ReactFlow 等重型图形库，只用原生 Canvas 2D；
 * - 适配高 DPI（`devicePixelRatio`）与深/浅双主题（`--mhop-canvas-*` 令牌在首次绘制与
 *   主题切换时读取并缓存，不逐帧读取，避免 60fps 下反复触发样式计算）；
 * - **智能帧率**：页面隐藏 0fps；空闲 12fps（减少动态 1fps）；有脉冲/实时流量/拖拽/悬停时 60fps；
 * - **真实跳点与诚实降级**：区分直连 / 对等中继（经 `nextHop` 二跳）/ 专用中继（经 Relay Hub），
 *   仅在后端返回真实逐对端 `txBps`/`rxBps` 时渲染双向流光与边上 `↑/↓` 速率胶囊，绝不编造假数字；
 * - `mini` 模式保持只读紧凑（支持悬停浮层，不加拖拽或专业开关）；`full` 模式支持拖拽、缩放平移、
 *   点击节点或连线查看诊断。
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { PeerInfo } from '../api/types';
import { peerDisplayName, peerPath, peerPathKind } from '../api/peers';
import { prefersReducedMotion, subscribeReducedMotion } from './motion';
import { readThemeToken, subscribeThemeChange } from '../theme/theme';
import { useI18n, type Locale } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

/** 一条流光：沿「本机 ↔ 目标节点」的连线飞行。 */
export interface TopologyPulse {
  /** 稳定 id（去重 + React key，不参与绘制）。 */
  id: string;
  /** 目标节点 nodeId。 */
  to: string;
  /** `traffic` 青色（普通流量）/ `agent` 紫色（跨机 RPC）。 */
  kind: 'traffic' | 'agent';
  /** 生成时刻（`Date.now()`）；用于计算飞行进度。 */
  bornAt: number;
}

/** 选中的连线对象（`full` 模式点击连线时回调）。 */
export interface TopologyEdgeSelection {
  peer: PeerInfo;
  pathTier: 'direct' | 'peer-relay' | 'relay' | 'unknown';
  viaLabel: string;
  txBps: number | null;
  rxBps: number | null;
}

/** 虚拟中继枢纽展示信息（来自 `/api/v1/status` 或 WS `stats`）。 */
export interface TopologyRelayInfo {
  name?: string | null;
  limitMbps?: number | null;
  degraded?: boolean;
}

interface TopologyCanvasProps {
  /** `mini` 用于快速面板（只读），`full` 用于 WebUI 主视图（可交互）。 */
  mode: 'mini' | 'full';
  /** 节点列表（含本机）。 */
  peers: PeerInfo[];
  /** 本机 nodeId（决定中心节点）。 */
  localId: string | null;
  /** 流光事件；空数组且无实时流量时进入 12fps 空闲呼吸。 */
  pulses?: TopologyPulse[];
  /** 画布高度（CSS 像素）；`mini` 默认 200，`full` 默认 460。 */
  height?: number | string;
  /** 点击节点回调（`full` 模式用于打开详情）。 */
  onSelect?: (peer: PeerInfo) => void;
  /** 点击连线回调（`full` 模式用于打开链路诊断）。 */
  onSelectEdge?: (edge: TopologyEdgeSelection) => void;
  /** 当前选中的节点 ID（高亮外环）。 */
  selectedId?: string | null;
  /** 是否显示图例（默认 `full` 显示）。 */
  showLegend?: boolean;
  /** 是否在边中点显示 `↑/↓` 实时速率胶囊（默认 `full` 开启，无真实数据时自动隐藏）。 */
  showRates?: boolean;
  /** 是否展开虚拟 Relay Hub 枢纽节点（默认开启）。 */
  showRelayHub?: boolean;
  /** 是否叠加智能体`0x07` 通道脉冲与退化告警（默认开启）。 */
  showAgentLayer?: boolean;
  /** 中继名称、限速上限与健康态（P2-2）。 */
  relayInfo?: TopologyRelayInfo | null;
  /** 当前活跃出口节点 ID（P0-6）。 */
  exitNodeId?: string | null;
  /** 本机节点的强调色与字形（来自网络配置档案的「节点图标」）。 */
  /** 本机节点档案强调色、图标 id 与备用字形（来自激活的网络配置档案）。 */
  localAccent?: { color: string; glyph: string; icon?: string };
  /** 本机实际监听地址（拓扑内只做简易端口展示；完整对照在概览/网络管理卡片）。 */
  localListen?: { udp?: string | null; tcp?: string | null } | null;
  /** 本机是否已创建/加入网络；`false` 时本机节点下显示真实状态提示而非默认占位 IP。 */
  networkConfigured?: boolean;
}

const RELAY_HUB_ID = '__mhop_relay_hub__';
const PULSE_LIFE = 1100;
const IDLE_FRAME_MS = 1000 / 12;
const ACTIVE_FRAME_MS = 1000 / 60;

interface CanvasPalette {
  grid: string;
  linkDirect: string;
  linkPeerRelay: string;
  linkRelay: string;
  linkDegraded: string;
  /** 跨网段（L3 不通）却控制面直连的边：琥珀色，不得画成青色直连。 */
  linkL3Blocked: string;
  linkDown: string;
  nodeUp: string;
  nodeDown: string;
  nodeRing: string;
  nodeRingHover: string;
  label: string;
  labelLocal: string;
  labelDown: string;
  meta: string;
  glyph: string;
  pulseTraffic: string;
  pulseAgent: string;
  tx: string;
  rx: string;
  warn: string;
  danger: string;
  pillBg: string;
  pillBorder: string;
  localFallback: string;
}

function readPalette(): CanvasPalette {
  return {
    grid: readThemeToken('--mhop-canvas-grid', 'rgba(34, 211, 238, 0.06)'),
    linkDirect: readThemeToken('--mhop-canvas-link-direct', 'rgba(34, 211, 238, 0.5)'),
    linkPeerRelay: readThemeToken('--mhop-canvas-link-peer-relay', 'rgba(56, 189, 248, 0.65)'),
    linkRelay: readThemeToken('--mhop-canvas-link-relay', 'rgba(167, 139, 250, 0.55)'),
    linkDegraded: readThemeToken('--mhop-canvas-link-degraded', 'rgba(239, 68, 68, 0.85)'),
    linkL3Blocked: readThemeToken('--mhop-canvas-link-l3-blocked', 'rgba(245, 158, 11, 0.9)'),
    linkDown: readThemeToken('--mhop-canvas-link-down', 'rgba(71, 85, 105, 0.45)'),
    nodeUp: readThemeToken('--mhop-canvas-node-up', '#22d3ee'),
    nodeDown: readThemeToken('--mhop-canvas-node-down', '#475569'),
    nodeRing: readThemeToken('--mhop-canvas-node-ring', 'rgba(148, 163, 184, 0.28)'),
    nodeRingHover: readThemeToken('--mhop-canvas-node-ring-hover', 'rgba(34, 211, 238, 0.85)'),
    label: readThemeToken('--mhop-canvas-label', '#e2e8f0'),
    labelLocal: readThemeToken('--mhop-canvas-label-local', '#f5d0fe'),
    labelDown: readThemeToken('--mhop-canvas-label-down', '#94a3b8'),
    meta: readThemeToken('--mhop-canvas-meta', 'rgba(148, 163, 184, 0.8)'),
    glyph: readThemeToken('--mhop-canvas-glyph', 'rgba(15, 23, 42, 0.92)'),
    pulseTraffic: readThemeToken('--mhop-flow-traffic', '#06B6D4'),
    pulseAgent: readThemeToken('--mhop-canvas-agent', '#C084FC'),
    tx: readThemeToken('--mhop-canvas-tx', '#06b6d4'),
    rx: readThemeToken('--mhop-canvas-rx', '#10b981'),
    warn: readThemeToken('--mhop-canvas-warn', '#f59e0b'),
    danger: readThemeToken('--mhop-canvas-danger', '#ef4444'),
    pillBg: readThemeToken('--mhop-canvas-pill-bg', 'rgba(10, 16, 30, 0.9)'),
    pillBorder: readThemeToken('--mhop-canvas-pill-border', 'rgba(148, 163, 184, 0.28)'),
    localFallback: readThemeToken('--mhop-canvas-local-fallback', '#e879f9'),
  };
}

function nodeLabel(peer: PeerInfo, locale: Locale, maxLen = 12): string {
  const name = peerDisplayName(peer, tNet('net.topo.unnamedDevice', undefined, locale));
  return name.length > maxLen ? `${name.slice(0, maxLen - 1)}…` : name;
}

function formatBpsShort(bps: number): string {
  if (bps <= 0) return '0';
  if (bps >= 1e9) return `${(bps / 1e9).toFixed(1)}G`;
  if (bps >= 1e6) return `${(bps / 1e6).toFixed(1)}M`;
  if (bps >= 1e3) return `${(bps / 1e3).toFixed(0)}K`;
  return `${Math.round(bps)}b`;
}

function pathLabelText(tier: ReturnType<typeof peerPath>, locale: Locale): string {
  if (tier === 'direct') return tNet('net.topo.path.directP2p', undefined, locale);
  if (tier === 'peer-relay') return tNet('net.topo.path.peerRelay', undefined, locale);
  if (tier === 'relay') return tNet('net.topo.path.relayFwd', undefined, locale);
  return tNet('net.topo.path.unknown', undefined, locale);
}

/** 把状态快照里的监听地址转换为拓扑组件所需形态（快速面板不直接出现 TCP 专业字段）。 */
export function localListenFromStatus(status?: {
  udpListen?: string | null;
  tcpListen?: string | null;
} | null) {
  return status ? { udp: status.udpListen ?? null, tcp: status.tcpListen ?? null } : null;
}

/** 从 `host:port` / `[ipv6]:port` 中提取端口部分（供拓扑内简易端口标签使用）。 */
function listenPortOf(addr?: string | null): string | null {
  const trimmed = addr?.trim();
  if (!trimmed) return null;
  const index = trimmed.lastIndexOf(':');
  const port = index >= 0 ? trimmed.slice(index + 1) : trimmed;
  return port || null;
}

interface LayoutEntry {
  nx: number;
  ny: number;
  peer?: PeerInfo;
  isLocal?: boolean;
  isHub?: boolean;
}

/** 分层极坐标布局：本机居中、直连内环、对等中继对齐下一跳、Relay Hub 独立置于中继扇区。 */
function useLayeredLayout(peers: PeerInfo[], localId: string | null, showRelayHub: boolean) {
  return useMemo(() => {
    const local = peers.find((p) => p.nodeId === localId) ?? null;
    const remotes = peers.filter((p) => p.nodeId !== localId);
    const positions = new Map<string, LayoutEntry>();
    if (local) positions.set(local.nodeId, { nx: 0, ny: 0, peer: local, isLocal: true });

    // 跨网段（L3 不通）对端：**既不是直连也不是中继** —— 后端对它报
    // `pathTier="unknown"`，任何直连 / 中继解读都是编造。单独放一段弧。
    const l3BlockedPeers = remotes.filter((p) => p.up && p.subnetMismatch);
    const directPeers = remotes.filter((p) => p.up && !p.subnetMismatch && peerPathKind(p).tier === 'direct');
    const peerRelayPeers = remotes.filter((p) => p.up && !p.subnetMismatch && peerPathKind(p).tier === 'peer-relay');
    const relayPeers = remotes.filter((p) => p.up && !p.subnetMismatch && peerPathKind(p).tier === 'relay');
    const otherPeers = remotes.filter((p) => !p.up || (!p.subnetMismatch && peerPathKind(p).tier === 'unknown'));
    const hasHub = showRelayHub && relayPeers.length > 0;

    // 1. 直连节点：分布在左/上/右下弧
    directPeers.forEach((peer, i) => {
      const span = hasHub ? Math.PI * 1.15 : Math.PI * 1.65;
      const start = -Math.PI * 0.92;
      const t = directPeers.length === 1 ? 0.42 : i / Math.max(1, directPeers.length - 1);
      const angle = start + t * span;
      const radius = i % 2 === 0 ? 0.72 : 0.88;
      positions.set(peer.nodeId, {
        nx: Math.cos(angle) * radius,
        ny: Math.sin(angle) * radius * 0.82,
        peer,
      });
    });

    // 2. 对等中继节点：对齐其 nextHop 外侧
    peerRelayPeers.forEach((peer, i) => {
      const hop = peer.nextHop ? positions.get(peer.nextHop) : undefined;
      const baseAngle = hop ? Math.atan2(hop.ny, hop.nx) : -Math.PI * 0.25;
      const angle = baseAngle + (i % 2 === 0 ? 0.34 : -0.34) * (1 + Math.floor(i / 2) * 0.4);
      positions.set(peer.nodeId, {
        nx: Math.cos(angle) * 1.06,
        ny: Math.sin(angle) * 0.92,
        peer,
      });
    });

    // 3. 专用/CF 中继枢纽与经中继节点
    if (hasHub) {
      const hubX = 0.5;
      const hubY = 0.28;
      positions.set(RELAY_HUB_ID, { nx: hubX, ny: hubY, isHub: true });
      relayPeers.forEach((peer, i) => {
        const offset = relayPeers.length === 1 ? 0 : (i / (relayPeers.length - 1) - 0.5) * 1.1;
        const angle = 0.2 + offset;
        positions.set(peer.nodeId, {
          nx: hubX + Math.cos(angle) * 0.58,
          ny: hubY + Math.sin(angle) * 0.54,
          peer,
        });
      });
    } else {
      relayPeers.forEach((peer, i) => {
        const angle = 0.2 + i * 0.48;
        positions.set(peer.nodeId, {
          nx: Math.cos(angle) * 0.92,
          ny: Math.sin(angle) * 0.82,
          peer,
        });
      });
    }

    // 4. 离线 / 待探测节点：左下外环
    otherPeers.forEach((peer, i) => {
      const angle = Math.PI * 0.68 + i * 0.32;
      positions.set(peer.nodeId, {
        nx: Math.cos(angle) * 0.94,
        ny: Math.sin(angle) * 0.82,
        peer,
      });
    });

    // 5. 跨网段对端：左侧独立弧段（与直连内环拉开距离，一眼看出「不是直连」）
    l3BlockedPeers.forEach((peer, i) => {
      const angle = Math.PI * 0.82 + i * 0.2;
      positions.set(peer.nodeId, {
        nx: Math.cos(angle) * 1.04,
        ny: Math.sin(angle) * 0.88,
        peer,
      });
    });

    return { positions, local, hasHub };
  }, [peers, localId, showRelayHub]);
}

interface PixelNode {
  x: number;
  y: number;
  r: number;
  peer?: PeerInfo;
  isLocal?: boolean;
  isHub?: boolean;
}

interface DrawnEdge {
  id: string;
  peer?: PeerInfo;
  isHubTrunk?: boolean;
  a: PixelNode;
  b: PixelNode;
  tier: ReturnType<typeof peerPath>;
  /** 控制面直连但跨网段（L3 不通）：边必须画成琥珀虚线，并写明原因。 */
  l3Blocked: boolean;
  degraded: boolean;
  txBps: number | null;
  rxBps: number | null;
  bend: number;
  viaLabel: string;
}

function edgeControlPoint(a: { x: number; y: number }, b: { x: number; y: number }, bend: number) {
  const mx = (a.x + b.x) / 2;
  const my = (a.y + b.y) / 2;
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const len = Math.hypot(dx, dy) || 1;
  return { x: mx - (dy / len) * bend, y: my + (dx / len) * bend };
}

function quadPoint(
  p0: { x: number; y: number },
  cp: { x: number; y: number },
  p1: { x: number; y: number },
  t: number,
) {
  const mt = 1 - t;
  return {
    x: mt * mt * p0.x + 2 * mt * t * cp.x + t * t * p1.x,
    y: mt * mt * p0.y + 2 * mt * t * cp.y + t * t * p1.y,
  };
}

function distToSegment(
  px: number,
  py: number,
  a: { x: number; y: number },
  b: { x: number; y: number },
) {
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const l2 = dx * dx + dy * dy;
  if (l2 === 0) return Math.hypot(px - a.x, py - a.y);
  const t = Math.max(0, Math.min(1, ((px - a.x) * dx + (py - a.y) * dy) / l2));
  return Math.hypot(px - (a.x + t * dx), py - (a.y + t * dy));
}

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
) {
  const radius = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + radius, y);
  ctx.arcTo(x + w, y, x + w, y + h, radius);
  ctx.arcTo(x + w, y + h, x, y + h, radius);
  ctx.arcTo(x, y + h, x, y, radius);
  ctx.arcTo(x, y, x + w, y, radius);
  ctx.closePath();
}

function drawHexagon(ctx: CanvasRenderingContext2D, x: number, y: number, r: number) {
  ctx.beginPath();
  for (let i = 0; i < 6; i += 1) {
    const a = (Math.PI / 3) * i - Math.PI / 6;
    const px = x + Math.cos(a) * r;
    const py = y + Math.sin(a) * r;
    if (i === 0) ctx.moveTo(px, py);
    else ctx.lineTo(px, py);
  }
  ctx.closePath();
}

/**
 * 在 Canvas 节点圆内绘制与 `PROFILE_ICONS` 一一对应的矢量设备图标，
 * 让档案里选的设备图标在 full / mini 拓扑里都能清晰辨识（不再只是一个圆点或字体乱码）。
 */
function drawProfileVectorIcon(
  ctx: CanvasRenderingContext2D,
  iconId: string,
  cx: number,
  cy: number,
  r: number,
  color: string,
) {
  ctx.save();
  ctx.translate(cx, cy);
  ctx.strokeStyle = color;
  ctx.fillStyle = color;
  ctx.lineWidth = Math.max(1.2, r * 0.22);
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';

  const s = r;
  switch (iconId) {
    case 'desktop': {
      // 显示器屏幕 + 支架底座
      drawRoundedRect(ctx, -s * 0.85, -s * 0.68, s * 1.7, s * 1.05, s * 0.16);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(0, s * 0.37);
      ctx.lineTo(0, s * 0.72);
      ctx.moveTo(-s * 0.48, s * 0.72);
      ctx.lineTo(s * 0.48, s * 0.72);
      ctx.stroke();
      break;
    }
    case 'server': {
      // 双层机架 + 状态灯
      drawRoundedRect(ctx, -s * 0.8, -s * 0.72, s * 1.6, s * 0.58, s * 0.14);
      ctx.stroke();
      drawRoundedRect(ctx, -s * 0.8, s * 0.14, s * 1.6, s * 0.58, s * 0.14);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(-s * 0.45, -s * 0.43, s * 0.1, 0, Math.PI * 2);
      ctx.arc(-s * 0.45, s * 0.43, s * 0.1, 0, Math.PI * 2);
      ctx.fill();
      break;
    }
    case 'phone': {
      // 竖屏手机 + 底部指示点
      drawRoundedRect(ctx, -s * 0.48, -s * 0.85, s * 0.96, s * 1.7, s * 0.2);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(0, s * 0.55, s * 0.09, 0, Math.PI * 2);
      ctx.fill();
      break;
    }
    case 'tablet': {
      // 宽屏平板 + 底部指示点
      drawRoundedRect(ctx, -s * 0.68, -s * 0.82, s * 1.36, s * 1.64, s * 0.18);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(0, s * 0.54, s * 0.09, 0, Math.PI * 2);
      ctx.fill();
      break;
    }
    case 'router': {
      // 底部机身 + 顶部双天线
      drawRoundedRect(ctx, -s * 0.82, s * 0.05, s * 1.64, s * 0.62, s * 0.16);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(-s * 0.42, s * 0.05);
      ctx.lineTo(-s * 0.55, -s * 0.72);
      ctx.moveTo(s * 0.42, s * 0.05);
      ctx.lineTo(s * 0.55, -s * 0.72);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(-s * 0.4, s * 0.36, s * 0.09, 0, Math.PI * 2);
      ctx.arc(0, s * 0.36, s * 0.09, 0, Math.PI * 2);
      ctx.fill();
      break;
    }
    case 'nas': {
      // 双盘位 NAS 盒
      drawRoundedRect(ctx, -s * 0.82, -s * 0.62, s * 1.64, s * 1.24, s * 0.18);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(-s * 0.82, s * 0.05);
      ctx.lineTo(s * 0.82, s * 0.05);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(s * 0.46, s * 0.34, s * 0.1, 0, Math.PI * 2);
      ctx.arc(s * 0.14, s * 0.34, s * 0.1, 0, Math.PI * 2);
      ctx.fill();
      break;
    }
    case 'home': {
      // 屋顶 + 房体
      ctx.beginPath();
      ctx.moveTo(-s * 0.85, -s * 0.05);
      ctx.lineTo(0, -s * 0.78);
      ctx.lineTo(s * 0.85, -s * 0.05);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(-s * 0.58, -s * 0.18);
      ctx.lineTo(-s * 0.58, s * 0.72);
      ctx.lineTo(s * 0.58, s * 0.72);
      ctx.lineTo(s * 0.58, -s * 0.18);
      ctx.stroke();
      break;
    }
    case 'office': {
      // Wi-Fi 信号弧 + 圆点
      ctx.beginPath();
      ctx.arc(0, s * 0.42, s * 0.13, 0, Math.PI * 2);
      ctx.fill();
      ctx.beginPath();
      ctx.arc(0, s * 0.42, s * 0.55, -Math.PI * 0.78, -Math.PI * 0.22);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(0, s * 0.42, s * 0.95, -Math.PI * 0.78, -Math.PI * 0.22);
      ctx.stroke();
      break;
    }
    case 'cloud': {
      // 云朵轮廓
      ctx.beginPath();
      ctx.moveTo(-s * 0.52, s * 0.46);
      ctx.lineTo(s * 0.56, s * 0.46);
      ctx.arc(s * 0.48, s * 0.12, s * 0.34, Math.PI * 0.5, -Math.PI * 0.45, true);
      ctx.arc(0, -s * 0.12, s * 0.44, -Math.PI * 0.15, -Math.PI * 0.95, true);
      ctx.arc(-s * 0.48, s * 0.14, s * 0.32, -Math.PI * 0.6, Math.PI * 0.5, true);
      ctx.closePath();
      ctx.stroke();
      break;
    }
    case 'iot': {
      // 无线射频同心波
      ctx.beginPath();
      ctx.arc(0, 0, s * 0.16, 0, Math.PI * 2);
      ctx.fill();
      ctx.beginPath();
      ctx.arc(0, 0, s * 0.52, -Math.PI * 0.35, Math.PI * 0.35);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(0, 0, s * 0.52, Math.PI * 0.65, Math.PI * 1.35);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(0, 0, s * 0.86, -Math.PI * 0.32, Math.PI * 0.32);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(0, 0, s * 0.86, Math.PI * 0.68, Math.PI * 1.32);
      ctx.stroke();
      break;
    }
    case 'code': {
      // </> 代码尖括号
      ctx.beginPath();
      ctx.moveTo(-s * 0.36, -s * 0.42);
      ctx.lineTo(-s * 0.8, 0);
      ctx.lineTo(-s * 0.36, s * 0.42);
      ctx.moveTo(s * 0.36, -s * 0.42);
      ctx.lineTo(s * 0.8, 0);
      ctx.lineTo(s * 0.36, s * 0.42);
      ctx.moveTo(s * 0.12, -s * 0.52);
      ctx.lineTo(-s * 0.12, s * 0.52);
      ctx.stroke();
      break;
    }
    case 'game': {
      // 手柄机身 + 十字键与按键
      drawRoundedRect(ctx, -s * 0.85, -s * 0.44, s * 1.7, s * 0.92, s * 0.36);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(-s * 0.52, 0.02 * s);
      ctx.lineTo(-s * 0.18, 0.02 * s);
      ctx.moveTo(-s * 0.35, -s * 0.15);
      ctx.lineTo(-s * 0.35, s * 0.19);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(s * 0.32, -s * 0.08, s * 0.09, 0, Math.PI * 2);
      ctx.arc(s * 0.5, s * 0.1, s * 0.09, 0, Math.PI * 2);
      ctx.fill();
      break;
    }
    case 'shield': {
      // 安全盾牌
      ctx.beginPath();
      ctx.moveTo(0, -s * 0.82);
      ctx.lineTo(s * 0.7, -s * 0.48);
      ctx.lineTo(s * 0.7, s * 0.08);
      ctx.quadraticCurveTo(s * 0.62, s * 0.62, 0, s * 0.84);
      ctx.quadraticCurveTo(-s * 0.62, s * 0.62, -s * 0.7, s * 0.08);
      ctx.lineTo(-s * 0.7, -s * 0.48);
      ctx.closePath();
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(-s * 0.24, s * 0.02);
      ctx.lineTo(-s * 0.05, s * 0.22);
      ctx.lineTo(s * 0.3, -s * 0.16);
      ctx.stroke();
      break;
    }
    case 'laptop':
    default: {
      // 笔记本屏幕 + 键盘底座
      drawRoundedRect(ctx, -s * 0.68, -s * 0.62, s * 1.36, s * 0.96, s * 0.14);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(-s * 0.92, s * 0.56);
      ctx.lineTo(s * 0.92, s * 0.56);
      ctx.stroke();
      break;
    }
  }

  ctx.restore();
}

type HitResult =
  | { type: 'node' | 'hub'; id: string; node: PixelNode; sx: number; sy: number }
  | { type: 'edge'; id: string; edge: DrawnEdge; sx: number; sy: number };

interface HoverTip {
  x: number;
  y: number;
  title: string;
  badge: string;
  // 徽标色调：`warn` = 琥珀（跨网段 / 不可用），缺省为青色。
  badgeTone?: 'warn';
  rows: Array<{ k: string; v: string }>;
}

export function TopologyCanvas({
  mode,
  peers,
  localId,
  pulses = [],
  height,
  onSelect,
  onSelectEdge,
  selectedId = null,
  showLegend,
  showRates,
  showRelayHub = true,
  showAgentLayer = true,
  relayInfo = null,
  exitNodeId = null,
  localAccent,
  localListen,
  networkConfigured,
}: TopologyCanvasProps) {
  const { locale } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const { positions, local } = useLayeredLayout(peers, localId, showRelayHub);

  const [hovered, setHovered] = useState<{ type: 'node' | 'edge' | 'hub'; id: string } | null>(null);
  const [hoverTip, setHoverTip] = useState<HoverTip | null>(null);
  const [zoom, setZoom] = useState(1);

  const zoomRef = useRef(1);
  const panRef = useRef({ x: 0, y: 0 });
  const dragged = useRef(false);
  const dragRef = useRef<{
    kind: 'node' | 'pan';
    id?: string;
    startX: number;
    startY: number;
    origX: number;
    origY: number;
  } | null>(null);
  const offsetsRef = useRef(new Map<string, { dx: number; dy: number }>());
  const sizeRef = useRef({ w: 0, h: 0 });
  const pixelRef = useRef(new Map<string, PixelNode>());
  const edgesRef = useRef<DrawnEdge[]>([]);
  const pulsesRef = useRef<TopologyPulse[]>([]);
  const paletteRef = useRef<CanvasPalette | null>(null);
  const drawFrameRef = useRef<((now: number) => void) | null>(null);
  const hoveredRef = useRef<{ type: 'node' | 'edge' | 'hub'; id: string } | null>(null);
  const reducedMotionRef = useRef(prefersReducedMotion());

  const small = mode === 'mini';
  const ratesVisible = showRates ?? !small;
  const canvasHeight = height ?? (small ? 264 : 440);
  const legendVisible = showLegend ?? !small;
  const listenUdpPort = listenPortOf(localListen?.udp);
  const listenTcpPort = listenPortOf(localListen?.tcp);
  const listenOverlay = listenUdpPort || listenTcpPort
    ? `${tn('net.listen.title')} · ${tNet('net.topo.canvas.listenShort', {
        udp: listenUdpPort ?? tn('net.topo.canvas.unreported'),
        tcp: listenTcpPort ?? tn('net.topo.canvas.disabled'),
      }, locale)}`
    : null;
  // 只要有在线对端就保持活动帧率：迷你拓扑与完整控制台共用同一套链路存活
  // 活动点（无逐对端实测流量时只示意链路存活，不伪造速率数字）。
  const hasLivePerPeerTraffic = useMemo(
    () => peers.some((p) => p.nodeId !== localId && p.up),
    [peers, localId],
  );
  const hasLiveTrafficRef = useRef(hasLivePerPeerTraffic);
  hasLiveTrafficRef.current = hasLivePerPeerTraffic;

  useEffect(() => {
    zoomRef.current = zoom;
    if (!document.hidden) drawFrameRef.current?.(performance.now());
  }, [zoom]);

  useEffect(() => {
    reducedMotionRef.current = prefersReducedMotion();
    return subscribeReducedMotion((reduced) => {
      reducedMotionRef.current = reduced;
      if (!document.hidden) drawFrameRef.current?.(performance.now());
    });
  }, []);

  useEffect(
    () =>
      subscribeThemeChange(() => {
        // 令牌在主题变化时才重新读取并缓存；清空缓存后由下一帧按新主题重建。
        paletteRef.current = readPalette();
        if (!document.hidden) drawFrameRef.current?.(performance.now());
      }),
    [],
  );

  useEffect(() => {
    const now = Date.now();
    pulsesRef.current = [
      ...new Map([...pulsesRef.current, ...pulses].map((pulse) => [pulse.id, pulse])).values(),
    ]
      .filter((p) => now - p.bornAt < PULSE_LIFE)
      .slice(-120);
    if (pulses.length > 0 && !document.hidden) drawFrameRef.current?.(performance.now());
  }, [pulses]);

  useEffect(() => {
    hoveredRef.current = hovered;
  }, [hovered]);

  const drawFrame = useCallback(
    (now: number) => {
      const canvas = canvasRef.current;
      const ctx = canvas?.getContext('2d');
      if (!canvas || !ctx) return;
      const { w, h } = sizeRef.current;
      if (w === 0 || h === 0) return;

      const palette = (paletteRef.current ??= readPalette());
      const dpr = canvas.width / Math.max(1, w);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);

      // 背景细网格：所有横竖线合并为一条路径一次 stroke，减少每帧绘制调用。
      ctx.strokeStyle = palette.grid;
      ctx.lineWidth = 1;
      const gap = small ? 22 : 30;
      ctx.beginPath();
      for (let x = gap; x < w; x += gap) {
        ctx.moveTo(x + 0.5, 0);
        ctx.lineTo(x + 0.5, h);
      }
      for (let y = gap; y < h; y += gap) {
        ctx.moveTo(0, y + 0.5);
        ctx.lineTo(w, y + 0.5);
      }
      ctx.stroke();

      const cx = w / 2;
      const cy = h / 2;
      const spreadX = Math.min(w * (small ? 0.34 : 0.37), small ? 190 : 320);
      const spreadY = Math.min(h * (small ? 0.34 : 0.37), small ? 92 : 175);
      const nodeR = small ? 8 : 14;
      const reduced = reducedMotionRef.current;
      const breathe = reduced ? 1 : 1 + Math.sin(now / 900) * 0.05;

      ctx.save();
      if (!small) {
        ctx.translate(cx + panRef.current.x, cy + panRef.current.y);
        ctx.scale(zoomRef.current, zoomRef.current);
        ctx.translate(-cx, -cy);
      }

      // 1. 计算像素坐标
      const pixel = new Map<string, PixelNode>();
      positions.forEach((entry, id) => {
        const offset = small ? undefined : offsetsRef.current.get(id);
        pixel.set(id, {
          x: cx + entry.nx * spreadX + (offset?.dx ?? 0),
          y: cy + entry.ny * spreadY + (offset?.dy ?? 0),
          r: entry.isLocal ? nodeR * 1.28 : entry.isHub ? nodeR * 1.12 : nodeR,
          peer: entry.peer,
          isLocal: entry.isLocal,
          isHub: entry.isHub,
        });
      });
      pixelRef.current = pixel;

      const localPixel = local ? pixel.get(local.nodeId) : null;
      const hubPixel = pixel.get(RELAY_HUB_ID) ?? null;

      // 2. 构建逻辑边（支持真实二跳与 Relay Hub 中转）
      const edges: DrawnEdge[] = [];
      let hubTx = 0;
      let hubRx = 0;
      let hubHasRate = false;
      let hubDegraded = Boolean(relayInfo?.degraded);

      pixel.forEach((node, id) => {
        if (!localPixel || !node.peer || node.isLocal || node.isHub) return;
        const kind = peerPathKind(node.peer);
        // 跨网段对端：后端报 `pathTier="unknown"`（不能当直连，也不能当中继），
        // 这条边必须降级成琥珀虚线并写明原因。
        const l3Blocked = !kind.l3Reachable;
        const tier = l3Blocked ? 'unknown' : peerPath(node.peer);
        // 档位未知的对端不画边；但跨网段对端**要**画（画成琥珀虚线并写明「L3 不通」）。
        if (tier === 'unknown' && !l3Blocked) return;
        const degraded = showAgentLayer && node.peer.agentPathTier === 'degraded';
        const txBps = node.peer.up ? (node.peer.txBps ?? null) : null;
        const rxBps = node.peer.up ? (node.peer.rxBps ?? null) : null;

        if (tier === 'peer-relay' && node.peer.nextHop && pixel.has(node.peer.nextHop)) {
          const hop = pixel.get(node.peer.nextHop)!;
          const hopName = hop.peer ? nodeLabel(hop.peer, locale, 16) : node.peer.nextHop.slice(0, 8);
          edges.push({
            id,
            peer: node.peer,
            a: hop,
            b: node,
            tier,
            l3Blocked: false,
            degraded,
            txBps,
            rxBps,
            bend: 14,
            viaLabel: tNet('net.topo.canvas.viaPeer', { hop: hopName, target: nodeLabel(node.peer, locale, 16) }, locale),
          });
        } else if (tier === 'relay' && hubPixel) {
          if (txBps != null || rxBps != null) {
            hubHasRate = true;
            hubTx += txBps ?? 0;
            hubRx += rxBps ?? 0;
          }
          if (degraded) hubDegraded = true;
          edges.push({
            id,
            peer: node.peer,
            a: hubPixel,
            b: node,
            tier,
            l3Blocked: false,
            degraded,
            txBps,
            rxBps,
            bend: 10,
            viaLabel: tNet('net.topo.canvas.viaRelay', {
              relay: relayInfo?.name || tNet('net.topo.canvas.relayDefault', undefined, locale),
              target: nodeLabel(node.peer, locale, 16),
            }, locale),
          });
        } else {
          edges.push({
            id,
            peer: node.peer,
            a: localPixel,
            b: node,
            tier,
            l3Blocked,
            degraded,
            txBps,
            rxBps,
            bend: 0,
            viaLabel: l3Blocked
              ? tNet('net.topo.canvas.viaBlocked', {
                  target: nodeLabel(node.peer, locale, 16),
                  label: tNet('net.topo.l3Blocked', undefined, locale),
                }, locale)
              : tier === 'direct'
                ? tNet('net.topo.canvas.viaDirect', { target: nodeLabel(node.peer, locale, 16) }, locale)
                : tNet('net.topo.canvas.viaRelay', {
                    relay: tNet('net.topo.canvas.relayDefault', undefined, locale),
                    target: nodeLabel(node.peer, locale, 16),
                  }, locale),
          });
        }
      });

      if (hubPixel && localPixel) {
        edges.unshift({
          id: RELAY_HUB_ID,
          isHubTrunk: true,
          a: localPixel,
          b: hubPixel,
          tier: 'relay',
          l3Blocked: false,
          degraded: hubDegraded,
          txBps: hubHasRate ? hubTx : null,
          rxBps: hubHasRate ? hubRx : null,
          bend: -10,
          viaLabel: tNet('net.topo.canvas.viaHub', {
            relay: relayInfo?.name || tNet('net.topo.canvas.relayHub', undefined, locale),
          }, locale),
        });
      }
      edgesRef.current = edges;

      // 3. 绘制连线 + 双向实时流光粒子 + 边中点速率胶囊
      for (const edge of edges) {
        const isSel = !small && selectedId === edge.id;
        const isHov = hoveredRef.current?.type === 'edge' && hoveredRef.current.id === edge.id;
        const total = (edge.txBps ?? 0) + (edge.rxBps ?? 0);
        const bwWidth =
          total > 0 ? Math.min(3.8, Math.max(1.4, (Math.log10(total) - 4.0) * 0.85)) : 1.3;
        const cp = edgeControlPoint(edge.a, edge.b, edge.bend);

        const strokeColor =
          edge.peer && !edge.peer.up
            ? palette.linkDown
            : edge.degraded
              ? palette.linkDegraded
              : edge.l3Blocked
                ? palette.linkL3Blocked
                : edge.tier === 'relay'
                  ? palette.linkRelay
                  : edge.tier === 'peer-relay'
                    ? palette.linkPeerRelay
                    : palette.linkDirect;

        ctx.save();
        ctx.strokeStyle = strokeColor;
        ctx.lineWidth = (small ? Math.min(2.2, bwWidth * 0.78) : bwWidth) + (isSel || isHov ? 1.1 : 0);
        if (edge.tier !== 'direct' || edge.degraded || edge.l3Blocked) {
          // 跨网段用**静态**点划线（表示「不通」），不参与流光动画。
          ctx.setLineDash(edge.l3Blocked ? [2, 5] : edge.degraded ? [6, 5] : [5, 4]);
          if (!reduced && !edge.l3Blocked) ctx.lineDashOffset = -((now / 55) % 9);
        }
        ctx.beginPath();
        ctx.moveTo(edge.a.x, edge.a.y);
        ctx.quadraticCurveTo(cp.x, cp.y, edge.b.x, edge.b.y);
        ctx.stroke();
        ctx.restore();

        // 真实双向流光粒子（仅在有真实 >0 速率且未开启减少动态时渲染）
        if (!reduced && (!edge.peer || edge.peer.up)) {
          const drawStream = (bps: number | null, color: string, dir: 1 | -1, alpha = 1) => {
            if (!bps || bps <= 0) return;
            const count = Math.min(3, Math.max(1, Math.floor(Math.log10(bps) - 4.4)));
            const speed =
              0.00026 + Math.min(0.00065, Math.log10(Math.max(1e4, bps)) * 0.000075);
            const dx = edge.b.x - edge.a.x;
            const dy = edge.b.y - edge.a.y;
            const len = Math.hypot(dx, dy) || 1;
            const lane = (small ? 2.0 : 2.5) * dir;
            for (let i = 0; i < count; i += 1) {
              let t = (now * speed + i / count) % 1;
              if (dir < 0) t = 1 - t;
              const pt = quadPoint(edge.a, cp, edge.b, t);
              const px = pt.x - (dy / len) * lane;
              const py = pt.y + (dx / len) * lane;
              ctx.save();
              ctx.globalAlpha = alpha;
              ctx.fillStyle = color;
              ctx.shadowColor = color;
              ctx.shadowBlur = small ? 6 : 9;
              ctx.beginPath();
              ctx.arc(px, py, small ? 2.2 : 2.7, 0, Math.PI * 2);
              ctx.fill();
              ctx.restore();
            }
          };
          const hasMeasuredFlow = (edge.txBps ?? 0) > 0 || (edge.rxBps ?? 0) > 0;
          if (!edge.l3Blocked && !hasMeasuredFlow) {
            // 无逐对端速率时仍给在线连接线低对比的活动点（迷你 + 完整控制台一致）：
            // 只表示链路存活，不伪造速率数字（速率胶囊/设备列表在无实测时本来就不显示）。
            const dotAlpha = small ? 0.35 : 0.3;
            drawStream(1000, palette.tx, 1, dotAlpha);
            drawStream(1000, palette.rx, -1, dotAlpha);
          } else {
            drawStream(edge.txBps, palette.tx, 1);
            drawStream(edge.rxBps, palette.rx, -1);
          }
        }

        //智能体 0x07 退化告警点（D-P2-06）
        if (edge.degraded && !edge.isHubTrunk) {
          const mid = quadPoint(edge.a, cp, edge.b, 0.5);
          ctx.save();
          ctx.fillStyle = palette.danger;
          ctx.beginPath();
          ctx.arc(mid.x, mid.y, small ? 4 : 6, 0, Math.PI * 2);
          ctx.fill();
          ctx.fillStyle = '#ffffff';
          ctx.font = 'bold 8px sans-serif';
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.fillText('!', mid.x, mid.y + 0.5);
          ctx.restore();
        } else if (
          !small &&
          ratesVisible &&
          !edge.isHubTrunk &&
          (edge.txBps != null || edge.rxBps != null) &&
          total > 0
        ) {
          // 边中点实时 ↑/↓ 速率胶囊（仅在有真实逐对端速率时绘制）
          const mid = quadPoint(edge.a, cp, edge.b, 0.5);
          const sTx = `↑${formatBpsShort(edge.txBps ?? 0)}`;
          const sRx = `↓${formatBpsShort(edge.rxBps ?? 0)}`;
          ctx.save();
          ctx.font = '600 9.5px "JetBrains Mono", "Cascadia Code", monospace';
          const wTx = ctx.measureText(sTx).width;
          const wRx = ctx.measureText(sRx).width;
          const pw = wTx + wRx + 18;
          const ph = 17;
          drawRoundedRect(ctx, mid.x - pw / 2, mid.y - ph / 2, pw, ph, 8.5);
          ctx.fillStyle = palette.pillBg;
          ctx.fill();
          ctx.strokeStyle = isSel || isHov ? palette.tx : palette.pillBorder;
          ctx.lineWidth = isSel || isHov ? 1.3 : 1;
          ctx.stroke();
          ctx.textBaseline = 'middle';
          ctx.textAlign = 'left';
          ctx.fillStyle = palette.tx;
          ctx.fillText(sTx, mid.x - pw / 2 + 6, mid.y + 0.5);
          ctx.fillStyle = palette.rx;
          ctx.fillText(sRx, mid.x - pw / 2 + 12 + wTx, mid.y + 0.5);
          ctx.restore();
        }

        // 跨网段对端：边上直接写明「L3 不通」（与速率胶囊错开，避免重叠）。
        // 这条边**不是**直连，必须一眼可辨。
        if (edge.l3Blocked && !small) {
          const mid = quadPoint(edge.a, cp, edge.b, 0.5);
          const dx = edge.b.x - edge.a.x;
          const dy = edge.b.y - edge.a.y;
          const len = Math.hypot(dx, dy) || 1;
          const lx = mid.x - (dy / len) * 15;
          const ly = mid.y + (dx / len) * 15;
          const text = tNet('net.topo.l3BlockedShort', undefined, locale);
          ctx.save();
          ctx.font = '700 8.5px "JetBrains Mono", monospace';
          const pw = ctx.measureText(text).width + 9;
          drawRoundedRect(ctx, lx - pw / 2, ly - 6.5, pw, 13, 4);
          ctx.fillStyle = palette.pillBg;
          ctx.fill();
          ctx.strokeStyle = palette.linkL3Blocked;
          ctx.lineWidth = 1;
          ctx.stroke();
          ctx.fillStyle = palette.linkL3Blocked;
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.fillText(text, lx, ly + 0.5);
          ctx.restore();
        }
      }

      // 4. 事件驱动流光脉冲（智能体 RPC 紫色 / 普通流量青色）
      const wallTime = Date.now();
      pulsesRef.current = pulsesRef.current.filter(
        (pulse) => wallTime - pulse.bornAt < PULSE_LIFE && (showAgentLayer || pulse.kind !== 'agent'),
      );
      for (const pulse of pulsesRef.current) {
        const target = pixel.get(pulse.to);
        if (!localPixel || !target) continue;
        const t = (wallTime - pulse.bornAt) / PULSE_LIFE;
        const eased = t < 0 ? 0 : t > 1 ? 1 : t;
        const from = pulse.kind === 'agent' ? target : localPixel;
        const to = pulse.kind === 'agent' ? localPixel : target;
        const position = reduced ? 0.5 : eased;
        const radius = from === to ? from.r + 7 * position : 0;
        const x = from.x + (to.x - from.x) * position + radius;
        const y = from.y + (to.y - from.y) * position;
        const color = pulse.kind === 'agent' ? palette.pulseAgent: palette.pulseTraffic;
        const fade = 1 - Math.abs(eased - 0.5) * 1.6;
        ctx.save();
        ctx.globalAlpha = reduced ? 0.9 : Math.max(0, fade);
        ctx.fillStyle = color;
        if (!reduced) {
          ctx.shadowColor = color;
          ctx.shadowBlur = small ? 8 : 14;
        }
        ctx.beginPath();
        ctx.arc(x, y, small ? 2.2 : 3.4, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      }

      // 5. 虚拟 Relay Hub（六边形）
      if (hubPixel) {
        const isHov = hoveredRef.current?.type === 'hub';
        const col = hubDegraded ? palette.danger : palette.linkRelay;
        ctx.save();
        drawHexagon(ctx, hubPixel.x, hubPixel.y, hubPixel.r);
        ctx.fillStyle = palette.pillBg;
        ctx.fill();
        ctx.strokeStyle = col;
        ctx.lineWidth = isHov ? 2.4 : 1.7;
        if (!reduced) {
          ctx.shadowColor = col;
          ctx.shadowBlur = small ? 6 : 12;
        }
        ctx.stroke();
        ctx.restore();

        ctx.save();
        ctx.fillStyle = col;
        ctx.font = `700 ${small ? 7.5 : 9.5}px "JetBrains Mono", monospace`;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText('RLY', hubPixel.x, hubPixel.y + 0.5);
        if (!small) {
          const hubTitle = relayInfo?.name
            ? relayInfo.name.length > 16
              ? `${relayInfo.name.slice(0, 15)}…`
              : relayInfo.name
            : tNet('net.topo.canvas.relayHub', undefined, locale);
          ctx.fillStyle = palette.label;
          ctx.font = '600 10px "JetBrains Mono", sans-serif';
          ctx.fillText(hubTitle, hubPixel.x, hubPixel.y + hubPixel.r + 13);
          if (relayInfo?.limitMbps != null) {
            ctx.fillStyle = hubDegraded ? palette.danger : palette.meta;
            ctx.font = '9px "JetBrains Mono", monospace';
            const loadText = hubHasRate
              ? `${((hubTx + hubRx) / 1e6).toFixed(1)} / ${relayInfo.limitMbps.toFixed(0)} Mbps`
              : tNet('net.topo.canvas.hubLoad', { limit: relayInfo.limitMbps.toFixed(1) }, locale);
            ctx.fillText(loadText, hubPixel.x, hubPixel.y + hubPixel.r + 25);
          }
        }
        ctx.restore();
      }

      // 6. 节点与角色徽标
      pixel.forEach((node, id) => {
        if (node.isHub || !node.peer) return;
        const isLocal = Boolean(node.isLocal);
        const isHover = hoveredRef.current?.type === 'node' && hoveredRef.current.id === id;
        const isSel = !small && selectedId === id;
        const up = node.peer.up;
        const isExit = Boolean(exitNodeId && exitNodeId === id);
        const localColor = localAccent?.color ?? palette.localFallback;
        const remoteColor = !isLocal && up && node.peer.profileColor && /^#[0-9a-f]{6}$/i.test(node.peer.profileColor)
          ? node.peer.profileColor
          : null;
        const fill = isLocal
          ? localColor
          : !up
            ? palette.nodeDown
            : node.peer.agentPathTier === 'degraded' && showAgentLayer
              ? palette.danger
              : remoteColor ?? palette.nodeUp;

        ctx.save();
        if (up || isLocal) {
          ctx.shadowColor = fill;
          ctx.shadowBlur = small ? 7 : 15;
        }
        ctx.beginPath();
        ctx.arc(node.x, node.y, node.r * (isLocal ? breathe : 1), 0, Math.PI * 2);
        ctx.fillStyle = fill;
        ctx.globalAlpha = up || isLocal ? 0.95 : 0.5;
        ctx.fill();
        ctx.restore();

        // 节点内部图形：本机使用激活档案的设备矢量图标，已连接的远端使用其签名描述符宣告的
        // 档案图标；未宣告/离线时仍按角色标 EX / GW / AI。
        const remoteIcon = !isLocal && up ? node.peer.profileIcon ?? null : null;
        const innerGlyph = isLocal
          ? localAccent?.glyph ?? 'M'
          : isExit
            ? 'EX'
            : node.peer.isGateway
              ? 'GW'
              : node.peer.agentTools.length > 0
                ? 'AI'
                : null;
        if (isLocal && localAccent?.icon) {
          drawProfileVectorIcon(ctx, localAccent.icon, node.x, node.y, node.r * 0.62, palette.glyph);
        } else if (remoteIcon) {
          drawProfileVectorIcon(ctx, remoteIcon, node.x, node.y, node.r * 0.62, palette.glyph);
        } else if (innerGlyph) {
          ctx.save();
          ctx.fillStyle = palette.glyph;
          ctx.font = `700 ${small ? 7.5 : 10.5}px "JetBrains Mono", monospace`;
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.fillText(innerGlyph, node.x, node.y + 0.5);
          ctx.restore();
        }

        // 外环（选中 / 悬停 / 名称冲突或跨网段告警 / 本机档案配色光环）
        const hasWarn = Boolean(node.peer.aliasConflict || (!isLocal && node.peer.subnetMismatch));
        ctx.save();
        ctx.beginPath();
        ctx.arc(node.x, node.y, node.r + (isHover || isSel ? 5 : 3), 0, Math.PI * 2);
        if (!isLocal && node.peer.subnetMismatch) {
          ctx.setLineDash([4, 3]);
        }
        ctx.strokeStyle = hasWarn
          ? palette.warn
          : isLocal && localAccent?.color
            ? localAccent.color
            : remoteColor
              ? remoteColor
              : isHover || isSel
                ? palette.nodeRingHover
                : palette.nodeRing;
        ctx.lineWidth = isHover || isSel || hasWarn || isLocal ? 1.8 : 1;
        ctx.stroke();
        ctx.restore();

        // 智能体通道（0x07）实测路径标记：只要图层开启且该对端有遥测，就画出紫色虚环，
        // 不依赖瞬时可用的 RPC 脉冲，确保图层开关始终有可见效果。
        if (!small && showAgentLayer && !isLocal && up && node.peer.agentPathTier) {
          ctx.save();
          ctx.beginPath();
          ctx.arc(node.x, node.y, node.r + 7, 0, Math.PI * 2);
          ctx.setLineDash([3, 2]);
          ctx.strokeStyle = node.peer.agentPathTier === 'degraded' ? palette.danger : palette.pulseAgent;
          ctx.lineWidth = 1.4;
          ctx.stroke();
          ctx.restore();
        }

        // full 模式右上角微型角色标签
        if (!small) {
          const badges: Array<{ text: string; color: string }> = [];
          if (!isLocal && node.peer.subnetMismatch) badges.push({ text: tNet('net.topo.subnetBadge', undefined, locale), color: palette.warn });
          if (isExit) badges.push({ text: 'EXIT', color: palette.rx });
          if (node.peer.isGateway) badges.push({ text: 'GW', color: palette.linkPeerRelay });
          if (!isLocal && node.peer.agentTools.length > 0) {
            badges.push({ text: `AI·${node.peer.agentTools.length}`, color: palette.pulseAgent});
          }
          if (node.peer.aliasConflict) badges.push({ text: tNet('net.topo.aliasConflictBadge', undefined, locale), color: palette.warn });
          if (badges.length > 0) {
            let by = node.y - node.r + 1;
            const bx = node.x + node.r + 5;
            ctx.save();
            ctx.font = '700 8.5px "JetBrains Mono", sans-serif';
            for (const badge of badges.slice(0, 2)) {
              const bw = ctx.measureText(badge.text).width + 8;
              drawRoundedRect(ctx, bx, by - 6.5, bw, 13, 4);
              ctx.fillStyle = palette.pillBg;
              ctx.fill();
              ctx.strokeStyle = badge.color;
              ctx.lineWidth = 1;
              ctx.stroke();
              ctx.fillStyle = badge.color;
              ctx.textAlign = 'left';
              ctx.textBaseline = 'middle';
              ctx.fillText(badge.text, bx + 4, by + 0.5);
              by += 15;
            }
            ctx.restore();
          }
        }

        // 标签与延迟/丢包元信息
        ctx.save();
        ctx.fillStyle = isLocal ? palette.labelLocal : up ? palette.label : palette.labelDown;
        ctx.font = `${small ? 9.5 : 11}px "JetBrains Mono", "Cascadia Code", monospace`;
        ctx.textAlign = 'center';
        ctx.fillText(nodeLabel(node.peer, locale), node.x, node.y + node.r + (small ? 11 : 16));
        if (!small) {
          const meta = isLocal
            ? networkConfigured === false
              ? tNet('net.topo.networkUnconfiguredCell', undefined, locale)
              : node.peer.virtualIpv4 ?? node.peer.virtualIpv6 ?? tNet('net.topo.canvas.unassigned', undefined, locale)
            : !up
              ? tNet('net.topo.detail.offline', undefined, locale)
              : node.peer.rttMs == null
                ? tNet('net.topo.missing', undefined, locale)
                : node.peer.lossRate != null && node.peer.lossRate >= 0.01
                  ? tNet('net.topo.canvas.lossMeta', { rtt: node.peer.rttMs, loss: (node.peer.lossRate * 100).toFixed(0) }, locale)
                  : `${node.peer.rttMs} ms`;
          ctx.fillStyle =
            up && node.peer.lossRate != null && node.peer.lossRate >= 0.05
              ? palette.danger
              : palette.meta;
          ctx.font = '9px "JetBrains Mono", monospace';
          ctx.fillText(meta, node.x, node.y + node.r + 28);
        }
        ctx.restore();
      });

      ctx.restore();
    },
    [
      local,
      small,
      positions,
      localAccent,
      networkConfigured,
      selectedId,
      ratesVisible,
      showAgentLayer,
      relayInfo,
      exitNodeId,
      locale,
    ],
  );

  useEffect(() => {
    drawFrameRef.current = drawFrame;
  }, [drawFrame]);

  useEffect(() => {
    const canvas = canvasRef.current;
    const wrap = wrapRef.current;
    if (!canvas || !wrap) return;

    const resize = () => {
      const rect = wrap.getBoundingClientRect();
      const w = Math.max(1, Math.round(rect.width));
      const h = Math.max(1, Math.round(rect.height));
      sizeRef.current = { w, h };
      const dpr = Math.min(3, window.devicePixelRatio || 1);
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      canvas.style.width = `${w}px`;
      canvas.style.height = `${h}px`;
      if (!document.hidden) drawFrame(performance.now());
    };
    resize();
    const observer = new ResizeObserver(resize);
    observer.observe(wrap);

    let raf = 0;
    let lastDraw = 0;

    const loop = (now: number) => {
      if (document.visibilityState !== 'visible') {
        raf = 0;
        return;
      }
      const active =
        pulsesRef.current.length > 0 ||
        hasLiveTrafficRef.current ||
        dragRef.current !== null ||
        hoveredRef.current !== null;
      const minGap = active && !reducedMotionRef.current
        ? ACTIVE_FRAME_MS
        : reducedMotionRef.current
          ? 1000
          : IDLE_FRAME_MS;
      if (now - lastDraw >= minGap) {
        drawFrame(now);
        lastDraw = now;
      }
      raf = requestAnimationFrame(loop);
    };

    const start = () => {
      if (raf === 0) raf = requestAnimationFrame(loop);
    };
    const onVisibility = () => {
      if (document.visibilityState === 'visible') start();
      else if (raf !== 0) {
        cancelAnimationFrame(raf);
        raf = 0;
      }
    };
    start();
    document.addEventListener('visibilitychange', onVisibility);

    return () => {
      observer.disconnect();
      document.removeEventListener('visibilitychange', onVisibility);
      if (raf !== 0) cancelAnimationFrame(raf);
    };
  }, [drawFrame]);

  const toWorld = useCallback(
    (sx: number, sy: number) => {
      if (small) return { x: sx, y: sy };
      const { w, h } = sizeRef.current;
      return {
        x: (sx - w / 2 - panRef.current.x) / zoomRef.current + w / 2,
        y: (sy - h / 2 - panRef.current.y) / zoomRef.current + h / 2,
      };
    },
    [small],
  );

  const hitTest = useCallback(
    (clientX: number, clientY: number): HitResult | null => {
      const canvas = canvasRef.current;
      if (!canvas) return null;
      const rect = canvas.getBoundingClientRect();
      const sx = clientX - rect.left;
      const sy = clientY - rect.top;
      const pt = toWorld(sx, sy);

      let foundNode: HitResult | null = null;
      let best = Infinity;
      pixelRef.current.forEach((node, id) => {
        const d = Math.hypot(node.x - pt.x, node.y - pt.y);
        if (d <= node.r + 10 && d < best) {
          best = d;
          foundNode = { type: node.isHub ? 'hub' : 'node', id, node, sx, sy };
        }
      });
      if (foundNode) return foundNode;

      if (!small) {
        for (const edge of edgesRef.current) {
          if (edge.isHubTrunk || !edge.peer) continue;
          const cp = edgeControlPoint(edge.a, edge.b, edge.bend);
          const mid = quadPoint(edge.a, cp, edge.b, 0.5);
          if (
            Math.hypot(mid.x - pt.x, mid.y - pt.y) < 32 ||
            distToSegment(pt.x, pt.y, edge.a, edge.b) < 9
          ) {
            return { type: 'edge' as const, id: edge.id, edge, sx, sy };
          }
        }
      }
      return null;
    },
    [small, toWorld],
  );

  const buildTooltip = useCallback(
    (hit: ReturnType<typeof hitTest>): HoverTip | null => {
      if (!hit) return null;
      const { w, h } = sizeRef.current;
      const x = Math.min(Math.max(8, hit.sx + 12), Math.max(8, w - 196));
      // 边浮层现在有 3~6 行，下边界要留够高度，否则会被画布裁掉。
      const y = Math.min(Math.max(8, hit.sy - 10), Math.max(8, h - 150));
      const l3BlockedLabel = tNet('net.topo.l3Blocked', undefined, locale);
      if (hit.type === 'hub') {
        return {
          x,
          y,
          title: relayInfo?.name || tNet('net.topo.canvas.relayHub', undefined, locale),
          badge: relayInfo?.degraded ? tNet('net.topo.canvas.hubAbnormal', undefined, locale) : tNet('net.topo.canvas.relayDefault', undefined, locale),
          rows: [
            ...(relayInfo?.limitMbps != null
              ? [{ k: tNet('net.topo.canvas.tipCap', undefined, locale), v: `${relayInfo.limitMbps.toFixed(1)} Mbps` }]
              : []),
            { k: tNet('net.topo.canvas.tipNote', undefined, locale), v: tNet('net.topo.canvas.tipHubDesc', undefined, locale) },
          ],
        };
      }
      if (hit.type === 'edge') {
        const p = hit.edge.peer!;
        const kind = peerPathKind(p);
        // 三行固定证据：控制面档位 / 0x07 实测档位 / L3 是否可达。
        // 不给这三行，用户只能从颜色猜链路状态 —— 那正是「标记与真实状态不一致」的来源。
        // ⚠️ 跨网段对端的控制面档位**不可信**（后端报 pathTier="unknown"），
        // 不得落回 `peerPath()` 的 relay 映射而显示成「中继」。
        const rows: Array<{ k: string; v: string }> = [
          { k: tNet('net.topo.canvas.tipCtrlTier', undefined, locale), v: kind.l3Reachable ? pathLabelText(peerPath(p), locale) : l3BlockedLabel },
          { k: tNet('net.topo.canvas.tipAgentTier', undefined, locale), v: p.agentPathTier ?? tNet('net.topo.missing', undefined, locale) },
          { k: tNet('net.topo.detail.l3', undefined, locale), v: kind.l3Reachable ? tNet('net.topo.detail.l3Ok', undefined, locale) : tNet('net.topo.detail.l3NoShort', undefined, locale) },
          { k: tNet('net.topo.detail.via', undefined, locale), v: hit.edge.viaLabel },
          { k: tNet('net.topo.detail.rttLoss', undefined, locale), v: `${p.rttMs == null ? '—' : `${p.rttMs} ms`} / ${p.lossRate == null ? '—' : `${(p.lossRate * 100).toFixed(1)}%`}` },
        ];
        if (hit.edge.txBps != null || hit.edge.rxBps != null) {
          rows.push({
            k: tNet('net.topo.canvas.tipTxRx', undefined, locale),
            v: `${formatBpsShort(hit.edge.txBps ?? 0)} / ${formatBpsShort(hit.edge.rxBps ?? 0)}`,
          });
        }
        return {
          x,
          y,
          title: tNet('net.topo.canvas.edgeTitle', { name: nodeLabel(p, locale, 16) }, locale),
          badge: hit.edge.l3Blocked ? l3BlockedLabel : pathLabelText(hit.edge.tier, locale),
          badgeTone: hit.edge.l3Blocked ? 'warn' : undefined,
          rows,
        };
      }
      const p = hit.node.peer!;
      const tier = peerPath(p);
      const kind = peerPathKind(p);
      const rows: Array<{ k: string; v: string }> = [
        {
          k: tNet('net.topo.canvas.tipVirtualIp', undefined, locale),
          v:
            hit.node.isLocal && networkConfigured === false
              ? tNet('net.topo.networkUnconfiguredCell', undefined, locale)
              : p.virtualIpv4 ?? p.virtualIpv6 ?? '—',
        },
      ];
      if (hit.node.isLocal) {
        const udpAddr = localListen?.udp?.trim();
        const tcpAddr = localListen?.tcp?.trim();
        if (udpAddr || tcpAddr) {
          rows.push({
            k: tNet('net.topo.canvas.tipLocalListen', undefined, locale),
            v: tNet('net.topo.canvas.tipListenFull', {
              udp: udpAddr || tNet('net.topo.canvas.unreported', undefined, locale),
              tcp: tcpAddr || tNet('net.topo.canvas.disabled', undefined, locale),
            }, locale),
          });
        }
      }
      if (!hit.node.isLocal) {
        rows.push({
          k: tNet('net.topo.detail.rttLoss', undefined, locale),
          v: `${p.rttMs == null ? tNet('net.topo.canvas.tipNone', undefined, locale) : `${p.rttMs} ms`} / ${p.lossRate == null ? '—' : `${(p.lossRate * 100).toFixed(1)}%`}`,
        });
        rows.push({
          k: tNet('net.topo.detail.l3', undefined, locale),
          v: kind.l3Reachable ? tNet('net.topo.detail.l3Ok', undefined, locale) : tNet('net.topo.detail.l3NoShort', undefined, locale),
        });
      }
      if (p.txBps != null || p.rxBps != null) {
        rows.push({
          k: tNet('net.topo.canvas.tipTxRx', undefined, locale),
          v: `${formatBpsShort(p.txBps ?? 0)} / ${formatBpsShort(p.rxBps ?? 0)}`,
        });
      }
      return {
        x,
        y,
        title: nodeLabel(p, locale, 16),
        badge: hit.node.isLocal
          ? tNet('net.topo.detail.local', undefined, locale)
          : !p.up
            ? tNet('net.topo.detail.offline', undefined, locale)
            : !kind.l3Reachable
              ? l3BlockedLabel
              : pathLabelText(tier, locale),
        badgeTone: !hit.node.isLocal && !kind.l3Reachable ? 'warn' : undefined,
        rows,
      };
    },
    [relayInfo, localListen, networkConfigured, locale],
  );

  const canDrag = !small;

  const resetView = () => {
    setZoom(1);
    panRef.current = { x: 0, y: 0 };
    offsetsRef.current.clear();
    if (!document.hidden) drawFrameRef.current?.(performance.now());
  };

  return (
    <div className="overflow-hidden rounded-lg border border-[var(--color-mhop-border)] bg-[var(--mhop-canvas-bg)]/80">
      <div ref={wrapRef} className="relative" style={{ height: canvasHeight }}>
        <canvas
          ref={canvasRef}
          role="img"
          aria-label={tn('net.topo.canvas.aria', { count: peers.length })}
          className={canDrag ? 'block cursor-grab active:cursor-grabbing touch-none' : 'block'}
          onPointerMove={(event) => {
            const drag = dragRef.current;
            const canvas = canvasRef.current;
            if (drag && canvas) {
              const rect = canvas.getBoundingClientRect();
              const sx = event.clientX - rect.left;
              const sy = event.clientY - rect.top;
              if (Math.hypot(sx - drag.startX, sy - drag.startY) > 4) dragged.current = true;
              if (drag.kind === 'node' && drag.id) {
                offsetsRef.current.set(drag.id, {
                  dx: drag.origX + (sx - drag.startX) / zoomRef.current,
                  dy: drag.origY + (sy - drag.startY) / zoomRef.current,
                });
              } else if (drag.kind === 'pan') {
                panRef.current = {
                  x: drag.origX + (sx - drag.startX),
                  y: drag.origY + (sy - drag.startY),
                };
              }
              setHoverTip(null);
              return;
            }
            const hit = hitTest(event.clientX, event.clientY);
            setHovered(hit ? { type: hit.type, id: hit.id } : null);
            setHoverTip(buildTooltip(hit));
          }}
          onPointerDown={(event) => {
            dragged.current = false;
            if (!canDrag || event.button !== 0) return;
            const canvas = canvasRef.current;
            if (!canvas) return;
            const rect = canvas.getBoundingClientRect();
            const sx = event.clientX - rect.left;
            const sy = event.clientY - rect.top;
            const hit = hitTest(event.clientX, event.clientY);
            if (hit && (hit.type === 'node' || hit.type === 'hub')) {
              const current = offsetsRef.current.get(hit.id) ?? { dx: 0, dy: 0 };
              dragRef.current = {
                kind: 'node',
                id: hit.id,
                startX: sx,
                startY: sy,
                origX: current.dx,
                origY: current.dy,
              };
              canvas.setPointerCapture(event.pointerId);
            } else if (!hit) {
              dragRef.current = {
                kind: 'pan',
                startX: sx,
                startY: sy,
                origX: panRef.current.x,
                origY: panRef.current.y,
              };
              canvas.setPointerCapture(event.pointerId);
            }
          }}
          onPointerUp={() => {
            dragRef.current = null;
          }}
          onPointerCancel={() => {
            dragRef.current = null;
          }}
          onPointerLeave={() => {
            setHovered(null);
            setHoverTip(null);
            dragRef.current = null;
          }}
          onWheel={(event) => {
            if (!canDrag) return;
            event.preventDefault();
            setZoom((z) => Math.max(0.65, Math.min(2, Number((z * (event.deltaY < 0 ? 1.08 : 0.92)).toFixed(2)))));
          }}
          onClick={(event) => {
            if (!canDrag || dragged.current) return;
            const hit = hitTest(event.clientX, event.clientY);
            if (!hit) return;
            if (hit.type === 'node' && hit.node.peer) onSelect?.(hit.node.peer);
            else if (hit.type === 'edge' && hit.edge.peer) {
              if (onSelectEdge) {
                onSelectEdge({
                  peer: hit.edge.peer,
                  pathTier: hit.edge.tier,
                  viaLabel: hit.edge.viaLabel,
                  txBps: hit.edge.txBps,
                  rxBps: hit.edge.rxBps,
                });
              } else {
                onSelect?.(hit.edge.peer);
              }
            }
          }}
        />

        {listenOverlay ? (
          <div
            role="note"
            aria-label={tn('net.listen.title')}
            className="pointer-events-none absolute left-2.5 top-2 z-[1] whitespace-nowrap text-[11px] leading-none text-slate-400"
          >
            {listenOverlay}
          </div>
        ) : null}

        {/* full 模式右下角轻量缩放/复位控制（满足 40px 触控基线） */}
        {canDrag ? (
          <div className="pointer-events-auto absolute right-2 bottom-2 flex items-center gap-1 rounded-lg border border-[var(--color-mhop-border)] bg-[var(--mhop-canvas-bg)]/90 p-1 backdrop-blur-sm">
            <button
              type="button"
              className="console-button !min-h-[34px] !px-2 text-xs"
              data-touch="compact"
              aria-label={tn('net.topo.canvas.zoomIn')}
              onClick={() => setZoom((z) => Math.min(2, Number((z * 1.15).toFixed(2))))}
            >
              ＋
            </button>
            <button
              type="button"
              className="console-button !min-h-[34px] !px-2 text-xs"
              data-touch="compact"
              aria-label={tn('net.topo.canvas.zoomOut')}
              onClick={() => setZoom((z) => Math.max(0.65, Number((z * 0.87).toFixed(2))))}
            >
              －
            </button>
            <button
              type="button"
              className="console-button !min-h-[34px] !px-2 text-xs"
              data-touch="compact"
              aria-label={tn('net.topo.canvas.resetAria')}
              onClick={resetView}
            >
              {tn('net.topo.canvas.reset')}
            </button>
          </div>
        ) : null}

        {/* 悬停只读微浮层（mini / full 共用） */}
        {hoverTip ? (
          <div
            role="status"
            className="pointer-events-none absolute z-10 w-[188px] rounded-lg border border-[var(--color-mhop-border)] bg-[var(--mhop-drawer-bg)]/95 px-2.5 py-2 text-[11px] shadow-lg backdrop-blur-sm"
            style={{ left: hoverTip.x, top: hoverTip.y }}
          >
            <div className="mb-1 flex items-center justify-between gap-1 font-semibold text-slate-100">
              <span className="truncate">{hoverTip.title}</span>
              <span className={`shrink-0 text-[10px] ${hoverTip.badgeTone === 'warn' ? 'text-amber-300' : 'text-cyan-300'}`}>{hoverTip.badge}</span>
            </div>
            <div className="space-y-0.5">
              {hoverTip.rows.map((row) => (
                <div key={row.k} className="flex items-center justify-between gap-2 text-slate-400">
                  <span>{row.k}</span>
                  <span className="truncate font-mono text-slate-200">{row.v}</span>
                </div>
              ))}
            </div>
          </div>
        ) : null}
      </div>

      {legendVisible ? (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-[var(--color-mhop-border)] px-3 py-2 text-[11px] text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <span aria-hidden="true" className="inline-block h-0.5 w-5 rounded bg-[var(--mhop-canvas-tx)]" />
            {tn('net.topo.canvas.legendDirect')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className="inline-block h-0.5 w-5 rounded"
              style={{
                backgroundImage:
                  'repeating-linear-gradient(90deg,var(--mhop-canvas-link-peer-relay) 0 5px,transparent 5px 9px)',
              }}
            />
            {tn('net.topo.canvas.legendPeerRelay')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className="inline-block h-0.5 w-5 rounded"
              style={{
                backgroundImage:
                  'repeating-linear-gradient(90deg,var(--mhop-canvas-link-relay) 0 5px,transparent 5px 9px)',
              }}
            />
            {tn('net.topo.canvas.legendRelay')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className="inline-block h-0.5 w-5 rounded"
              style={{
                backgroundImage:
                  'repeating-linear-gradient(90deg,var(--mhop-canvas-link-l3-blocked) 0 2px,transparent 2px 7px)',
              }}
            />
            {tn('net.topo.canvas.legendBlocked')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span aria-hidden="true" className="inline-block h-2 w-2 rounded-full bg-[var(--mhop-canvas-tx)]" />
            {tn('net.topo.canvas.legendTx')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span aria-hidden="true" className="inline-block h-2 w-2 rounded-full bg-[var(--mhop-canvas-rx)]" />
            {tn('net.topo.canvas.legendRx')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span aria-hidden="true" className="inline-block h-2 w-2 rounded-full bg-[var(--mhop-canvas-agent)]" />
           {tn('net.topo.canvas.legendAgent')}
          </span>
        </div>
      ) : null}
    </div>
  );
}
