/**
 * 网络配置档案的**设备图标与配色**目录（GUI / WebUI 共用）。
 *
 * 图标 id 必须与后端白名单 `mhop_rpc::profiles::PROFILE_ICONS` 一致：
 * 后端只保存 id（保证跨设备稳定），具体图形由前端决定。颜色是每份档案自选的
 * 强调色，用于档案头像、概览拓扑里的本机节点与设备列表。
 */

import {
  Cloud,
  Code2,
  Gamepad2,
  Home,
  Laptop,
  Monitor,
  Network,
  Radio,
  Server,
  ShieldCheck,
  Smartphone,
  Tablet,
  Wifi,
  HardDrive,
  type LucideIcon,
} from 'lucide-react';

import { readAppliedLocale } from '../i18n/core.ts';
import { commonZh } from '../i18n/locales/zh-CN/common.ts';
import { commonEn } from '../i18n/locales/en-US/common.ts';

export interface ProfileIconOption {
  id: string;
  label: string;
  Icon: LucideIcon;
  /** 在 Canvas 拓扑里画成单字符，避免为图标再引一套位图。 */
  glyph: string;
}

export function profileIconLabel(id: string): string {
  const key = `common.profileIcon.${id}` as keyof typeof commonZh;
  const dict = readAppliedLocale() === 'en-US' ? commonEn : commonZh;
  return dict[key] ?? id;
}

/** 内置设备图标（顺序即选择器里的展示顺序）。 */
export const PROFILE_ICONS: ProfileIconOption[] = [
  { id: 'laptop', label: '笔记本', Icon: Laptop, glyph: '⌘' },
  { id: 'desktop', label: '台式机', Icon: Monitor, glyph: '▭' },
  { id: 'server', label: '服务器', Icon: Server, glyph: '▤' },
  { id: 'phone', label: '手机', Icon: Smartphone, glyph: '▯' },
  { id: 'tablet', label: '平板', Icon: Tablet, glyph: '▭' },
  { id: 'router', label: '路由器', Icon: Network, glyph: '≋' },
  { id: 'nas', label: 'NAS', Icon: HardDrive, glyph: '⛁' },
  { id: 'home', label: '家庭', Icon: Home, glyph: '⌂' },
  { id: 'office', label: '办公', Icon: Wifi, glyph: '❖' },
  { id: 'cloud', label: '云', Icon: Cloud, glyph: '☁' },
  { id: 'iot', label: 'IoT', Icon: Radio, glyph: '◎' },
  { id: 'code', label: '开发', Icon: Code2, glyph: '@' },
  { id: 'game', label: '游戏', Icon: Gamepad2, glyph: '✦' },
  { id: 'shield', label: '安全', Icon: ShieldCheck, glyph: '⛨' },
];

const ICON_BY_ID = new Map(PROFILE_ICONS.map((item) => [item.id, item]));

/** 按 id 取图标（未知 id 回落到笔记本，绝不渲染空白）。 */
export function profileIcon(id: string | null | undefined): ProfileIconOption {
  const found = (id && ICON_BY_ID.get(id)) || PROFILE_ICONS[0];
  return { ...found, label: profileIconLabel(found.id) };
}

/** 可选强调色（与后端默认色板同一组，避免「系统分配色」和「用户选色」不一致）。 */
export const PROFILE_COLORS = [
  '#22d3ee',
  '#a855f7',
  '#f472b6',
  '#f97316',
  '#22c55e',
  '#eab308',
  '#60a5fa',
  '#94a3b8',
];
