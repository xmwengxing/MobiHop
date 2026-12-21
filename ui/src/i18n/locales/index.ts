/**
 * 简易双语字典注册表。
 *
 * 每个业务模块在 `locales/zh-CN/<mod>.ts` 定义中文真源（`as const`），
 * 对应的 `locales/en-US/<mod>.ts` 必须使用 `Record<keyof typeof <mod>Zh, string>`
 * 强制 TypeScript 在编译期校验：零漏翻、零多余键。
 */

import { registerLocaleCatalogs, type Locale, type MessageDict } from '../core';
import { commonZh } from './zh-CN/common';
import { commonEn } from './en-US/common';
import { navZh } from './zh-CN/nav';
import { navEn } from './en-US/nav';
import { networkZh } from './zh-CN/network';
import { networkEn } from './en-US/network';
import { agentsZh } from './zh-CN/agents';
import { agentsEn } from './en-US/agents';
import { pluginsGuiZh } from './zh-CN/pluginsGui';
import { pluginsGuiEn } from './en-US/pluginsGui';

export const zhMessages = {
  ...commonZh,
  ...navZh,
  ...networkZh,
  ...agentsZh,
  ...pluginsGuiZh,
} as const;

export type MessageKey = keyof typeof zhMessages;

export const enMessages: Record<MessageKey, string> = {
  ...commonEn,
  ...navEn,
  ...networkEn,
  ...agentsEn,
  ...pluginsGuiEn,
};

export const localeCatalogs: Record<Locale, MessageDict> = {
  'zh-CN': zhMessages,
  'en-US': enMessages,
};

registerLocaleCatalogs(localeCatalogs);
