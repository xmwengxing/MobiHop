import { makeModuleTranslator, type Locale, type MessageParams } from './core.ts';
import { networkZh } from './locales/zh-CN/network.ts';
import { networkEn } from './locales/en-US/network.ts';

export type NetworkKey = keyof typeof networkZh;
export const tNet = makeModuleTranslator(networkZh, networkEn);
export type { Locale, MessageParams };
