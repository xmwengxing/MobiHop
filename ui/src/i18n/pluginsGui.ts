import { makeModuleTranslator } from './core.ts';
import { pluginsGuiZh } from './locales/zh-CN/pluginsGui.ts';
import { pluginsGuiEn } from './locales/en-US/pluginsGui.ts';

export const tPg = makeModuleTranslator(pluginsGuiZh, pluginsGuiEn);
