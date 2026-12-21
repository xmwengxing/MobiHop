import { makeModuleTranslator } from './core.ts';
import { agentsZh } from './locales/zh-CN/agents.ts';
import { agentsEn } from './locales/en-US/agents.ts';

export const tAgents = makeModuleTranslator(agentsZh, agentsEn);
export type AgentsMessageKey = keyof typeof agentsZh;
