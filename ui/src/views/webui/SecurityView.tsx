import {
  AclSimulatorCard,
  AgentPolicySimCard,
  ApprovalQueueCard,
  AuditIntegrityCard,
  AuthorizationPolicyCard,
  HostCallAuditCard,
  LocalAclEditorCard,
  Section,
  TrustModeCard,
} from '../../components';
import { useI18n, type MessageParams } from '../../i18n';
import { tAgents, type AgentsMessageKey } from '../../i18n/agents';
import { SandboxSecurityView } from '../SandboxSecurityView';

export function SecurityView({ tab = 'access' }: { tab?: string }) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  return <div className="space-y-3">
    {tab === 'access' ? <>
      <Section title={ta('security.title')} description={ta('security.desc')}>
        <div className="flex flex-wrap gap-x-2">
          <a className="console-link" href="#settings-access">{ta('security.linkTokens')}</a>
          <a className="console-link" href="#network-invites">{ta('security.linkInvites')}</a>
          <a className="console-link" href="#service-registration">{ta('security.linkRegistration')}</a>
          <a className="console-link" href="#plugins">{ta('security.linkPlugins')}</a>
        </div>
      </Section>
      <TrustModeCard />
      <LocalAclEditorCard />
      <AclSimulatorCard />
    </> : null}
    {tab === 'approvals' ? <>
      <ApprovalQueueCard />
      {/* E-5：授权策略唯一的 WebUI 写入口（原子写盘 + 热加载，不必重启节点）。 */}
      <AuthorizationPolicyCard />
      {/* F-2：改完策略先模拟一次再放心用（只读）。 */}
      <AgentPolicySimCard />
      <a className="console-link" href="#agents-tasks">{ta('security.linkTaskApprovals')}</a>
    </> : null}
    {tab === 'audit' ? <>
      <AuditIntegrityCard />
      <HostCallAuditCard />
    </> : null}
    <div hidden={tab !== 'sandbox' && tab !== 'audit'}><SandboxSecurityView tab={tab} /></div>
  </div>;
}
