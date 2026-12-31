import {
  AclSimulatorCard,
  ApprovalQueueCard,
  AuditIntegrityCard,
  AuthorizationPolicyCard,
  DeviceApprovalCard,
  DeviceRevocationCard,
  HostCallAuditCard,
  LocalAclEditorCard,
  Section,
  TrustModeCard,
} from '../../components';
import { AgentPolicySimCard } from '../../components/AgentOpsCards';
import { useDeviceAdmission } from '../../hooks/useDeviceAdmission';
import { useI18n, type MessageParams } from '../../i18n';
import { tAgents, type AgentsMessageKey } from '../../i18n/agents';
import { SandboxSecurityView } from '../SandboxSecurityView';

export function SecurityView({ tab = 'access' }: { tab?: string }) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const admission = useDeviceAdmission(tab === 'access');
  return <div className="space-y-3">
    {tab === 'access' ? <>
      <Section title={ta('security.title')} description={ta('security.desc')}>
        <div className="flex flex-wrap gap-x-2">
          <a className="console-link" href="#settings-access">{ta('security.linkTokens')}</a>
          <a className="console-link" href="#network-invites">{locale === 'zh-CN' ? '入网邀请链接与配对' : 'Invite links & pairing'}</a>
          <a className="console-link" href="#service-registration">{ta('security.linkRegistration')}</a>
          <a className="console-link" href="#plugins">{ta('security.linkPlugins')}</a>
        </div>
      </Section>
      <TrustModeCard />
      <Section
        id="security-device-admission"
        title={locale === 'zh-CN' ? '设备准入与密码学吊销' : 'Device Admission & Cryptographic Revocation'}
        description={locale === 'zh-CN'
          ? '准入策略切换、待批准新设备队列与按设备吊销统一在此管理；网络管理页仅保留入口指引，不重复写入。'
          : 'Admission policy, pending device approvals, and targeted revocation are managed here; the network page only links here.'}
      >
        <div className="grid gap-3 xl:grid-cols-2">
          <DeviceApprovalCard admission={admission} />
          <DeviceRevocationCard admission={admission} />
        </div>
      </Section>
      <LocalAclEditorCard />
      <AclSimulatorCard />
    </> : null}
    {tab === 'approvals' ? <>
      <ApprovalQueueCard />
      {/* E-5：授权策略唯一的 WebUI 写入口（原子写盘 + 热加载，不必重启节点）。 */}
      <AuthorizationPolicyCard />
      {/* F-2：改完策略先模拟一次再放心用（只读）。 */}
      <AgentPolicySimCard />
    </> : null}
    {tab === 'audit' ? <>
      <AuditIntegrityCard />
      <HostCallAuditCard />
    </> : null}
    {tab === 'sandbox' ? <SandboxSecurityView tab="sandbox" /> : null}
  </div>;
}
