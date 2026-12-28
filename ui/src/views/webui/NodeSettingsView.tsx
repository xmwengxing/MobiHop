import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { ApiError, fetchNodeConfig, fetchPlugins, fetchRelayRegistry, fetchStatus, rollbackNodeConfig, saveNodeConfig, validateNodeConfig } from '../../api/client';
import { openPluginStandaloneWindow } from '../../desktop/shell';
import { downloadText } from '../../api/doctor';
import { bumpRefreshVersion } from '../../api/fallback';
import { configDraft, describeConfigApply, exportConfig, importConfig, needsRestart, rebaseConfigDraft, updateFromDraft, type NodeConfigDraft } from '../../api/nodeConfig';
import type { NodeConfigSnapshot, NodeConfigValidation, RelayRegistrySnapshot, StatusSnapshot } from '../../api/types';
import { InfoTip, MultiInstancesPanel, NetworkPanel, NodeRestartingCard, Section, StateBanner, useConfirm } from '../../components';
import type { DraftBannerControls, ProfileSelectionState } from '../../components/NetworkProfiles';
import { useApi } from '../../hooks/useApi';
import { useCapabilities } from '../../hooks/useCapabilities';
import { useNodeRestarting } from '../../hooks/useNodeRestarting';
import { useUnsavedChanges } from '../../hooks/useUnsavedChanges';
import { notifyProfilesChanged } from '../../hooks/useNetworkProfiles';
import { formatDateTime, formatTime, useI18n } from '../../i18n';
import { tNet, type NetworkKey } from '../../i18n/network.ts';

const BUTTON = 'console-button';
type DraftSession = { base: NodeConfigSnapshot; form: NodeConfigDraft };

export function NodeSettingsView({ tab = 'profiles' }: { tab?: string }) {
  const { locale, t } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const config = useApi(fetchNodeConfig);
  const status = useApi(fetchStatus);
  const relayRegistry = useApi(fetchRelayRegistry);
  const caps = useCapabilities();
  const restarting = useNodeRestarting();
  const [confirm, confirmDialog] = useConfirm();
  const [draft, setDraft] = useState<DraftSession | null>(null);
  const [validation, setValidation] = useState<NodeConfigValidation | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [conflict, setConflict] = useState(false);
  const [rebased, setRebased] = useState(false);
  const [busy, setBusy] = useState(false);
  const [selection, setSelection] = useState<ProfileSelectionState | null>(null);
  const fileInput = useRef<HTMLInputElement | null>(null);
  /** 已经展示过的节点配置版本：只有新出现的版本才允许把草稿重放上去。 */
  const seenRevisions = useRef(new Set<string>());

  const current = config.data;
  const base = draft?.base ?? current;
  const form = draft?.form ?? (current ? configDraft(current) : null);
  const dirty = !!draft && JSON.stringify(draft.form) !== JSON.stringify(configDraft(draft.base));
  /**
   * **硬冲突**：节点已经明确拒绝了本次写入（HTTP 409）。
   *
   * 客户端不拿「本地 revision 对不上」替服务器下结论 —— 后台刷新恰好落在用户
   * 敲下一个字符之后时，revision 会毫无征兆地变新，凭空判成冲突等于让用户在
   * 毫不知情的情况下丢掉刚填的内容。冲突以服务器答复为准：发起保存，由节点用
   * If-Match / revision 裁决；被拒绝时再升级成硬冲突。
   */
  const changedElsewhere = conflict;
  const canRead = !config.error && current !== null;
  /**
   * 写盘能力 = 控制面授权 + 当前配置可读。
   *
   * 后台刷新（`config.refreshing`）**不**收回写权限：刷新只是重取一份快照，
   * 并发保护由节点的 revision / If-Match 负责（被拒绝时明确报错并保留草稿）。
   * 否则一次无关的后台刷新就能让用户在一秒之内既不能打字也不能保存。
   */
  const canWrite = canRead && caps.canWrite('node.config.write');
  /**
   * **编辑（打字）与写入（写盘）分离**。
   *
   * 只读、能力目录刷新、控制面离线都只应阻止「写盘」，不应阻止「打字」：
   * 草稿是纯本地状态，能不能落盘由保存动作裁决。把两者混在一起会在上述窗口里
   * 静默丢弃用户刚输入的内容 —— 不报错、不提示，用户的输入凭空消失。
   */
  const editDisabled = busy;
  const restart = form && base ? needsRestart(form, base) : false;
  const saveText = restart ? tn('net.node.saveRestart') : tn('net.node.saveConfig');
  useUnsavedChanges(dirty || busy);

  /**
   * 节点配置在草稿存续期间变了怎么办。
   *
   * - 没有改动：直接跟随节点的新快照（丢弃旧草稿）。
   * - 有改动：把草稿**重放**到节点的新快照上（字段级三方合并，见
   *   {@link rebaseConfigDraft}）：用户改过的字段保留，用户没动过的字段取节点的新值。
   *
   * 以前这里直接判成「配置冲突」并禁用保存，于是后台刷新恰好落在用户敲下一个
   * 字符之后时，表单会继续显示陈旧的值（例如刚激活档案后仍显示旧网络名），
   * 保存还会被节点以「字段非法」拒绝 —— 用户既不知道自己看到的是旧值，
   * 也无法把改动落盘。
   *
   * 只有**新出现**的 revision 才允许重放：刚保存完时草稿基线就是刚写入的版本，
   * 而 `current` 还停在刷新前的旧快照上 —— 用旧快照把基线「拉回去」会让随后的
   * 回滚 / 再保存带着过期版本号，被节点判为 revision 不匹配。
   */
  useEffect(() => {
    if (!current) return;
    const isNewRevision = !seenRevisions.current.has(current.revision);
    seenRevisions.current.add(current.revision);
    if (!isNewRevision) return;
    if (!draft || draft.base.revision === current.revision) return;
    if (!dirty) {
      setDraft(null);
      return;
    }
    setRebased(true);
    setDraft({ base: current, form: rebaseConfigDraft(configDraft(draft.base), draft.form, configDraft(current)) });
  }, [draft, dirty, current]);

  function patchForm(patch: Partial<NodeConfigDraft>) {
    // 草稿是**本地**状态：只读、能力刷新、控制面离线都不得吞掉用户输入。
    // 没有可编辑的基线时才真的无处可改。
    if (!base || !form) return;
    setDraft({ base, form: { ...form, ...patch } });
    setValidation(null);
    setNotice(null);
    setError(null);
  }

  function publish(snapshot: NodeConfigSnapshot, label: string) {
    setDraft({ base: snapshot, form: configDraft(snapshot) });
    setValidation(null);
    setConflict(false);
    setRebased(false);
    setNotice(`${label} ${describeConfigApply(snapshot.liveApply)}`);
    bumpRefreshVersion();
    notifyProfilesChanged();
  }

  function failed(cause: unknown) {
    setError(cause instanceof Error ? cause.message : String(cause));
    if (cause instanceof ApiError && cause.status === 409) {
      setConflict(true);
      config.reload();
    }
  }

  async function validate() {
    if (!form || busy) return;
    if (!canWrite) {
      setError(writeDisabledReason ?? tn('net.node.validateDenied'));
      return;
    }
    setBusy(true); setError(null); setNotice(null);
    try {
      const result = await validateNodeConfig(updateFromDraft(form));
      setValidation(result);
      if (result.valid) setNotice(tn('net.node.validateOk'));
    } catch (cause) { failed(cause); }
    finally { setBusy(false); }
  }

  async function save(rollback = false) {
    if (!form || !base || busy || changedElsewhere || (!rollback && !dirty)) return;
    // 写不进去时必须**说出来**：静默返回等于让用户以为已经保存。
    if (!canWrite) {
      setError(writeDisabledReason ?? tn('net.node.writeDenied'));
      return;
    }
    if (!(await confirm(rollback ? {
      title: tn('net.node.rollbackTitle'), message: tn('net.node.rollbackMsg'),
      detail: tn('net.node.rollbackDetail'), confirmText: tn('net.node.rollbackConfirm'), tone: 'danger',
    } : {
      title: saveText, message: tn('net.node.saveMsg'),
      detail: restart ? tn('net.node.saveDetailRestart') : tn('net.node.saveDetailLive'),
      confirmText: saveText,
    }))) return;
    setBusy(true); setError(null); setNotice(null);
    try {
      if (!rollback) {
        const result = await validateNodeConfig(updateFromDraft(form));
        setValidation(result);
        if (!result.valid) return;
      }
      const snapshot = rollback ? await rollbackNodeConfig(base.revision) : await saveNodeConfig(updateFromDraft(form), base.revision);
      publish(snapshot, rollback ? tn('net.node.rolledBack') : tn('net.node.saved'));
    } catch (cause) { failed(cause); }
    finally { setBusy(false); }
  }

  async function discard() {
    if (dirty && !(await confirm({ title: tn('net.node.discardTitle'), message: tn('net.node.discardMsg'), confirmText: tn('net.node.discardConfirm'), tone: 'danger' }))) return;
    setDraft(null); setConflict(false); setRebased(false); setError(null); setValidation(null); setNotice(null); config.reload();
  }

  async function readImport(file: File) {
    // 导入只改**本地草稿**，不写盘：只读 / 刷新期间也必须把用户选的文件读进来，
    // 否则就是又一次「用户给了输入，界面假装没收到」。
    if (!base || busy) return;
    if (dirty && !(await confirm({ title: tn('net.node.importTitle'), message: tn('net.node.importMsg'), confirmText: tn('net.node.importConfirm') }))) return;
    setBusy(true);
    try {
      if (file.size > 1024 * 1024) throw new Error(tn('net.node.importTooBig'));
      const imported = importConfig(await file.text());
      setDraft({ base, form: imported }); setValidation(null); setError(null);
      setNotice(tn('net.node.importLoaded'));
    } catch (cause) { setError(cause instanceof Error ? cause.message : String(cause)); }
    finally { setBusy(false); }
  }

  const isProfiles = tab === 'profiles';
  const isInvites = tab === 'invites';
  const isMulti = tab === 'multi';
  const isRevisions = tab === 'revisions';
  const viewingInactiveProfile = isProfiles && Boolean(selection?.hasProfiles && selection.selected && !selection.selected.active);
  // 没有已创建并激活的配置档案时，不渲染高级参数与监测编辑面板：
  // 否则用户会在一份并不存在档案归属的配置上填写，保存后档案视图也看不到它。
  const hasActiveProfile = Boolean(selection?.hasProfiles && selection.selected?.active);
  const showInlineConfig = isProfiles && hasActiveProfile;
  const requiresRestartNote = !dirty && current?.liveApply?.requiresRestart && !config.error ? describeConfigApply(current.liveApply) : null;
  // 写盘被挡时必须给出**具体**原因（而不是让用户猜），同时说明草稿是安全的。
  const writeDisabledReason = !canWrite && form
    ? (config.error
        ? tn('net.node.readErrNoSave', { error: config.error })
        : caps.data
          ? (caps.get('node.config.write').reason ?? tn('net.node.noWritePerm'))
          : tn('net.node.noCapsDir'))
    : null;
  const draftBar: DraftBannerControls | undefined = showInlineConfig && form ? {
    dirty,
    busy,
    changedElsewhere,
    rebased,
    canWrite,
    writeDisabledReason,
    saveText,
    notice,
    error,
    validation,
    requiresRestartNote,
    onValidate: () => void validate(),
    onSave: () => void save(),
    onDiscard: () => void discard(),
  } : undefined;
  const showNonProfileDraftBanner = !isProfiles && (dirty || changedElsewhere || rebased || Boolean(notice) || Boolean(error) || Boolean(validation && !validation.valid) || Boolean(isRevisions && requiresRestartNote));

  if (restarting) return <div className="space-y-3"><NodeRestartingCard /></div>;

  return <div className="space-y-3">
    {isProfiles ? <NetworkPanel surface="webui" tab="profiles" blocked={dirty || busy} onSelectionChange={setSelection} draftBar={draftBar} /> : null}
    {showNonProfileDraftBanner ? <section className="console-card console-sticky-banner space-y-2" data-dirty={dirty || changedElsewhere ? 'true' : undefined} aria-label={tn('net.node.draftBannerAria')}>
      {changedElsewhere ? <StateBanner kind="error" message={tn('net.profiles.conflictBanner')} detail={tn('net.profiles.conflictDetail')} /> : null}
      {rebased && !changedElsewhere ? <p className="text-xs text-amber-200">{tn('net.profiles.rebasedNotice')}</p> : null}
      {!isRevisions && dirty ? <p className="text-sm text-amber-200">{tn('net.node.unsavedDraftHint')}</p> : null}
      {error ? <StateBanner kind="error" message={tn('net.profiles.configOpFailed')} detail={error} /> : null}
      {validation && !validation.valid ? <ul role="alert" className="list-disc pl-5 text-sm text-rose-200">{validation.errors.map((issue, index) => <li key={`${issue.field}-${index}`}>{issue.field}：{issue.message}</li>)}</ul> : null}
      {notice ? <p role="status" className="text-sm text-teal-200">{notice}</p> : null}
      {requiresRestartNote ? <p className="text-sm text-amber-200">{requiresRestartNote} <a className="console-link" href="#network-profiles">{tn('net.node.viewAndRestart')}</a></p> : null}
      {dirty || changedElsewhere ? <div className="flex flex-wrap gap-2">
        {isRevisions && form ? <>
          <button type="button" className={BUTTON} disabled={editDisabled || !canWrite} onClick={() => void validate()}>{tn('net.profiles.validateConfig')}</button>
          <button type="button" className={`${BUTTON} console-primary`} disabled={editDisabled || !canWrite || !dirty || changedElsewhere} onClick={() => void save()}>{busy ? tn('net.profiles.processing') : saveText}</button>
        </> : null}
        <button type="button" className={BUTTON} aria-label={tn('net.profiles.discardDraftAria')} disabled={busy} onClick={() => void discard()}>{tn('net.profiles.discardDraft')}</button>
      </div> : null}
      {isRevisions && writeDisabledReason ? <p className="text-xs text-slate-400">{writeDisabledReason}</p> : null}
    </section> : null}
    {isInvites ? <NetworkPanel surface="webui" tab="invites" blocked={dirty || busy} /> : null}
    {isMulti ? <MultiInstancesPanel /> : null}
    {viewingInactiveProfile && selection?.selected ? <section className="console-card flex flex-wrap items-center justify-between gap-2 text-sm text-slate-300">
      <p>{tn('net.node.inactiveLead')}<strong className="text-slate-100">{selection.selected.name}</strong>{tn('net.node.inactiveTail')}</p>
      {selection.active ? <button type="button" className={BUTTON} onClick={selection.resetToActive}>{tn('net.node.backToActive')}</button> : null}
    </section> : null}
    {(showInlineConfig || isRevisions) && !form ? <StateBanner kind={config.loading ? 'loading' : 'error'} message={config.loading ? tn('net.node.loading') : tn('net.node.loadErr')} detail={config.error ?? undefined} onRetry={config.reload} /> : null}
    {(showInlineConfig || isRevisions) && form && base ? <>
      {config.error ? <StateBanner kind="error" message={tn('net.node.staleReadBanner')} detail={config.error} onRetry={config.reload} /> : null}
      {showInlineConfig ? <>
        <div className="space-y-3 pt-1">
          <div className="flex flex-wrap items-baseline justify-between gap-2 px-1">
            <h3 className="text-sm font-semibold text-slate-200">
              {selection?.active ? tn('net.node.activeParamsTitle', { name: selection.active.name }) : tn('net.node.currentParamsTitle')}
            </h3>
            <span className="text-xs text-slate-400">{tn('net.node.paramsHint')}</span>
          </div>
          <Arrivals
            form={form}
            base={base}
            status={status.error ? null : status.data}
            registry={relayRegistry.error ? null : relayRegistry.data}
            disabled={editDisabled}
            patch={patchForm}
            tn={tn}
            formatTimeMs={(ms) => formatTime(ms, undefined, locale)}
          />
          <AdvancedOptions form={form} disabled={editDisabled} patch={patchForm} tn={tn} />
        </div>
      </> : null}
      {isRevisions ? <Section title={tn('net.node.revisionsTitle')} description={tn('net.node.revisionsDesc')}>
        <dl className="grid gap-3 sm:grid-cols-2 text-sm">
          <div><dt className="text-slate-400">{tn('net.node.currentRev')}</dt><dd className="break-all font-mono">{current?.revision ?? t('common.unreadable')}</dd></div>
          <div><dt className="text-slate-400">{tn('net.node.lastSaved')}</dt><dd>{current?.updatedAtMs ? formatDateTime(current.updatedAtMs, undefined, locale) : t('common.unknown')}</dd></div>
        </dl>
        <input type="file" ref={fileInput} className="hidden" accept=".json,application/json" onChange={(event) => {
          const file = event.target.files?.[0]; event.target.value = ''; if (file) void readImport(file);
        }} />
        <div className="mt-3 flex flex-wrap gap-2">
          {/* 导入只落地为本地草稿（不写盘），因此只读期间同样可用：用户选的文件不能被悄悄丢掉。 */}
          <button type="button" className={BUTTON} disabled={editDisabled || changedElsewhere} onClick={() => fileInput.current?.click()}>{tn('net.node.importDraft')}</button>
          <button type="button" className={BUTTON} disabled={!canRead} onClick={() => { if (current) downloadText('mobihop-config.json', JSON.stringify(exportConfig(current), null, 2), 'application/json'); }}>{tn('net.node.exportRedacted')}</button>
          <button type="button" className={`${BUTTON} console-danger`} disabled={editDisabled || !canWrite || changedElsewhere || !base.rollbackAvailable} onClick={() => void save(true)}>{tn('net.node.rollbackBtn')}</button>
        </div>
        {!base.rollbackAvailable ? <p className="mt-2 text-sm text-slate-400">{tn('net.node.noRollback')}</p> : null}
      </Section> : null}
    </> : null}
    {confirmDialog}
  </div>;
}

type NodeTn = (key: NetworkKey, params?: Record<string, string | number>) => string;
type FieldsProps = { form: NodeConfigDraft; disabled: boolean; patch: (patch: Partial<NodeConfigDraft>) => void; tn: NodeTn };

function AdvancedOptions({ form, disabled, patch, tn }: FieldsProps) {
  return <details className="console-fold">
    <summary className="text-sm font-semibold">
      <span>{tn('net.node.advTitle')}</span>
      <span className="text-xs font-normal text-slate-400">
        {tn('net.node.advSummary', {
          mtu: form.mtu || '1384',
          tcp: form.tcpListen.trim() ? tn('net.node.advTcpOn') : tn('net.node.advTcpOff'),
        })}
      </span>
    </summary>
    <div className="console-fold-body space-y-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field
            label={tn('net.node.aliasLabel')}
            value={form.nodeAlias}
            disabled={disabled}
            onChange={(value) => patch({ nodeAlias: value })}
            hint={tn('net.node.aliasHint')}
            tn={tn}
          />
          <Field
            label={tn('net.node.v6Label')}
            value={form.virtualIpv6}
            disabled={disabled}
            onChange={(value) => patch({ virtualIpv6: value })}
            placeholder={tn('net.node.v6Placeholder')}
            hint={tn('net.node.v6Hint')}
            tn={tn}
          />
          <Field
            label={tn('net.node.mtuLabel')}
            name="mtu"
            type="number"
            value={form.mtu}
            onChange={(value) => patch({ mtu: value })}
            disabled={disabled}
            hint={tn('net.node.mtuHint')}
            tn={tn}
          />
          <Field
            label={tn('net.node.udpListenLabel')}
            value={form.listen}
            disabled={disabled}
            onChange={(value) => patch({ listen: value })}
            placeholder="0.0.0.0:52018"
            hint={tn('net.node.udpListenHint')}
            tn={tn}
          />
          <Field
            label={tn('net.node.tcpListenLabel')}
            name="tcpListen"
            value={form.tcpListen}
            disabled={disabled}
            onChange={(value) => patch({ tcpListen: value })}
            placeholder={tn('net.node.tcpListenPlaceholder')}
            hint={tn('net.node.tcpListenHint')}
            tn={tn}
          />
          <div className="block text-sm">
            <FieldLabel label={tn('net.node.portMapLabel')} hint={tn('net.node.portMapHint')} htmlFor="port-mapping" tn={tn} />
            <select
              id="port-mapping"
              className="console-input mt-1 block w-full"
              value={form.portMapping}
              disabled={disabled}
              onChange={(event) => patch({ portMapping: event.target.value })}
            >
              <option value="off">{tn('net.node.portMapOff')}</option>
              <option value="auto">{tn('net.node.portMapAuto')}</option>
              <option value="upnp">UPnP</option>
              <option value="natpmp">NAT-PMP</option>
              <option value="pcp">PCP</option>
            </select>
          </div>
          <Field
            label={tn('net.node.leaseLabel')}
            type="number"
            value={form.portMappingLeaseSecs}
            disabled={disabled}
            onChange={(value) => patch({ portMappingLeaseSecs: value })}
            tn={tn}
          />
          <Field
            label={tn('net.node.gatewayLabel')}
            value={form.portMappingGateway}
            disabled={disabled}
            onChange={(value) => patch({ portMappingGateway: value })}
            tn={tn}
          />
        </div>
        <div className="flex flex-wrap items-center gap-3 border-t border-slate-800 pt-2.5 text-xs text-slate-400">
          <span>{tn('net.node.subnetFooter')}</span>
          <a className="console-link" href="#routing-table">{tn('net.node.viewRoutes')}</a>
          <a className="console-link" href="https://github.com/xmwengxing/MobiHop/blob/main/docs/guide/README.md" target="_blank" rel="noreferrer">{tn('net.node.viewGuide')}</a>
        </div>
      </div>
  </details>;
}

function Arrivals({
  form,
  base,
  status,
  registry,
  disabled,
  patch,
  tn,
  formatTimeMs,
}: FieldsProps & {
  base: NodeConfigSnapshot;
  status: StatusSnapshot | null;
  registry: RelayRegistrySnapshot | null;
  formatTimeMs: (ms: number) => string;
}) {
  const edgeMode = form.edgeMode;
  const knownEdgeOptions = (() => {
    const seen = new Set<string>();
    const out: { addr: string; label: string; dashboardUrl?: string }[] = [];
    for (const rec of registry?.records ?? []) {
      if (rec.kind !== 'cloudflareEdgeRoom') continue;
      const domains = rec.domains.length ? rec.domains : rec.addr ? [rec.addr] : [];
      for (const domain of domains) {
        const key = domain.trim().toLowerCase();
        if (!key || seen.has(key)) continue;
        seen.add(key);
        out.push({ addr: domain, label: tn('net.profiles.edgeLocal', { addr: domain, name: rec.name }), dashboardUrl: rec.dashboardUrl ?? `https://${domain}` });
      }
    }
    for (const shared of registry?.sharedInstances ?? []) {
      if (shared.kind !== 'cloudflareEdgeRoom') continue;
      const key = shared.addr.trim().toLowerCase();
      if (!key || seen.has(key)) continue;
      seen.add(key);
      out.push({ addr: shared.addr, label: tn('net.profiles.edgeShared', { addr: shared.addr, peers: shared.announcedBy.join(tn('net.topo.listSep')) }), dashboardUrl: `https://${shared.addr}` });
    }
    return out;
  })();

  const mon = status?.monitoring;
  // Phase 4：中继部署已收口到官方内置插件；按钮按插件是否启用做智能跳转。
  const [relayPluginReady, setRelayPluginReady] = useState<boolean | null>(null);
  useEffect(() => {
    let alive = true;
    fetchPlugins()
      .then((result) => {
        if (!alive) return;
        const plugin = result.plugins.find((entry) => entry.id === 'com.mobihop.relay-deploy');
        setRelayPluginReady(Boolean(plugin && plugin.state === 'enabled' && plugin.hasUi));
      })
      .catch(() => {
        if (alive) setRelayPluginReady(false);
      });
    return () => {
      alive = false;
    };
  }, []);
  const openRelayDeploy = async () => {
    if (relayPluginReady) {
      if (await openPluginStandaloneWindow('com.mobihop.relay-deploy')) return;
    }
    try {
      sessionStorage.setItem('mobihop.focusPlugin', 'com.mobihop.relay-deploy');
    } catch {
      /* 存储不可用时仍跳转插件页 */
    }
    location.hash = '#plugins';
  };
  const monitoringSummary = form.monitoringEnabled
    ? mon?.enabled
      ? tn('net.node.monRunning', { secs: mon.intervalSecs })
      : tn('net.node.monPendingSave')
    : tn('net.node.monDisabled');

  return <>
    <details className="console-fold">
      <summary className="text-sm font-semibold">
        <span>{tn('net.node.monTitle')}</span>
        <span className="text-xs font-normal text-slate-400">{tn('net.node.monLiveTag', { summary: monitoringSummary })}</span>
      </summary>
      <div className="console-fold-body space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs text-slate-400">{tn('net.node.monDesc')}</p>
          <button type="button" className="console-link text-xs" onClick={() => void openRelayDeploy()}>
            {relayPluginReady ? tn('net.node.openRelayPlugin') : tn('net.node.installRelayPlugin')}
          </button>
        </div>
        <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/5 px-3 py-2.5">
          <Check
            checked={form.monitoringEnabled}
            onChange={(value) => {
              const autoEndpoint =
                value && !form.monitoringEndpoint.trim() && edgeMode === 'custom' && form.edgeUrl.trim()
                  ? form.edgeUrl
                      .trim()
                      .replace(/^wss:\/\//i, 'https://')
                      .replace(/^ws:\/\//i, 'http://')
                  : undefined;
              patch({
                monitoringEnabled: value,
                ...(autoEndpoint ? { monitoringEndpoint: autoEndpoint } : {}),
              });
            }}
            disabled={disabled}
          >
            <span className="font-medium text-slate-100">{tn('net.node.monEnable')}</span>
          </Check>
          <p className="mt-1 text-xs text-slate-400">
            {mon?.enabled
              ? tn('net.node.monStatusRunning', {
                  secs: mon.intervalSecs,
                  lastOk: mon.lastOkMs ? tn('net.node.monLastOk', { time: formatTimeMs(mon.lastOkMs) }) : tn('net.node.monWaitingFirst'),
                  lastErr: mon.lastError ? tn('net.node.monLastErr', { error: mon.lastError }) : '',
                })
              : tn('net.node.monStatusOff')}
          </p>
          {form.monitoringEnabled && (!form.monitoringEndpoint.trim() || (!base.monitoringTokenConfigured && !form.monitoringToken.trim())) ? (
            <p className="mt-1.5 text-xs text-amber-200">
              {tn('net.node.monMissingCreds')}
            </p>
          ) : null}
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field
            label={tn('net.node.monEndpointLabel')}
            value={form.monitoringEndpoint}
            disabled={disabled}
            onChange={(value) => patch({ monitoringEndpoint: value })}
            placeholder="https://relay.example.com"
            hint={knownEdgeOptions.length > 0 ? tn('net.node.monEndpointHintKnown') : tn('net.node.monEndpointHintEmpty')}
            tn={tn}
          />
          <Field
            label={tn('net.node.monTokenLabel')}
            type="password"
            value={form.monitoringToken}
            disabled={disabled}
            onChange={(value) => patch({ monitoringToken: value })}
            placeholder={base.monitoringTokenConfigured ? tn('net.node.monTokenConfigured') : tn('net.node.monTokenPlaceholder')}
            hint={tn('net.node.monTokenHint')}
            tn={tn}
          />
        </div>
        <div className="grid gap-3 sm:grid-cols-[1fr_auto] items-end">
          <Field
            label={tn('net.node.monIntervalLabel')}
            type="number"
            value={form.monitoringIntervalSecs}
            disabled={disabled}
            onChange={(value) => patch({ monitoringIntervalSecs: value })}
            hint={tn('net.node.monIntervalHint')}
            tn={tn}
          />
          <div className="flex flex-wrap gap-1.5 pb-1">
            {[15, 30, 60, 300].map((secs) => (
              <button
                key={secs}
                type="button"
                className={BUTTON}
                disabled={disabled}
                onClick={() => patch({ monitoringIntervalSecs: String(secs) })}
              >
                {secs < 60 ? `${secs}s` : tn('net.node.intervalMinutes', { mins: secs / 60 })}
              </button>
            ))}
          </div>
        </div>
      </div>
    </details>
  </>;
}
function FieldLabel({ label, hint, htmlFor, tn }: { label: string; hint?: string; htmlFor?: string; tn: NodeTn }) {
  return <div className="flex min-w-0 items-center gap-1.5">
    {htmlFor ? <label htmlFor={htmlFor} className="min-w-0 text-sm">{label}</label> : <span className="min-w-0 text-sm">{label}</span>}
    {hint ? <InfoTip text={hint} label={tn('net.node.fieldTipAria', { label })} /> : null}
  </div>;
}

function Field({ label, name, value, onChange, disabled, placeholder, type = 'text', hint, tn }: { label: string; name?: string; value: string; onChange: (value: string) => void; disabled: boolean; type?: string; placeholder?: string; hint?: string; tn: NodeTn }) {
  const id = useId();
  return <div className="block text-sm">
    <FieldLabel label={label} hint={hint} htmlFor={id} tn={tn} />
    <input id={id} name={name} className="console-input mt-1 block w-full font-mono disabled:opacity-60" type={type} value={value} disabled={disabled} placeholder={placeholder} autoComplete={type === 'password' ? 'new-password' : 'off'} onChange={(event) => onChange(event.target.value)} />
  </div>;
}

function Check({ checked, onChange, disabled, children }: { checked: boolean; onChange: (checked: boolean) => void; disabled: boolean; children: ReactNode }) {
  return <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={checked} onChange={(event) => onChange(event.target.checked)} disabled={disabled} />{children}</label>;
}
