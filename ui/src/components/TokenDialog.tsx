/**
 * `TokenDialog` —— Bearer Token 配置对话框。
 *
 * 场景：控制台被 `mhopd` 内嵌后，用户首次访问需要粘贴 Token
 * （Rust 侧存放于 `data_dir/mhop-rpc.token`）。本对话框把 Token 写入
 * `localStorage`（`mhop.token`），之后所有 REST / WebSocket 请求都会带上它。
 *
 * 安全提示：Token 只存 `localStorage`，**不会**出现在 URL 中
 * （WebSocket 使用 SHA-256 摘要，REST 使用 `Authorization` 头）。
 *
 * 布局统一走 `Modal`：窄窗口 / 窄屏下同样自适应。
 */

import { useEffect, useState } from 'react';
import { KeyRound } from 'lucide-react';
import { getToken, setToken } from '../api/config';
import { useI18n } from '../i18n';
import { Modal } from './Modal';

interface TokenDialogProps {
  open: boolean;
  onClose: () => void;
  onSaved?: () => void;
}

export function TokenDialog({ open, onClose, onSaved }: TokenDialogProps) {
  const { t } = useI18n();
  const [value, setValue] = useState('');
  const [reveal, setReveal] = useState(false);

  useEffect(() => {
    if (open) {
      setValue(getToken());
      setReveal(false);
    }
  }, [open]);

  const handleSave = () => {
    setToken(value);
    onSaved?.();
    onClose();
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t('common.token.dialogTitle')}
      icon={KeyRound}
      size="sm"
      description={
        <>
          {t('common.token.descriptionPrefix')}{' '}
          <span className="font-mono text-slate-300">data_dir/mhop-rpc.token</span>{' '}
          {t('common.token.descriptionSuffix')}
        </>
      }
      footer={
        <>
          <label className="mr-auto flex cursor-pointer items-center gap-2 text-xs text-slate-400">
            <input
              type="checkbox"
              checked={reveal}
              onChange={(e) => setReveal(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-950 accent-cyan-500"
            />
            {t('common.token.reveal')}
          </label>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            {t('common.cancel')}
          </button>
          <button
            type="button"
            onClick={handleSave}
            className="rounded-md bg-gradient-to-r from-cyan-500/25 to-violet-500/25 px-3 py-1.5 text-xs font-medium text-cyan-100 ring-1 ring-inset ring-cyan-500/30 hover:from-cyan-500/35 hover:to-violet-500/35"
          >
            {t('common.token.save')}
          </button>
        </>
      }
    >
      <label
        htmlFor="token-input"
        className="block text-[11px] uppercase tracking-wider text-slate-500"
      >
        Bearer Token
      </label>
      <input
        id="token-input"
        type={reveal ? 'text' : 'password'}
        value={value}
        onChange={(e) => setValue(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') handleSave();
        }}
        placeholder={t('common.token.placeholder')}
        autoComplete="off"
        spellCheck={false}
        className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950/80 px-3 py-2 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
      />
    </Modal>
  );
}
