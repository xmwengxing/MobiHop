/**
 * `Modal` —— 统一弹窗容器（GUI / WebUI / 移动端共用）。
 *
 * 为什么统一：界面有三套视口（约 460–600 宽的快速面板、桌面端可缩放窗口、窄屏移动端）。
 * 之前各页面直接用 `fixed inset-0` + 固定宽度，或干脆用 `window.confirm`，
 * 在窄窗口里会溢出、在小屏上不可读、样式也不一致。
 *
 * 约束：
 * - 宽度随视口收缩（`min(92vw, max)`），高度不超过视口（内容区自己滚动）；
 * - `Esc` 关闭、点遮罩关闭、打开时锁滚动、聚焦第一个可交互元素；
 * - 只用主题色，不引入动画库（与全站一致）。
 */

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { AlertTriangle, X, type LucideIcon } from "lucide-react";
import { useI18n } from "../i18n";
import { tPg } from "../i18n/pluginsGui.ts";

export interface ModalProps {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: React.ReactNode;
  icon?: LucideIcon;
  /** 头部右侧的自定义元素（例如状态徽章）。 */
  badge?: React.ReactNode;
  children?: React.ReactNode;
  /** 底部操作区；弹窗会把它固定在底部（内容滚动时不动）。 */
  footer?: React.ReactNode;
  /** 宽度档位；实际宽度还会被 `92vw` 夹住。 */
  size?: "sm" | "md" | "lg" | "xl";
  /** 点遮罩是否关闭（默认是）。 */
  closeOnBackdrop?: boolean;
  placement?: 'center' | 'right' | 'bottom';
}

const SIZE_CLASS: Record<NonNullable<ModalProps["size"]>, string> = {
  sm: "max-w-sm",
  md: "max-w-lg",
  lg: "max-w-2xl",
  xl: "max-w-4xl",
};

const openDialogs: HTMLDialogElement[] = [];

export function Modal({
  open,
  onClose,
  title,
  description,
  icon: Icon,
  badge,
  children,
  footer,
  size = "md",
  closeOnBackdrop = true,
  placement = 'center',
}: ModalProps) {
  const { locale } = useI18n();
  const titleId = useId();
  const panelRef = useRef<HTMLDialogElement | null>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {
    const panel = panelRef.current;
    if (!open || !panel) return;
    const trigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    panel.showModal();
    openDialogs.push(panel);
    function escape(event: KeyboardEvent) {
      if (event.key !== 'Escape' || event.repeat || openDialogs.at(-1) !== panel) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      closeRef.current();
    }
    window.addEventListener('keydown', escape, true);
    const preferred = panel.querySelector<HTMLElement>('[data-autofocus]');
    (preferred ?? panel.querySelector<HTMLElement>('h2'))?.focus();
    return () => {
      window.removeEventListener('keydown', escape, true);
      const index = openDialogs.indexOf(panel);
      if (index >= 0) openDialogs.splice(index, 1);
      panel.close();
      if (trigger?.isConnected) trigger.focus({ preventScroll: true });
    };
  }, [open]);

  if (!open) return null;

  // 必须 portal 到 body：GUI 外壳与部分卡片带 `backdrop-blur` / `transform`，
  // 那会把 `position: fixed` 的包含块改成那个元素，遮罩就只盖住一小块。
  return createPortal(
    <dialog
      ref={panelRef}
      aria-labelledby={titleId}
      onCancel={(event) => { event.preventDefault(); event.stopPropagation(); if (openDialogs.at(-1) === event.currentTarget) onClose(); }}
      onMouseDown={(event) => {
        if (!closeOnBackdrop || event.target !== event.currentTarget) return;
        const bounds = event.currentTarget.getBoundingClientRect();
        if (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom) onClose();
      }}
      className={`console-dialog console-dialog-${placement} ${placement === 'center' ? SIZE_CLASS[size] : ''}`}
    >
      <div
        className="flex max-h-[inherit] min-w-0 flex-col overflow-hidden"
      >
        <header className="flex shrink-0 items-start justify-between gap-3 border-b border-slate-800 px-4 py-3 sm:px-5">
          <div className="flex min-w-0 items-start gap-3">
            {Icon ? (
              <span
                aria-hidden="true"
                className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-500/20 to-violet-500/20 text-cyan-300"
              >
                <Icon className="h-4 w-4" />
              </span>
            ) : null}
            <div className="min-w-0">
              <h2 id={titleId} tabIndex={-1} className="text-base font-semibold text-slate-100">
                {title}
              </h2>
              {description ? (
                <div className="mt-1 text-xs leading-relaxed text-slate-400">
                  {description}
                </div>
              ) : null}
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            {badge}
            <button
              type="button"
              onClick={onClose}
              aria-label={tPg("pg.modal.close", undefined, locale)}
              className="rounded-md p-1 text-slate-500 transition-colors hover:bg-slate-800 hover:text-slate-200"
            >
              <X aria-hidden="true" className="h-4 w-4" />
            </button>
          </div>
        </header>

        <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3 sm:px-5">
          {children}
        </div>

        {footer ? (
          <footer className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-slate-800 px-4 py-3 sm:px-5">
            {footer}
          </footer>
        ) : null}
      </div>
    </dialog>,
    document.body,
  );
}

export interface ConfirmOptions {
  title: string;
  message: React.ReactNode;
  /** 补充说明（风险、生效方式等），显示在消息下方。 */
  detail?: React.ReactNode;
  confirmText?: string;
  cancelText?: string;
  tone?: "primary" | "danger";
}

export interface ConfirmState extends ConfirmOptions {
  resolve: (value: boolean) => void;
}

/** 受控确认框（供 `useConfirm` 或自定义状态使用）。 */
export function ConfirmDialog({
  state,
  onResolve,
}: {
  state: ConfirmState | null;
  onResolve: (value: boolean) => void;
}) {
  const { locale } = useI18n();
  if (!state) return null;
  const danger = state.tone === "danger";
  return (
    <Modal
      open
      onClose={() => onResolve(false)}
      title={state.title}
      icon={danger ? AlertTriangle : undefined}
      size="sm"
      footer={
        <>
          <button
            type="button"
            onClick={() => onResolve(false)}
            className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            {state.cancelText ?? tPg("pg.modal.cancel", undefined, locale)}
          </button>
          <button
            type="button"
            onClick={() => onResolve(true)}
            className={`rounded-md px-3 py-1.5 text-xs font-medium ${
              danger
                ? "bg-rose-500/20 text-rose-100 ring-1 ring-inset ring-rose-500/40 hover:bg-rose-500/30"
                : "bg-gradient-to-r from-cyan-500/25 to-violet-500/25 text-cyan-100 ring-1 ring-inset ring-cyan-500/30 hover:from-cyan-500/35 hover:to-violet-500/35"
            }`}
          >
            {state.confirmText ?? tPg("pg.modal.continue", undefined, locale)}
          </button>
        </>
      }
    >
      <div className="space-y-2 text-xs leading-relaxed text-slate-300">
        <div>{state.message}</div>
        {state.detail ? (
          <div className="text-[11px] text-slate-500">{state.detail}</div>
        ) : null}
      </div>
    </Modal>
  );
}

/**
 * 用 Promise 调用确认框，替代 `window.confirm`。
 *
 * ```tsx
 * const [confirm, confirmDialog] = useConfirm();
 * if (!(await confirm({ title: '…', message: '…' }))) return;
 * return <>{confirmDialog}…</>;
 * ```
 */
export function useConfirm(): [
  (options: ConfirmOptions) => Promise<boolean>,
  React.ReactNode,
] {
  const [state, setState] = useState<ConfirmState | null>(null);
  const pending = useRef<ConfirmState | null>(null);

  useEffect(() => () => { pending.current?.resolve(false); pending.current = null; }, []);

  const confirm = useCallback(
    (options: ConfirmOptions) =>
      new Promise<boolean>((resolve) => {
        if (pending.current) { resolve(false); return; }
        const next = { ...options, resolve };
        pending.current = next;
        setState(next);
      }),
    [],
  );

  const resolve = useCallback((value: boolean) => {
    const current = pending.current;
    pending.current = null;
    setState(null);
    current?.resolve(value);
  }, []);

  const dialog = <ConfirmDialog state={state} onResolve={resolve} />;
  return [confirm, dialog];
}
