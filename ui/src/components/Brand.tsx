/**
 * 品牌标识（v2 定稿）。
 *
 * 资产全部是自绘 SVG（`ui/src/assets/brand/`），不依赖字体：
 * - 主标 A：单条闭环带，真实交叉 + 断口式 over/under，≥32px 使用；
 * - 小标 B：单笔 M，≤32px 使用（16px 仍读得出 M）；
 * - 横向组合：主标 A + 自绘几何字标（字标大写高 = 主标高 × 0.55）。
 *
 * 深浅主题由 `index.css` 按 `[data-theme]` 切换底图，组件只负责尺寸。
 */

/** `lockup-horizontal.svg` 的几何（viewBox 416.08 × 124）：主标高 96、字标大写高 52.8、间距 30.72。 */
const LOCKUP_ASPECT = 416.08 / 124;
/** 主标高度占组合框高度的比例（96 / 124）。 */
const LOCKUP_MARK_RATIO = 96 / 124;

/** 主标 + 字标横向组合。`markHeight` 是主标高度（px），组合框按比例推导。 */
export function BrandLockup({ markHeight = 32, className }: { markHeight?: number; className?: string }) {
  const height = markHeight / LOCKUP_MARK_RATIO;
  return <span
    aria-hidden="true"
    className={`brand-lockup${className ? ` ${className}` : ''}`}
    style={{ width: `${(height * LOCKUP_ASPECT).toFixed(1)}px`, height: `${height.toFixed(1)}px` }}
  />;
}

/** ≤32px 的单笔小标（主标 A 在 24px 以下会并糊，故小尺寸单独一版）。 */
export function BrandMarkSmall({ size = 26, className }: { size?: number; className?: string }) {
  return <span
    aria-hidden="true"
    className={`brand-mark-small${className ? ` ${className}` : ''}`}
    style={{ width: `${size}px`, height: `${size}px` }}
  />;
}
