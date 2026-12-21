/**
 * 减少动态效果（Phase 6 检查点：无障碍 / `prefers-reduced-motion`）。
 *
 * 拓扑画布的常驻动画（呼吸、流光、虚线流动）对动画敏感用户是持续噪声；
 * 这里集中判断系统偏好，绘制层据此把动画降到**数据驱动的静态帧**。
 * 独立成模块是为了让行为可以被纯逻辑单测（`motion.test.ts`）钉住。
 */

/** 读取系统「减少动态效果」偏好；无窗口环境（SSR/单测）返回 `false`。 */
export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

/**
 * 订阅偏好的变化（用户可能在运行中切换系统设置）。
 *
 * 返回取消订阅函数；无窗口环境下直接返回空操作。
 */
export function subscribeReducedMotion(listener: (reduced: boolean) => void): () => void {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return () => {};
  let mq: MediaQueryList;
  try {
    mq = window.matchMedia('(prefers-reduced-motion: reduce)');
  } catch {
    return () => {};
  }
  const onChange = (event: MediaQueryListEvent) => listener(event.matches);
  // 旧浏览器只有 addListener；现代浏览器用 addEventListener。
  if (typeof mq.addEventListener === 'function') {
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }
  const legacy = mq as unknown as { addListener?: (cb: (e: MediaQueryListEvent) => void) => void; removeListener?: (cb: (e: MediaQueryListEvent) => void) => void };
  legacy.addListener?.(onChange);
  return () => legacy.removeListener?.(onChange);
}
