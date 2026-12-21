import type { ComponentPropsWithoutRef } from 'react';
import { crossSurfaceClick } from '../desktop/shell';
import type { WebFragment } from '../navigation';

type SurfaceLinkProps = Omit<ComponentPropsWithoutRef<'a'>, 'href' | 'onClick'> & (
  { surface: 'webui'; to?: WebFragment } | { surface: 'gui'; to?: never }
);

export function SurfaceLink({ surface, to, ...props }: SurfaceLinkProps) {
  const href = surface === 'gui' ? '/gui' : to ? `/#${to}` : '/';
  return <a {...props} href={href} onClick={(event) => crossSurfaceClick(event, surface === 'gui' ? 'panel' : 'full', href)} />;
}
