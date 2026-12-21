import { createContext, useContext, useEffect } from 'react';

export const ConsoleDrafts = createContext<Set<symbol> | null>(null);

export function useUnsavedChanges(dirty: boolean) {
  const drafts = useContext(ConsoleDrafts);
  useEffect(() => {
    if (!dirty || !drafts) return;
    const marker = Symbol();
    drafts.add(marker);
    const beforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', beforeUnload);
    return () => {
      drafts.delete(marker);
      window.removeEventListener('beforeunload', beforeUnload);
    };
  }, [dirty, drafts]);
}
