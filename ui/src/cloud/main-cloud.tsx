import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import CloudApp from './CloudApp';
import '../index.css';
import { I18nProvider, initLocale } from '../i18n';
import { initTheme } from '../theme/theme';

initTheme();
initLocale();

const container = document.getElementById('root');
if (!container) {
  throw new Error('Missing #root container element');
}

createRoot(container).render(
  <StrictMode>
    <I18nProvider>
      <CloudApp />
    </I18nProvider>
  </StrictMode>,
);
