import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import PluginWindowView from './views/PluginWindowView';
import './index.css';
import { setDesktopLocale } from './desktop/shell';
import { I18nProvider, initLocale, registerDesktopLocaleSync } from './i18n';
import { installMock } from './mock';
import { initTheme } from './theme/theme';

initTheme();
const initialLocale = initLocale();
registerDesktopLocaleSync((locale) => {
  void setDesktopLocale(locale);
});
void setDesktopLocale(initialLocale);

installMock();

const container = document.getElementById('root');
if (!container) {
  throw new Error('Missing #root container element');
}

createRoot(container).render(
  <StrictMode>
    <I18nProvider>
      <PluginWindowView />
    </I18nProvider>
  </StrictMode>,
);
