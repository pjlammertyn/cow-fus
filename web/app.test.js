import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import './app.js';

async function mountApp(attrs = {}) {
  const el = document.createElement('cow-fus-app');
  el.dataset.sub = attrs.sub ?? 'nurse1@example.org';
  el.dataset.adDisplay = attrs.adDisplay ?? 'EXAMPLE\\nurse1';
  el.dataset.outlookUrl = attrs.outlookUrl ?? 'https://outlook.office.com/mail/?login_hint=nurse1';
  el.dataset.intranetUrl = attrs.intranetUrl ?? 'https://intranet.example.lan';
  el.dataset.csrf = attrs.csrf ?? 'csrf-tok';
  document.body.appendChild(el);
  await el.updateComplete;
  return el;
}

describe('cow-fus-app', () => {
  let fetchMock;
  let openMock;

  beforeEach(() => {
    vi.useFakeTimers();
    fetchMock = vi.fn(() => Promise.resolve({ ok: true }));
    openMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('open', openMock);
  });

  afterEach(() => {
    document.body.innerHTML = '';
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('renders sub and adDisplay', async () => {
    const el = await mountApp();
    expect(el.textContent).toContain('nurse1@example.org');
    expect(el.textContent).toContain('EXAMPLE\\nurse1');
  });

  it('opens Outlook Online and configured Intranet, omits Intranet when unset', async () => {
    const el = await mountApp();
    const buttons = el.querySelectorAll('button');

    buttons[0].click();
    expect(openMock).toHaveBeenCalledWith(
      'https://outlook.office.com/mail/?login_hint=nurse1',
      '_blank',
      'noopener,noreferrer'
    );

    buttons[1].click();
    expect(openMock).toHaveBeenCalledWith(
      'https://intranet.example.lan',
      '_blank',
      'noopener,noreferrer'
    );

    el.remove();
    const noIntranet = await mountApp({ intranetUrl: '' });
    expect(noIntranet.textContent).not.toContain('Open Intranet');
  });

  it('sends heartbeat every 1000ms and stops on disconnect', async () => {
    const el = await mountApp();
    expect(fetchMock).not.toHaveBeenCalled();

    await vi.advanceTimersByTimeAsync(1000);
    expect(fetchMock).toHaveBeenCalledWith('/app/hb', {
      method: 'POST',
      headers: { 'X-CSRF-Token': 'csrf-tok' },
      keepalive: true,
    });

    await vi.advanceTimersByTimeAsync(1000);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    el.remove();
    await vi.advanceTimersByTimeAsync(3000);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('handles beforeunload, pagehide, Vergrendelen (/lock), and Afmelden (/signout)', async () => {
    const el = await mountApp();

    const beforeEvt = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(beforeEvt);
    expect(beforeEvt.defaultPrevented).toBe(true);

    window.dispatchEvent(new Event('pagehide'));
    expect(fetchMock).toHaveBeenCalledWith('/app/closed', {
      method: 'POST',
      headers: { 'X-CSRF-Token': 'csrf-tok' },
      keepalive: true,
    });

    const buttons = Array.from(el.querySelectorAll('button'));
    const lockBtn = buttons.find((b) => b.textContent === 'Vergrendelen');
    const signoutBtn = buttons.find((b) => b.textContent === 'Afmelden');

    fetchMock.mockClear();
    lockBtn.click();
    expect(fetchMock).toHaveBeenCalledWith('/lock', {
      method: 'POST',
      headers: { 'X-CSRF-Token': 'csrf-tok' },
    });

    const afterEvt = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(afterEvt);
    expect(afterEvt.defaultPrevented).toBe(false);

    fetchMock.mockClear();
    window.dispatchEvent(new Event('pagehide'));
    expect(fetchMock).not.toHaveBeenCalled();

    fetchMock.mockClear();
    signoutBtn.click();
    expect(fetchMock).toHaveBeenCalledWith('/signout', {
      method: 'POST',
      headers: { 'X-CSRF-Token': 'csrf-tok' },
    });
  });
});
