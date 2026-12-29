import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { screensaverActive } from './state.js';
import './login.js';

function jsonResponse(body, ok = true) {
  return Promise.resolve({
    ok,
    json: () => Promise.resolve(body),
  });
}

async function mountLogin(attrs = {}) {
  const el = document.createElement('cow-fus-login');
  el.dataset.flow = attrs.flow ?? 'flow-123';
  el.dataset.hint = attrs.hint ?? '';
  el.dataset.placeholderU = attrs.placeholderU ?? 'user@example.lan';
  el.dataset.hasReader = attrs.hasReader ?? 'false';
  document.body.appendChild(el);
  await el.updateComplete;
  return el;
}

describe('cow-fus-login', () => {
  let fetchMock;

  beforeEach(() => {
    vi.useFakeTimers();
    screensaverActive.set(false);
    fetchMock = vi.fn(() => jsonResponse({ status: 'none', reader: false }));
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    document.body.innerHTML = '';
    screensaverActive.set(false);
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('renders reader UI only when data-has-reader is true', async () => {
    const without = await mountLogin({ hasReader: 'false' });
    expect(without.querySelector('#badgeIconWrap')).toBeNull();
    expect(without.querySelector('#badgeBox')).toBeNull();
    without.remove();

    const withReader = await mountLogin({ hasReader: 'true' });
    expect(withReader.querySelector('#badgeIconWrap')).not.toBeNull();
    expect(withReader.querySelector('#badgeBox')).not.toBeNull();
  });

  it('pre-fills username from hint and clears via #clearUBtn', async () => {
    const el = await mountLogin({ hint: 'nurse1' });
    const uInput = el.querySelector('#uInput');
    expect(uInput.value).toBe('nurse1');
    const clearBtn = el.querySelector('#clearUBtn');
    expect(clearBtn).not.toBeNull();

    clearBtn.click();
    await el.updateComplete;

    expect(el.querySelector('#uInput').value).toBe('');
    expect(el.querySelector('#clearUBtn')).toBeNull();
  });

  it('prevents submit with empty password and shows loading with password', async () => {
    const el = await mountLogin();
    const form = el.querySelector('#loginForm');

    const emptyEvent = new Event('submit', { cancelable: true, bubbles: true });
    form.dispatchEvent(emptyEvent);
    await el.updateComplete;
    expect(emptyEvent.defaultPrevented).toBe(true);
    expect(el.querySelector('#loginLoading').style.display).toBe('none');

    const pInput = el.querySelector('#pInput');
    pInput.value = 'secret';
    pInput.dispatchEvent(new Event('input'));
    await el.updateComplete;

    const validEvent = new Event('submit', { cancelable: true, bubbles: true });
    form.dispatchEvent(validEvent);
    await el.updateComplete;
    expect(validEvent.defaultPrevented).toBe(false);
    expect(el.querySelector('#loginLoading').style.display).toBe('block');
    expect(el.querySelector('#loadingTitle').textContent).toBe('Bezig met aanmelden...');
  });

  it('handles need_password badge poll and reset via cancel link', async () => {
    fetchMock.mockImplementation((url, opts) => {
      if (url.startsWith('/badge-clear')) {
        return Promise.resolve({ ok: true });
      }
      return jsonResponse({
        status: 'need_password',
        reader: true,
        sam: 'nurse1',
        displayName: 'Nurse One',
      });
    });

    const el = await mountLogin({ hasReader: 'true' });
    await vi.advanceTimersByTimeAsync(0);
    await el.updateComplete;

    const card = el.querySelector('#userBadgeCard');
    expect(card).not.toBeNull();
    expect(card.textContent).toContain('Nurse One');
    expect(card.textContent).toContain('nurse1');
    expect(el.querySelector('#uWrap').style.display).toBe('none');
    expect(el.querySelector('#uInput').value).toBe('nurse1');
    expect(el.querySelector('#cancelBadge')).not.toBeNull();

    el.querySelector('#cancelBadge a').click();
    await el.updateComplete;

    expect(fetchMock).toHaveBeenCalledWith('/badge-clear?flow=flow-123', { method: 'POST' });
    expect(el.querySelector('#userBadgeCard')).toBeNull();
    expect(el.querySelector('#uWrap').style.display).toBe('block');
    expect(el.querySelector('#uInput').value).toBe('');
  });

  it('handles enroll_badge poll, opt-in checkbox, and cancel link', async () => {
    fetchMock.mockImplementation((url) => {
      if (url.startsWith('/badge-clear')) {
        return Promise.resolve({ ok: true });
      }
      return jsonResponse({ status: 'enroll_badge', reader: true, badge: 'AABBCCDD' });
    });

    const el = await mountLogin({ hasReader: 'true' });
    await vi.advanceTimersByTimeAsync(0);
    await el.updateComplete;

    expect(el.querySelector('#enrollBadgeCard')).not.toBeNull();
    expect(el.querySelector('#enrollInput').value).toBe('AABBCCDD');
    const confirm = el.querySelector('#enrollConfirmInput');
    expect(confirm).not.toBeNull();
    expect(confirm.checked).toBe(false);

    confirm.checked = true;
    confirm.dispatchEvent(new Event('change'));
    await el.updateComplete;
    expect(el.enrollConfirm.get()).toBe(true);

    const cancelLink = el.querySelector('#cancelBadge a');
    expect(cancelLink).not.toBeNull();
    expect(cancelLink.textContent).toBe('Badge niet koppelen');
    cancelLink.click();
    await el.updateComplete;

    expect(fetchMock).toHaveBeenCalledWith('/badge-clear?flow=flow-123', { method: 'POST' });
    expect(el.querySelector('#enrollBadgeCard')).toBeNull();
    expect(el.enrollConfirm.get()).toBe(false);
  });

  it('handles badge_error poll with server message and fallback', async () => {
    fetchMock.mockImplementationOnce(() =>
      jsonResponse({ status: 'badge_error', reader: true, message: 'Custom card error' })
    );

    const el = await mountLogin({ hasReader: 'true' });
    await vi.advanceTimersByTimeAsync(0);
    await el.updateComplete;
    expect(el.querySelector('#badgeErrorCard').textContent).toContain('Custom card error');

    fetchMock.mockImplementationOnce(() =>
      jsonResponse({ status: 'badge_error', reader: true, message: '' })
    );
    await vi.advanceTimersByTimeAsync(250);
    await el.updateComplete;
    expect(el.querySelector('#badgeErrorCard').textContent).toContain(
      'Deze badge wordt niet herkend.'
    );
  });

  it('handles logging_in poll and stops further polling', async () => {
    fetchMock.mockImplementation(() =>
      jsonResponse({ status: 'logging_in', reader: true, sam: 'nurse2' })
    );

    const el = await mountLogin({ hasReader: 'true' });
    await vi.advanceTimersByTimeAsync(0);
    await el.updateComplete;

    expect(el.querySelector('#loginLoading').style.display).toBe('block');
    expect(el.querySelector('#loadingTitle').textContent).toBe(
      'Welkom nurse2, uw sessie wordt gestart...'
    );

    const calls = fetchMock.mock.calls.length;
    await vi.advanceTimersByTimeAsync(5000);
    expect(fetchMock.mock.calls.length).toBe(calls);
  });

  it('on none poll clears error and resets user mode but keeps enroll mode with typed input', async () => {
    fetchMock
      .mockImplementationOnce(() =>
        jsonResponse({ status: 'badge_error', reader: true, message: 'Oops' })
      )
      .mockImplementationOnce(() =>
        jsonResponse({ status: 'need_password', reader: true, sam: 'n1', displayName: 'N1' })
      )
      .mockImplementationOnce(() => jsonResponse({ status: 'none', reader: true }))
      .mockImplementationOnce(() => Promise.resolve({ ok: true }));

    const el = await mountLogin({ hasReader: 'true' });
    await vi.advanceTimersByTimeAsync(0);
    await el.updateComplete;
    expect(el.querySelector('#badgeErrorCard')).not.toBeNull();

    await vi.advanceTimersByTimeAsync(250);
    await el.updateComplete;
    expect(el.querySelector('#userBadgeCard')).not.toBeNull();

    await vi.advanceTimersByTimeAsync(250);
    await el.updateComplete;
    expect(el.querySelector('#badgeErrorCard')).toBeNull();
    expect(el.querySelector('#userBadgeCard')).toBeNull();

    fetchMock.mockImplementationOnce(() =>
      jsonResponse({ status: 'enroll_badge', reader: true, badge: '112233' })
    );
    await vi.advanceTimersByTimeAsync(250);
    await el.updateComplete;
    expect(el.querySelector('#enrollBadgeCard')).not.toBeNull();

    const uInput = el.querySelector('#uInput');
    uInput.value = 'typing';
    uInput.dispatchEvent(new Event('input'));
    await el.updateComplete;

    fetchMock.mockImplementationOnce(() => jsonResponse({ status: 'none', reader: true }));
    await vi.advanceTimersByTimeAsync(250);
    await el.updateComplete;
    expect(el.querySelector('#enrollBadgeCard')).not.toBeNull();
  });

  it('updates badge indicator and wakes screensaver on new indicatorSeq', async () => {
    screensaverActive.set(true);
    fetchMock.mockImplementationOnce(() =>
      jsonResponse({ status: 'none', reader: true, indicator: 'ok', indicatorSeq: 1 })
    );

    const el = await mountLogin({ hasReader: 'true' });
    await vi.advanceTimersByTimeAsync(0);
    await el.updateComplete;

    expect(screensaverActive.get()).toBe(false);
    expect(el.querySelector('#badgeIcon').className).toBe('badge-ico ok');
    expect(el.querySelector('#badgeIconLbl').textContent).toBe('Badge goed ingelezen');

    fetchMock.mockImplementationOnce(() =>
      jsonResponse({ status: 'none', reader: true, indicator: 'fail', indicatorSeq: 2 })
    );
    await vi.advanceTimersByTimeAsync(250);
    await el.updateComplete;

    expect(el.querySelector('#badgeIcon').className).toBe('badge-ico fail');
    expect(el.querySelector('#badgeIconLbl').textContent).toBe(
      'Badge niet goed ingelezen — probeer opnieuw'
    );
  });

  it('activates screensaver after 5 minutes, slows polling to 2000ms, wakes on keydown', async () => {
    const el = await mountLogin({ hasReader: 'true' });
    await vi.advanceTimersByTimeAsync(0);

    await vi.advanceTimersByTimeAsync(5 * 60 * 1000);
    await el.updateComplete;

    expect(screensaverActive.get()).toBe(true);
    expect(el.querySelector('#screensaver')).not.toBeNull();

    const callsAtStart = fetchMock.mock.calls.length;
    await vi.advanceTimersByTimeAsync(1900);
    expect(fetchMock.mock.calls.length).toBe(callsAtStart);
    await vi.advanceTimersByTimeAsync(150);
    expect(fetchMock.mock.calls.length).toBe(callsAtStart + 1);

    document.dispatchEvent(new Event('keydown'));
    await el.updateComplete;
    expect(screensaverActive.get()).toBe(false);
    expect(el.querySelector('#screensaver')).toBeNull();
  });

  it('does not activate screensaver while logging in', async () => {
    const el = await mountLogin();
    el.isLoggingIn.set(true);
    await vi.advanceTimersByTimeAsync(6 * 60 * 1000);
    expect(screensaverActive.get()).toBe(false);
  });

  it('stops polling and timers on disconnect', async () => {
    const el = await mountLogin();
    await vi.advanceTimersByTimeAsync(0);
    const calls = fetchMock.mock.calls.length;
    el.remove();

    await vi.advanceTimersByTimeAsync(10 * 60 * 1000);
    expect(fetchMock.mock.calls.length).toBe(calls);
    expect(screensaverActive.get()).toBe(false);
  });
});
