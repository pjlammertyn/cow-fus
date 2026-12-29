import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import './retry.js';

async function mountRetry(attrs = {}) {
  const el = document.createElement('cow-fus-retry');
  el.dataset.title = attrs.title ?? 'Aanmelden mislukt';
  el.dataset.detail = attrs.detail ?? '';
  document.body.appendChild(el);
  await el.updateComplete;
  return el;
}

describe('cow-fus-retry', () => {
  let backSpy;

  beforeEach(() => {
    backSpy = vi.spyOn(history, 'back').mockImplementation(() => {});
  });

  afterEach(() => {
    document.body.innerHTML = '';
    vi.restoreAllMocks();
  });

  it('renders title and optional detail', async () => {
    const noDetail = await mountRetry({ title: 'Title Only', detail: '' });
    expect(noDetail.querySelector('h2').textContent).toBe('Title Only');
    expect(noDetail.querySelector('p.m')).toBeNull();
    noDetail.remove();

    const withDetail = await mountRetry({ title: 'Failed', detail: 'Try again' });
    expect(withDetail.querySelector('p.m').textContent).toBe('Try again');
  });

  it('focuses #retryBtn on first render and calls history.back() on click', async () => {
    const el = await mountRetry();
    const btn = el.querySelector('#retryBtn');
    expect(document.activeElement).toBe(btn);

    btn.click();
    expect(backSpy).toHaveBeenCalledTimes(1);
  });

  it('handles Enter and Escape keydown and ignores other keys', async () => {
    const el = await mountRetry();

    const spaceEvt = new KeyboardEvent('keydown', { key: ' ', cancelable: true });
    document.dispatchEvent(spaceEvt);
    expect(spaceEvt.defaultPrevented).toBe(false);
    expect(backSpy).not.toHaveBeenCalled();

    const enterEvt = new KeyboardEvent('keydown', { key: 'Enter', cancelable: true });
    document.dispatchEvent(enterEvt);
    expect(enterEvt.defaultPrevented).toBe(true);
    expect(backSpy).toHaveBeenCalledTimes(1);

    const escEvt = new KeyboardEvent('keydown', { key: 'Escape', cancelable: true });
    document.dispatchEvent(escEvt);
    expect(escEvt.defaultPrevented).toBe(true);
    expect(backSpy).toHaveBeenCalledTimes(2);

    el.remove();
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', cancelable: true }));
    expect(backSpy).toHaveBeenCalledTimes(2);
  });
});
