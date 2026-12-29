import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { screensaverActive } from './state.js';
import './debug.js';

function logsResponse(entries, ok = true) {
  return Promise.resolve({
    ok,
    json: () => Promise.resolve({ entries }),
  });
}

async function mountDebug(flowQuery = '') {
  const el = document.createElement('cow-fus-debug-log');
  el.dataset.flowQuery = flowQuery;
  document.body.appendChild(el);
  await el.updateComplete;
  return el;
}

describe('cow-fus-debug-log', () => {
  let fetchMock;

  beforeEach(() => {
    vi.useFakeTimers();
    screensaverActive.set(false);
    fetchMock = vi.fn(() => logsResponse([]));
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    document.body.innerHTML = '';
    screensaverActive.set(false);
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('polls with flowQuery, renders entries, advances since, and maps row colors', async () => {
    fetchMock
      .mockImplementationOnce(() =>
        logsResponse([
          { seq: 1, time: '12:00:01', msg: 'plain info' },
          { seq: 2, time: '12:00:02', msg: 'card error happened' },
          { seq: 3, time: '12:00:03', msg: 'auth failed' },
          { seq: 4, time: '12:00:04', msg: 'badge ok' },
          { seq: 5, time: '12:00:05', msg: 'user matched' },
        ])
      )
      .mockImplementation(() => logsResponse([]));

    const el = await mountDebug('&flow=abc');
    await vi.advanceTimersByTimeAsync(0);
    await el.updateComplete;

    expect(fetchMock).toHaveBeenCalledWith('/debug-logs?since=0&flow=abc', { cache: 'no-store' });
    expect(el.querySelector('.dbg-count').textContent).toBe('(5)');

    const rows = Array.from(el.querySelectorAll('#dbgLogBody > div'));
    expect(rows).toHaveLength(5);
    expect(rows[0].textContent).toBe('[12:00:01] plain info');
    expect(rows[0].getAttribute('style')).toBe('');
    expect(rows[1].getAttribute('style')).toContain('#ff8a80');
    expect(rows[2].getAttribute('style')).toContain('#ff8a80');
    expect(rows[3].getAttribute('style')).toContain('#81c784');
    expect(rows[4].getAttribute('style')).toContain('#81c784');

    await vi.advanceTimersByTimeAsync(500);
    expect(fetchMock).toHaveBeenLastCalledWith('/debug-logs?since=5&flow=abc', {
      cache: 'no-store',
    });
  });

  it('caps rendered rows at 300 while keeping cumulative lineCount', async () => {
    const batch = Array.from({ length: 320 }, (_, i) => ({
      seq: i + 1,
      time: '12:00:00',
      msg: `line ${i + 1}`,
    }));
    fetchMock.mockImplementationOnce(() => logsResponse(batch));

    const el = await mountDebug();
    await vi.advanceTimersByTimeAsync(0);
    await el.updateComplete;

    expect(el.querySelector('.dbg-count').textContent).toBe('(320)');
    const rows = el.querySelectorAll('#dbgLogBody > div');
    expect(rows).toHaveLength(300);
    expect(rows[0].textContent).toBe('[12:00:00] line 21');
    expect(rows[299].textContent).toBe('[12:00:00] line 320');
  });

  it('clears logs and resets stickToBottom via Wissen', async () => {
    fetchMock.mockImplementationOnce(() =>
      logsResponse([{ seq: 1, time: '12:00:01', msg: 'entry' }])
    );

    const el = await mountDebug();
    await vi.advanceTimersByTimeAsync(0);
    await el.updateComplete;

    const body = el.querySelector('#dbgLogBody');
    Object.defineProperty(body, 'scrollHeight', { value: 500, configurable: true });
    Object.defineProperty(body, 'clientHeight', { value: 100, configurable: true });
    Object.defineProperty(body, 'scrollTop', { value: 100, configurable: true, writable: true });
    body.dispatchEvent(new Event('scroll'));
    await el.updateComplete;
    expect(el.querySelector('.dbg-stick').textContent).toBe('auto-scroll: gepauzeerd');

    body.scrollTop = 380;
    body.dispatchEvent(new Event('scroll'));
    await el.updateComplete;
    expect(el.querySelector('.dbg-stick').textContent).toBe('auto-scroll: aan');

    body.scrollTop = 0;
    body.dispatchEvent(new Event('scroll'));
    await el.updateComplete;
    expect(el.querySelector('.dbg-stick').textContent).toBe('auto-scroll: gepauzeerd');

    el.querySelector('.dbg-clear').click();
    await el.updateComplete;
    expect(el.querySelector('.dbg-count').textContent).toBe('(0)');
    expect(el.querySelectorAll('#dbgLogBody > div')).toHaveLength(0);
    expect(el.querySelector('.dbg-stick').textContent).toBe('auto-scroll: aan');
  });

  it('uses 2000ms poll interval when screensaverActive is true and clears timer on disconnect', async () => {
    screensaverActive.set(true);
    const el = await mountDebug();
    await vi.advanceTimersByTimeAsync(0);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(1900);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(100);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    el.remove();
    await vi.advanceTimersByTimeAsync(5000);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });
});
