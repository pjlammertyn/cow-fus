import { LitElement } from 'lit';
import { SignalWatcher, signal, html } from '@lit-labs/signals';
import { screensaverActive } from './state.js';

export class CowFusDebugLog extends SignalWatcher(LitElement) {
	createRenderRoot() {
		return this;
	}

	constructor() {
		super();
		this.entries = signal([]);
		this.lineCount = signal(0);
		this.stickToBottom = signal(true);
		this._flowQuery = '';
		this._seq = 0;
		this._pollTimer = null;
	}

	connectedCallback() {
		super.connectedCallback();
		this._flowQuery = this.dataset.flowQuery || '';
		this._pollLogs();
	}

	disconnectedCallback() {
		super.disconnectedCallback();
		if (this._pollTimer) clearTimeout(this._pollTimer);
	}

	updated() {
		if (this.stickToBottom.get()) {
			const el = this.querySelector('#dbgLogBody');
			if (el) el.scrollTop = el.scrollHeight;
		}
	}

	_onScroll(e) {
		const el = e.target;
		this.stickToBottom.set((el.scrollHeight - el.scrollTop - el.clientHeight) < 28);
	}

	_clear(e) {
		e.preventDefault();
		this.entries.set([]);
		this.lineCount.set(0);
		this.stickToBottom.set(true);
	}

	async _pollLogs() {
		try {
			const res = await fetch('/debug-logs?since=' + this._seq + this._flowQuery, { cache: 'no-store' });
			if (res.ok) {
				const data = await res.json();
				if (data && Array.isArray(data.entries) && data.entries.length > 0) {
					const next = this.entries.get().slice();
					for (const e of data.entries) {
						if (e.seq > this._seq) this._seq = e.seq;
						next.push(e);
					}
					const trimmed = next.length > 300 ? next.slice(next.length - 300) : next;
					this.lineCount.set(this.lineCount.get() + data.entries.length);
					this.entries.set(trimmed);
				}
			}
		} catch (e) {}
		this._pollTimer = setTimeout(() => this._pollLogs(), screensaverActive.get() ? 2000 : 500);
	}

	_rowColor(msg) {
		const lower = (msg || '').toLowerCase();
		if (lower.includes('error') || lower.includes('failed')) return '#ff8a80';
		if (lower.includes(' ok') || lower.includes('matched')) return '#81c784';
		return '';
	}

	render() {
		const list = this.entries.get();
		const stick = this.stickToBottom.get();
		return html`
			<div id="dbgPanel" class="dbg-panel">
				<div class="dbg-header">
					<span><b>Debug Log</b> <span class="dbg-count">(${this.lineCount.get()})</span></span>
					<span class="dbg-controls">
						<span class="dbg-stick">${stick ? 'auto-scroll: aan' : 'auto-scroll: gepauzeerd'}</span>
						<a href="#" class="dbg-clear" @click=${this._clear}>Wissen</a>
					</span>
				</div>
				<div id="dbgLogBody" class="dbg-body" @scroll=${this._onScroll}>
					${list.map((e) => {
						const color = this._rowColor(e.msg);
						return html`<div style=${color ? 'color:' + color : ''}>[${e.time}] ${e.msg}</div>`;
					})}
				</div>
			</div>
		`;
	}
}

customElements.define('cow-fus-debug-log', CowFusDebugLog);
