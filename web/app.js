import { LitElement, nothing } from 'lit';
import { SignalWatcher, html } from '@lit-labs/signals';

export class CowFusApp extends SignalWatcher(LitElement) {
	createRenderRoot() {
		return this;
	}

	constructor() {
		super();
		this._sub = '';
		this._adDisplay = '';
		this._outlookURL = '';
		this._intranetURL = '';
		this._csrf = '';
		this._closingForAction = false;
		this._hbTimer = null;

		this._onBeforeUnload = (e) => {
			if (!this._closingForAction) {
				e.preventDefault();
				e.returnValue = '';
			}
		};
		this._onPageHide = () => {
			if (!this._closingForAction) {
				fetch('/app/closed', {
					method: 'POST',
					headers: { 'X-CSRF-Token': this._csrf },
					keepalive: true
				}).catch(() => {});
			}
		};
	}

	connectedCallback() {
		super.connectedCallback();
		this._sub = this.dataset.sub || '';
		this._adDisplay = this.dataset.adDisplay || '';
		this._outlookURL = this.dataset.outlookUrl || '';
		this._intranetURL = this.dataset.intranetUrl || '';
		this._csrf = this.dataset.csrf || '';

		window.addEventListener('beforeunload', this._onBeforeUnload);
		window.addEventListener('pagehide', this._onPageHide);
		this._hbTimer = setInterval(() => {
			fetch('/app/hb', {
				method: 'POST',
				headers: { 'X-CSRF-Token': this._csrf },
				keepalive: true
			}).catch(() => {});
		}, 1000);
	}

	disconnectedCallback() {
		super.disconnectedCallback();
		window.removeEventListener('beforeunload', this._onBeforeUnload);
		window.removeEventListener('pagehide', this._onPageHide);
		if (this._hbTimer) clearInterval(this._hbTimer);
	}

	_doAction(path) {
		this._closingForAction = true;
		fetch(path, {
			method: 'POST',
			headers: { 'X-CSRF-Token': this._csrf }
		});
	}

	render() {
		return html`
			<h2>cow-fus Session Active</h2>
			<p>
				Entra ID: <b>${this._sub}</b><br>
				AD Account: <b>${this._adDisplay}</b>
			</p>
			<button type="button" class="btn-primary-alt" @click=${() => window.open(this._outlookURL, '_blank', 'noopener,noreferrer')}>Open Outlook Online</button>
			${this._intranetURL ? html`<button type="button" class="btn-primary-alt" @click=${() => window.open(this._intranetURL, '_blank', 'noopener,noreferrer')}>Open Intranet</button>` : nothing}
			<button type="button" @click=${() => this._doAction('/lock')}>Vergrendelen</button>
			<button type="button" @click=${() => this._doAction('/signout')}>Afmelden</button>
		`;
	}
}

customElements.define('cow-fus-app', CowFusApp);
