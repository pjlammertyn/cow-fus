import { LitElement, nothing } from 'lit';
import { SignalWatcher, html } from '@lit-labs/signals';

export class CowFusRetry extends SignalWatcher(LitElement) {
	createRenderRoot() {
		return this;
	}

	constructor() {
		super();
		this._title = '';
		this._detail = '';
		this._onKeyDown = (e) => {
			if (e.key === 'Enter' || e.key === 'Escape') {
				e.preventDefault();
				history.back();
			}
		};
	}

	connectedCallback() {
		super.connectedCallback();
		this._title = this.dataset.title || '';
		this._detail = this.dataset.detail || '';
		document.addEventListener('keydown', this._onKeyDown);
	}

	disconnectedCallback() {
		super.disconnectedCallback();
		document.removeEventListener('keydown', this._onKeyDown);
	}

	firstUpdated() {
		const btn = this.querySelector('#retryBtn');
		if (btn) btn.focus();
	}

	render() {
		return html`
			<h2>${this._title}</h2>
			${this._detail ? html`<p class="m">${this._detail}</p>` : nothing}
			<button id="retryBtn" type="button" @click=${() => history.back()}>Opnieuw proberen</button>
		`;
	}
}

customElements.define('cow-fus-retry', CowFusRetry);
