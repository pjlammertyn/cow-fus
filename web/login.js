import { LitElement, nothing } from 'lit';
import { SignalWatcher, signal, html } from '@lit-labs/signals';
import { screensaverActive } from './state.js';

const SCREENSAVER_MS = 5 * 60 * 1000; // 5 minuten

export class CowFusLogin extends SignalWatcher(LitElement) {
	// Light DOM (no Shadow DOM) so global /static/style.css applies directly.
	createRenderRoot() {
		return this;
	}

	constructor() {
		super();
		this.hasReader = signal(false);
		this.badgeMode = signal(''); // '' | 'user' | 'enroll'
		this.badgeSam = signal('');
		this.badgeDisplayName = signal('');
		this.enrollUID = signal('');
		this.enrollConfirm = signal(false);
		this.badgeError = signal('');
		this.indicator = signal(''); // '' | 'ok' | 'fail'
		this.isLoggingIn = signal(false);
		this.loadingTitle = signal('Bezig met aanmelden...');
		this.username = signal('');
		this.password = signal('');

		this._flow = '';
		this._placeholderU = '';
		this._initialHint = '';
		this._lastIndicatorSeq = 0;
		this._lastActivity = Date.now();
		this._pollTimer = null;
		this._ssTimer = null;
		this._onActivity = () => this._wakeScreensaver();
	}

	connectedCallback() {
		super.connectedCallback();
		this._flow = this.dataset.flow || '';
		this._placeholderU = this.dataset.placeholderU || '';
		this._initialHint = this.dataset.hint || '';
		this.hasReader.set(this.dataset.hasReader === 'true');
		if (this._initialHint) {
			this.username.set(this._initialHint);
		}

		['mousemove', 'mousedown', 'keydown', 'touchstart', 'wheel'].forEach((evt) => {
			document.addEventListener(evt, this._onActivity, { passive: true });
		});

		this._ssTimer = setInterval(() => {
			if (!screensaverActive.get() && !this.isLoggingIn.get() && (Date.now() - this._lastActivity >= SCREENSAVER_MS)) {
				screensaverActive.set(true);
			}
		}, 5000);

		this._pollBadge();
	}

	disconnectedCallback() {
		super.disconnectedCallback();
		['mousemove', 'mousedown', 'keydown', 'touchstart', 'wheel'].forEach((evt) => {
			document.removeEventListener(evt, this._onActivity);
		});
		if (this._ssTimer) clearInterval(this._ssTimer);
		if (this._pollTimer) clearTimeout(this._pollTimer);
	}

	firstUpdated() {
		if (this._initialHint) {
			this._focus('pInput');
		} else {
			this._focus('uInput');
		}
	}

	_focus(id) {
		requestAnimationFrame(() => {
			const el = this.querySelector('#' + id);
			if (el) el.focus();
		});
	}

	_wakeScreensaver() {
		this._lastActivity = Date.now();
		if (screensaverActive.get()) {
			screensaverActive.set(false);
			if (!this.isLoggingIn.get()) {
				if (this.badgeMode.get() === 'user') {
					this._focus('pInput');
				} else {
					this._focus('uInput');
				}
			}
		}
	}

	_showLoading(msg) {
		this.isLoggingIn.set(true);
		this._wakeScreensaver();
		if (msg) this.loadingTitle.set(msg);
	}

	_onSubmit(e) {
		if (this.password.get() === '') {
			e.preventDefault();
			this._focus('pInput');
			return;
		}
		this._showLoading('Bezig met aanmelden...');
	}

	_clearUsername() {
		this.username.set('');
		this._focus('uInput');
	}

	_showBadgeUser(sam, displayName) {
		this.badgeMode.set('user');
		this.badgeSam.set(sam);
		this.badgeDisplayName.set(displayName);
		this.enrollUID.set('');
		this.enrollConfirm.set(false);
		this.badgeError.set('');
		this.username.set(sam);
		this.password.set('');
		this._focus('pInput');
	}

	_showEnrollBadge(uid) {
		this.badgeMode.set('enroll');
		this.enrollUID.set(uid);
		this.enrollConfirm.set(false);
		this.badgeSam.set('');
		this.badgeDisplayName.set('');
		this.badgeError.set('');
		this.username.set('');
		this.password.set('');
		this._focus('uInput');
	}

	_resetBadgeMode(e) {
		if (e) e.preventDefault();
		this.badgeMode.set('');
		this.badgeSam.set('');
		this.badgeDisplayName.set('');
		this.enrollUID.set('');
		this.enrollConfirm.set(false);
		this.username.set('');
		this.password.set('');
		fetch('/badge-clear?flow=' + encodeURIComponent(this._flow), { method: 'POST' });
		this._focus('uInput');
	}

	_updateIndicator(state, seq) {
		if (seq && seq !== this._lastIndicatorSeq) {
			this._lastIndicatorSeq = seq;
			if (state === 'ok' || state === 'fail') {
				this._wakeScreensaver();
			}
		}
		this.indicator.set(state || '');
	}

	async _pollBadge() {
		if (this.isLoggingIn.get()) return;
		try {
			const res = await fetch('/badge-poll?flow=' + encodeURIComponent(this._flow));
			if (res.ok) {
				const data = await res.json();
				if (typeof data.reader === 'boolean') {
					this.hasReader.set(data.reader);
				}
				this._updateIndicator(data.indicator || '', data.indicatorSeq || 0);
				if (data.status === 'logging_in') {
					this._showLoading('Welkom ' + (data.sam || '') + ', uw sessie wordt gestart...');
					return;
				} else if (data.status === 'need_password') {
					if (this.badgeMode.get() !== 'user' || data.sam !== this.badgeSam.get()) {
						this._wakeScreensaver();
						this._showBadgeUser(data.sam, data.displayName);
					}
				} else if (data.status === 'enroll_badge' && data.badge) {
					if (this.badgeMode.get() !== 'enroll' || data.badge !== this.enrollUID.get()) {
						this._wakeScreensaver();
						this._showEnrollBadge(data.badge);
					}
				} else if (data.status === 'badge_error') {
					this._wakeScreensaver();
					this.badgeError.set(data.message || 'Deze badge wordt niet herkend.');
				} else if (data.status === 'none') {
					this.badgeError.set('');
					if (this.badgeMode.get() !== '') {
						const uVal = this.username.get().trim();
						const pVal = this.password.get();
						if (this.badgeSam.get() !== '' || (uVal === '' && pVal === '')) {
							this._resetBadgeMode();
						}
					}
				}
			}
		} catch (e) {}
		this._pollTimer = setTimeout(() => this._pollBadge(), screensaverActive.get() ? 2000 : 250);
	}

	render() {
		const hasReader = this.hasReader.get();
		const mode = this.badgeMode.get();
		const ind = this.indicator.get();
		const loggingIn = this.isLoggingIn.get();
		const errMsg = this.badgeError.get();
		const username = this.username.get();
		const password = this.password.get();
		const ss = screensaverActive.get();

		const icoClass = ind === 'ok' ? 'badge-ico ok' : ind === 'fail' ? 'badge-ico fail' : 'badge-ico';
		const indLabel = ind === 'ok'
			? 'Badge goed ingelezen'
			: ind === 'fail'
				? 'Badge niet goed ingelezen — probeer opnieuw'
				: '';
		const indColor = ind === 'ok' ? '#2ecc71' : ind === 'fail' ? '#ff9800' : '#9cc4eb';

		return html`
			<h2 class="page-title">Inloggen</h2>

			${hasReader ? html`
				<div id="badgeIconWrap" class="badge-ico-wrap">
					<div id="badgeIcon" class=${icoClass} title="Badge-lezer status">
						<svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
							<rect x="2" y="5" width="20" height="14" rx="2.5"></rect>
							<circle cx="8.5" cy="11" r="2"></circle>
							<path d="M5.5 16c.6-1.4 1.7-2 3-2s2.4.6 3 2"></path>
							<line x1="14.5" y1="10" x2="19" y2="10"></line>
							<line x1="14.5" y1="14" x2="18" y2="14"></line>
						</svg>
					</div>
					<div id="badgeIconLbl" class="badge-ico-lbl" style="color:${indColor}">${indLabel}</div>
				</div>
			` : nothing}

			<div id="loginLoading" class="loading-box" style="display:${loggingIn ? 'block' : 'none'}">
				<div class="spinner"></div>
				<div id="loadingTitle" class="loading-title">${this.loadingTitle.get()}</div>
				<div class="m loading-sub">Uw sessie wordt klaargemaakt, een ogenblik geduld...</div>
			</div>

			<div style="display:${loggingIn ? 'none' : 'block'}">
				${hasReader && mode === '' ? html`
					<div id="badgeBox" class="badge-box">
						💳 Scan uw badge om in te loggen<br>
						<span class="badge-box-sub">of meld handmatig aan met gebruikersnaam en wachtwoord</span><br>
						<span class="badge-box-note">Bij inloggen met uw badge dient u per shift éénmaal uw wachtwoord in te geven.</span>
					</div>
				` : nothing}

				${mode === 'user' ? html`
					<div id="userBadgeCard" class="badge-card badge-card-user" style="display:block">
						<div class="badge-card-name">${this.badgeDisplayName.get()}</div>
						<div class="badge-card-sub">${this.badgeSam.get()}</div>
						<div class="badge-card-hint">Voer eenmalig uw wachtwoord in voor deze shift:</div>
					</div>
				` : nothing}

				${mode === 'enroll' ? html`
					<div id="enrollBadgeCard" class="badge-card badge-card-enroll" style="display:block">
						<div class="badge-card-title-warn">💳 Nieuwe badge gedetecteerd</div>
						<div class="badge-card-body">Meld éénmalig aan met uw gebruikersnaam en wachtwoord om deze badge automatisch aan uw account te koppelen:</div>
						<label class="enroll-confirm">
							<input
								id="enrollConfirmInput"
								type="checkbox"
								name="enroll_confirm"
								value="1"
								.checked=${this.enrollConfirm.get()}
								@change=${(e) => this.enrollConfirm.set(e.target.checked)}
							>
							Koppel deze badge aan mijn account
						</label>
					</div>
				` : nothing}

				${errMsg ? html`
					<div id="badgeErrorCard" class="badge-card badge-card-error" style="display:block">
						<div class="badge-card-title-err">⚠️ Badge niet herkend</div>
						<div class="badge-card-body">${errMsg}</div>
					</div>
				` : nothing}

				<form id="loginForm" method="post" action="/login" @submit=${this._onSubmit}>
					<input type="hidden" name="flow" .value=${this._flow}>
					<input type="hidden" id="enrollInput" name="enroll_badge" .value=${this.enrollUID.get()}>
					<div id="uWrap" class="input-wrap" style="display:${mode === 'user' ? 'none' : 'block'}">
						<input
							id="uInput"
							class="input-with-clear"
							name="u"
							placeholder=${this._placeholderU}
							.value=${username}
							autocomplete="off"
							@input=${(e) => this.username.set(e.target.value)}
						>
						${username.length > 0 ? html`
							<span id="clearUBtn" class="clear-btn" style="display:block" title="Wissen" @click=${this._clearUsername}>&#10005;</span>
						` : nothing}
					</div>
					<input
						id="pInput"
						name="p"
						type="password"
						placeholder="wachtwoord"
						.value=${password}
						@input=${(e) => this.password.set(e.target.value)}
					>
					<button id="subBtn">Log in</button>
				</form>

				${mode === 'user' || mode === 'enroll' ? html`
					<div id="cancelBadge" class="cancel-badge" style="display:block">
						<a href="#" @click=${this._resetBadgeMode}>${mode === 'enroll' ? 'Badge niet koppelen' : 'Ander account gebruiken'}</a>
					</div>
				` : nothing}
			</div>

			${ss ? html`<div id="screensaver" class="screensaver" style="display:block"></div>` : nothing}
		`;
	}
}

customElements.define('cow-fus-login', CowFusLogin);
