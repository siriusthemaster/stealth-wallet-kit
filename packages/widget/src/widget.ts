import { verifyChainAndDeploymentConfig } from "./config.js";
import {
  DualFinishPaymentController,
  type PaymentStatus,
  type PersistedPaymentRecord
} from "./flow.js";
import { deriveVerifiedStealthAddress, type VerifiedDerivedStealthAddress } from "./stealth.js";
import { paymentRequestToFile } from "./payment-request.js";
import { PaymentRequestSession, type RequestControl, type RequestView } from "./request-session.js";

export interface EphemeralPayConfig {
  recipient: string;
  amount: string;
  asset: string;
  chainId: number;
  relayerUrl?: string;
  gatewayUrl?: string;
  /** Signed payment request text (`ephreq1:...` or JSON). Takes precedence over `recipient`. */
  request?: string;
}

const WIDGET_STYLES = `
:host {
  display: block;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  color: #e6edf3;
  background: #0d1117;
  border: 1px solid #30363d;
  border-radius: 10px;
  padding: 16px;
  max-width: 440px;
  box-sizing: border-box;
}
.header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 12px;
  font-size: 13px;
  color: #8b949e;
}
.badge {
  padding: 2px 8px;
  border-radius: 999px;
  background: #161b22;
  border: 1px solid #30363d;
  color: #58a6ff;
  font-size: 11px;
}
.row {
  margin-bottom: 10px;
  font-size: 13px;
}
.label {
  color: #8b949e;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  margin-bottom: 4px;
}
.mono {
  word-break: break-all;
  background: #161b22;
  border: 1px solid #21262d;
  border-radius: 6px;
  padding: 8px;
  font-size: 12px;
}
.status {
  font-size: 12px;
  padding: 8px 10px;
  border-radius: 6px;
  background: #161b22;
  border-left: 3px solid #58a6ff;
  margin-top: 10px;
}
.status.error {
  border-left-color: #f85149;
  color: #ffa198;
}
button {
  width: 100%;
  margin-top: 12px;
  padding: 10px 14px;
  border-radius: 6px;
  border: 1px solid #388bfd;
  background: #1f6feb;
  color: #ffffff;
  font-family: inherit;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}
button:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.reason {
  color: #8b949e;
  font-size: 11px;
  margin-top: 4px;
}
textarea {
  width: 100%;
  min-height: 64px;
  box-sizing: border-box;
  background: #161b22;
  color: #e6edf3;
  border: 1px solid #30363d;
  border-radius: 6px;
  font-family: inherit;
  font-size: 11px;
}
.secondary {
  background: #21262d;
  border-color: #30363d;
}
`;

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const BaseElement: typeof HTMLElement =
  typeof HTMLElement !== "undefined"
    ? HTMLElement
    : (class {} as unknown as typeof HTMLElement);

/**
 * Zero-dependency Shadow-DOM Custom Element <ephemeral-pay>.
 * Strictly verifies chain and deployment config before rendering any derived
 * stealth receive address.
 */
export class EphemeralPayElement extends BaseElement {
  static get observedAttributes(): string[] {
    return ["recipient", "amount", "asset", "chain-id", "relayer-url", "gateway-url", "request"];
  }

  private readonly controller: DualFinishPaymentController;
  private derived: VerifiedDerivedStealthAddress | null = null;
  private verificationError: string | null = null;
  private session: PaymentRequestSession | null = null;
  private appliedRequestAttr: string | null = null;
  private notice: string | null = null;
  private lastEphemeralPrivKey: Uint8Array | undefined;

  constructor() {
    super();
    const browserStorage =
      typeof globalThis !== "undefined" && "localStorage" in globalThis && globalThis.localStorage
        ? globalThis.localStorage
        : undefined;
    this.controller = new DualFinishPaymentController({ storage: browserStorage });
    if (typeof this.attachShadow === "function") {
      this.attachShadow({ mode: "open" });
    }
  }

  getConfig(): EphemeralPayConfig {
    const getAttr = (name: string, fallback = "") =>
      typeof this.getAttribute === "function" ? this.getAttribute(name) ?? fallback : fallback;
    return {
      recipient: getAttr("recipient"),
      amount: getAttr("amount", "0"),
      asset: getAttr("asset", "ETH"),
      chainId: Number(getAttr("chain-id", "1")),
      relayerUrl: getAttr("relayer-url") || undefined,
      gatewayUrl: getAttr("gateway-url") || undefined,
      request: getAttr("request") || undefined
    };
  }

  getStatus(): PaymentStatus {
    return this.controller.statusLine.status;
  }

  getPersistedPayments(): PersistedPaymentRecord[] {
    return this.controller.loadPersistedPayments();
  }

  connectedCallback(): void {
    this.prepareAndRender();
  }

  attributeChangedCallback(): void {
    this.prepareAndRender();
  }

  /** The current request flow, or null when the widget runs the plain recipient flow. */
  getRequestView(): RequestView | null {
    return this.session ? this.session.view() : null;
  }

  private newSession(): PaymentRequestSession {
    this.notice = null;
    this.session = new PaymentRequestSession({ expectedChainId: this.getConfig().chainId });
    return this.session;
  }

  /** Stage text from the paste box. Does not verify. */
  stageRequestText(text: string): void {
    const session = this.session ?? this.newSession();
    session.importText(text);
  }

  /** Verify the staged request, then show its fresh address when it passes. */
  verifyRequest(ephemeralPrivKey?: Uint8Array): void {
    const session = this.session;
    if (!session) return;
    if (session.verify()) session.showAddress({ ephemeralPrivKey });
    this.render();
  }

  async importRequestFile(file: { name?: string; size: number; text(): Promise<string> }): Promise<void> {
    const session = this.newSession();
    if (await session.importFile(file)) {
      if (session.verify()) session.showAddress({ ephemeralPrivKey: this.lastEphemeralPrivKey });
    }
    this.render();
  }

  startOver(): void {
    this.session = null;
    this.appliedRequestAttr = null;
    this.notice = null;
    this.prepareAndRender();
  }

  /** Explicit user action only. Never called while deriving or displaying. */
  async copyRequest(): Promise<void> {
    const text = this.session?.requestText();
    if (!text) return;
    const clip = typeof navigator !== "undefined" ? navigator.clipboard : undefined;
    try {
      if (!clip) throw new Error("no clipboard");
      await clip.writeText(text);
      this.notice = "Request copied.";
    } catch {
      this.notice = "Copy was blocked. Select the request text below and copy it by hand.";
    }
    this.render();
  }

  /** Explicit user action only. Saves the verified request as a local file. */
  downloadRequest(): void {
    const request = this.session?.verifiedRequest();
    if (!request || typeof document === "undefined") return;
    const file = paymentRequestToFile(request);
    const url = URL.createObjectURL(new Blob([file.content], { type: file.mime }));
    const a = document.createElement("a");
    a.href = url;
    a.download = file.filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  prepareAndRender(ephemeralPrivKey?: Uint8Array): void {
    this.lastEphemeralPrivKey = ephemeralPrivKey;
    const cfg = this.getConfig();
    if (cfg.request !== undefined && cfg.request !== this.appliedRequestAttr) {
      this.appliedRequestAttr = cfg.request;
      const session = this.newSession();
      if (session.importText(cfg.request) && session.verify()) session.showAddress({ ephemeralPrivKey });
    }
    if (this.session && this.session.status !== "IDLE") {
      this.derived = null;
      this.verificationError = null;
      this.render();
      return;
    }
    const check = verifyChainAndDeploymentConfig(cfg.chainId);
    if (!check.ok || !check.config) {
      this.derived = null;
      this.verificationError = check.reason ?? "Unverified chain or deployment config.";
      this.render();
      return;
    }

    this.verificationError = null;
    if (cfg.recipient.startsWith("st:eth:0x")) {
      try {
        this.derived = deriveVerifiedStealthAddress(cfg.recipient, cfg.chainId, {
          ephemeralPrivKey
        });
        this.controller.statusLine.transition("ADDRESS_READY");
      } catch (err) {
        this.derived = null;
        this.verificationError = err instanceof Error ? err.message : "Invalid stealth meta-address.";
      }
    } else {
      // ENS name requires CCIP-Read resolution via gateway before deriving address
      this.derived = null;
      this.controller.statusLine.transition("RESOLVING");
    }
    this.render();
  }

  render(): void {
    if (!this.shadowRoot) return;
    const cfg = this.getConfig();
    const view = this.session && this.session.status !== "IDLE" ? this.session.view() : null;
    const persisted = this.controller.loadPersistedPayments();
    const idleControls = (this.session ?? new PaymentRequestSession({ expectedChainId: cfg.chainId })).controls();
    const controls = view ? view.controls : idleControls;

    let statusText: string;
    if (view) statusText = `STATUS: ${view.statusText}`;
    else if (this.verificationError) statusText = `BLOCKED: ${this.verificationError}`;
    else statusText = `STATUS: ${this.controller.statusLine.status}`;
    if (this.notice) statusText += ` | ${this.notice}`;
    const isError = Boolean(this.verificationError) || view?.status === "REJECTED";

    const shownAddress = view ? view.address?.stealthAddress ?? null : this.derived?.stealthAddress ?? null;
    const addressBlock = shownAddress
      ? `<div class="row">
           <div class="label">Verified Stealth Receive Address (Chain ${escapeHtml(String(view?.address?.chainId ?? cfg.chainId))})</div>
           <div class="mono" data-testid="stealth-address">${escapeHtml(shownAddress)}</div>
         </div>`
      : `<div class="row">
           <div class="label">Stealth Address</div>
           <div class="mono" data-testid="stealth-address">${
             isError
               ? "Hidden until chain and deployment config are verified."
               : view
                 ? "Hidden until the request is verified."
                 : "Awaiting ENS CCIP-Read resolution..."
           }</div>
         </div>`;

    const summary = view?.summary;
    const paymentRows = summary
      ? `<div class="row"><div class="label">Requested payment (signed)</div>
           <div class="mono" data-testid="request-payment">${escapeHtml(summary.amountText)} ${escapeHtml(summary.asset)} on chain ${escapeHtml(String(summary.chainId))}</div></div>
         <div class="row"><div class="label">Request expires (unix s)</div>
           <div class="mono" data-testid="request-expiry">${escapeHtml(String(summary.expiry))}</div></div>
         <div class="row"><div class="label">Scheme</div>
           <div class="mono" data-testid="request-scheme">${escapeHtml(summary.scheme)} (schemeId ${escapeHtml(String(summary.schemeId))}${summary.schemeRegistered ? "" : ", provisional, not registered by ERC-8441"})</div></div>`
      : `<div class="row">
           <div class="label">Recipient</div>
           <div class="mono">${escapeHtml(cfg.recipient || "unset")}</div>
         </div>
         <div class="row">
           <div class="label">Payment</div>
           <div class="mono">${escapeHtml(cfg.amount)} ${escapeHtml(cfg.asset)}</div>
         </div>`;

    const btn = (action: string, label: string, c: RequestControl, secondary = true): string =>
      `<button type="button" data-action="${action}" class="${secondary ? "secondary" : ""}" ${c.enabled ? "" : `disabled title="${escapeHtml(c.disabledReason ?? "")}"`}>${escapeHtml(label)}</button>
       <div class="reason" data-reason-for="${action}">${c.enabled ? "" : escapeHtml(c.disabledReason ?? "")}</div>`;

    const payControl: RequestControl = view
      ? controls.pay
      : this.derived
        ? { enabled: true, disabledReason: null }
        : { enabled: false, disabledReason: this.verificationError ? "Chain or deployment config is not verified." : "No verified address yet." };

    const requestText = this.session?.requestText();
    this.shadowRoot.innerHTML = `
      <style>${WIDGET_STYLES}</style>
      <div class="header">
        <span>ephemeral-pay</span>
        <span class="badge">chain ${escapeHtml(String(cfg.chainId))}</span>
      </div>
      ${paymentRows}
      ${addressBlock}
      <div class="status ${isError ? "error" : ""}" data-testid="status-line">
        ${escapeHtml(statusText)}
      </div>
      <div class="row" style="margin-top:12px">
        <div class="label">Signed payment request (paste, no QR needed)</div>
        <textarea data-role="paste" aria-label="Payment request" ${view ? "readonly" : ""}>${requestText ? escapeHtml(requestText) : ""}</textarea>
        <input type="file" data-role="file" accept=".json,.ephreq,.txt,application/json" ${controls.importFile.enabled ? "" : "disabled"} />
        <div class="reason" data-reason-for="importFile">${controls.importFile.enabled ? "" : escapeHtml(controls.importFile.disabledReason ?? "")}</div>
      </div>
      ${btn("verify", "Verify request", controls.verify, false)}
      ${btn("showAddress", "Show payment address", controls.showAddress)}
      ${btn("copyRequest", "Copy request", controls.copyRequest)}
      ${btn("downloadRequest", "Save request file", controls.downloadRequest)}
      ${btn("startOver", "Start over", controls.startOver)}
      <button type="button" data-action="pay" ${payControl.enabled ? "" : `disabled title="${escapeHtml(payControl.disabledReason ?? "")}"`}>
        Pay Privately (EIP-5792 / Fallback)
      </button>
      <div class="reason" data-reason-for="pay">${payControl.enabled ? "" : escapeHtml(payControl.disabledReason ?? "")}</div>
      ${
        persisted.length > 0
          ? `<div class="row" style="margin-top:10px">
               <div class="label">Persisted Receipts (${persisted.length})</div>
               <div class="mono">${persisted.map((p) => `${escapeHtml(p.state)}: ${escapeHtml(p.txHash)}`).join("<br/>")}</div>
             </div>`
          : ""
      }
    `;
    this.wireRequestControls();
  }

  private wireRequestControls(): void {
    const root = this.shadowRoot as unknown as ParentNode | null;
    if (!root || typeof root.querySelector !== "function") return;
    const on = (sel: string, evt: string, fn: (el: Element) => void) => {
      const el = root.querySelector(sel);
      if (el) el.addEventListener(evt, () => fn(el));
    };
    on('[data-role="paste"]', "input", (el) => {
      this.stageRequestText((el as HTMLTextAreaElement).value);
      this.refreshVerifyControl();
    });
    on('[data-role="file"]', "change", (el) => {
      const file = (el as HTMLInputElement).files?.[0];
      if (file) void this.importRequestFile(file);
    });
    on('[data-action="verify"]', "click", () => this.verifyRequest(this.lastEphemeralPrivKey));
    on('[data-action="showAddress"]', "click", () => {
      this.session?.showAddress({ ephemeralPrivKey: this.lastEphemeralPrivKey });
      this.render();
    });
    on('[data-action="copyRequest"]', "click", () => void this.copyRequest());
    on('[data-action="downloadRequest"]', "click", () => this.downloadRequest());
    on('[data-action="startOver"]', "click", () => this.startOver());
  }

  /** Update only the verify button while typing, so the text box keeps focus. */
  private refreshVerifyControl(): void {
    const root = this.shadowRoot as unknown as ParentNode | null;
    const session = this.session;
    if (!root || !session || typeof root.querySelector !== "function") return;
    const c = session.controls().verify;
    const button = root.querySelector('[data-action="verify"]') as HTMLButtonElement | null;
    const reason = root.querySelector('[data-reason-for="verify"]');
    if (button) {
      button.disabled = !c.enabled;
      button.title = c.disabledReason ?? "";
    }
    if (reason) reason.textContent = c.disabledReason ?? "";
  }
}

export function registerEphemeralPayWidget(tagName = "ephemeral-pay"): void {
  if (typeof customElements !== "undefined" && !customElements.get(tagName)) {
    customElements.define(tagName, EphemeralPayElement);
  }
}
