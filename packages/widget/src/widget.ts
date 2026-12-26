import { verifyChainAndDeploymentConfig } from "./config.js";
import {
  DualFinishPaymentController,
  type PaymentStatus,
  type PersistedPaymentRecord
} from "./flow.js";
import { deriveVerifiedStealthAddress, type VerifiedDerivedStealthAddress } from "./stealth.js";

export interface EphemeralPayConfig {
  recipient: string;
  amount: string;
  asset: string;
  chainId: number;
  relayerUrl?: string;
  gatewayUrl?: string;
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
    return ["recipient", "amount", "asset", "chain-id", "relayer-url", "gateway-url"];
  }

  private readonly controller: DualFinishPaymentController;
  private derived: VerifiedDerivedStealthAddress | null = null;
  private verificationError: string | null = null;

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
      gatewayUrl: getAttr("gateway-url") || undefined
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

  prepareAndRender(ephemeralPrivKey?: Uint8Array): void {
    const cfg = this.getConfig();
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
    const persisted = this.controller.loadPersistedPayments();
    const statusText = this.verificationError
      ? `BLOCKED: ${this.verificationError}`
      : `STATUS: ${this.controller.statusLine.status}`;

    const addressBlock = this.derived
      ? `<div class="row">
           <div class="label">Verified Stealth Receive Address (Chain ${cfg.chainId})</div>
           <div class="mono" data-testid="stealth-address">${escapeHtml(this.derived.stealthAddress)}</div>
         </div>`
      : `<div class="row">
           <div class="label">Stealth Address</div>
           <div class="mono" data-testid="stealth-address">${
             this.verificationError
               ? "Hidden until chain and deployment config are verified."
               : "Awaiting ENS CCIP-Read resolution..."
           }</div>
         </div>`;

    this.shadowRoot.innerHTML = `
      <style>${WIDGET_STYLES}</style>
      <div class="header">
        <span>ephemeral-pay</span>
        <span class="badge">chain ${escapeHtml(String(cfg.chainId))}</span>
      </div>
      <div class="row">
        <div class="label">Recipient</div>
        <div class="mono">${escapeHtml(cfg.recipient || "unset")}</div>
      </div>
      <div class="row">
        <div class="label">Payment</div>
        <div class="mono">${escapeHtml(cfg.amount)} ${escapeHtml(cfg.asset)}</div>
      </div>
      ${addressBlock}
      <div class="status ${this.verificationError ? "error" : ""}" data-testid="status-line">
        ${escapeHtml(statusText)}
      </div>
      <button type="button" ${this.derived ? "" : "disabled"}>
        Pay Privately (EIP-5792 / Fallback)
      </button>
      ${
        persisted.length > 0
          ? `<div class="row" style="margin-top:10px">
               <div class="label">Persisted Receipts (${persisted.length})</div>
               <div class="mono">${persisted.map((p) => `${escapeHtml(p.state)}: ${escapeHtml(p.txHash)}`).join("<br/>")}</div>
             </div>`
          : ""
      }
    `;
  }
}

export function registerEphemeralPayWidget(tagName = "ephemeral-pay"): void {
  if (typeof customElements !== "undefined" && !customElements.get(tagName)) {
    customElements.define(tagName, EphemeralPayElement);
  }
}
