import { paymentRequestToFile } from "./payment-request.js";
import { QR_MAX_BYTES, encodeQr, qrToSvg } from "./qr.js";
import { PaymentRequestSession, type RequestControl, type RequestControls, type RequestView } from "./request-session.js";

/**
 * Framework independent payment request UI.
 *
 * It renders plain HTML into any host element that has `innerHTML` and `addEventListener`, so it
 * works with a custom element, a React ref, a Svelte action or a bare div. Rules:
 *  - Every action is a native button. A disabled action keeps `aria-disabled="true"`, stays in the
 *    keyboard order and points at a visible reason through `aria-describedby`. Activating it does
 *    nothing.
 *  - Status text is a polite live region. A rejection is an alert.
 *  - The QR code is drawn from the verified address by the local encoder, as inline SVG with a
 *    title and a description that repeats the address as text.
 *  - Copying happens only inside `activate("copyRequest" | "copyAddress")`, one write per call.
 *    Rendering, deriving and displaying never touch the clipboard.
 */

export type UiAction = "verify" | "showAddress" | "copyAddress" | "copyRequest" | "downloadRequest" | "startOver";

export const UI_ACTION_ORDER: readonly UiAction[] = [
  "verify", "showAddress", "copyAddress", "copyRequest", "downloadRequest", "startOver"
];

const LABELS: Readonly<Record<UiAction, string>> = {
  verify: "Verify request",
  showAddress: "Show payment address",
  copyAddress: "Copy payment address",
  copyRequest: "Copy request",
  downloadRequest: "Save request file",
  startOver: "Start over"
};

export interface UiClipboard {
  writeText(text: string): Promise<void>;
}

export interface UiHost {
  innerHTML: string;
  addEventListener(type: string, listener: (event: UiEventLike) => void): void;
  removeEventListener?(type: string, listener: (event: UiEventLike) => void): void;
  querySelector?(selector: string): { focus(): void } | null;
}

export interface UiEventLike {
  readonly key?: string;
  readonly target?: { readonly dataset?: Record<string, string | undefined> } | null;
  preventDefault?(): void;
}

export interface PaymentRequestUiOptions {
  readonly session: PaymentRequestSession;
  /** Returns a fresh session for the start over action. Without it, start over is reported as unavailable. */
  readonly onStartOver?: () => PaymentRequestSession;
  /** Injected so tests and hosts decide what the clipboard is. Never read from a global here. */
  readonly clipboard?: UiClipboard;
  /** Called with the file for the save action. The host decides how to save. */
  readonly onSaveFile?: (file: ReturnType<typeof paymentRequestToFile>) => void;
  readonly idPrefix?: string;
}

export function escapeHtml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

/** Roving keyboard order. Arrow keys and Home and End move, wrapping is off. Disabled stays reachable. */
export function nextAction(current: UiAction | null, key: string): UiAction | null {
  const last = UI_ACTION_ORDER.length - 1;
  const i = current === null ? -1 : UI_ACTION_ORDER.indexOf(current);
  switch (key) {
    case "ArrowDown":
    case "ArrowRight":
      return UI_ACTION_ORDER[Math.min(last, i + 1)];
    case "ArrowUp":
    case "ArrowLeft":
      return UI_ACTION_ORDER[Math.max(0, i < 0 ? 0 : i - 1)];
    case "Home":
      return UI_ACTION_ORDER[0];
    case "End":
      return UI_ACTION_ORDER[last];
    default:
      return null;
  }
}

export function uiControls(view: RequestView): Record<UiAction, RequestControl> {
  const c: RequestControls = view.controls;
  const addressReady = view.status === "ADDRESS_READY" && view.address !== null;
  return {
    verify: c.verify,
    showAddress: c.showAddress,
    copyAddress: addressReady
      ? { enabled: true, disabledReason: null }
      : { enabled: false, disabledReason: view.status === "REJECTED" ? "Request was rejected. Import a new request." : "Show the verified address first." },
    copyRequest: c.copyRequest,
    downloadRequest: c.downloadRequest,
    startOver: c.startOver
  };
}

export class PaymentRequestUi {
  private host: UiHost | null = null;
  private focused: UiAction | null = null;
  private notice: string | null = null;
  private readonly listeners: [string, (e: UiEventLike) => void][] = [];
  private readonly id: string;

  private session: PaymentRequestSession;

  constructor(private readonly options: PaymentRequestUiOptions) {
    this.session = options.session;
    this.id = options.idPrefix ?? "epr";
  }

  get focusedAction(): UiAction | null {
    return this.focused;
  }

  mount(host: UiHost): void {
    this.unmount();
    this.host = host;
    const onClick = (e: UiEventLike) => {
      const a = e.target?.dataset?.action as UiAction | undefined;
      if (a && UI_ACTION_ORDER.includes(a)) void this.activate(a);
    };
    const onKey = (e: UiEventLike) => {
      if (!e.key) return;
      const next = nextAction(this.focused, e.key);
      if (next) {
        e.preventDefault?.();
        this.moveFocus(next);
      }
    };
    const onFocusIn = (e: UiEventLike) => {
      const a = e.target?.dataset?.action as UiAction | undefined;
      if (a && UI_ACTION_ORDER.includes(a)) this.focused = a;
    };
    for (const [t, fn] of [["click", onClick], ["keydown", onKey], ["focusin", onFocusIn]] as const) {
      host.addEventListener(t, fn);
      this.listeners.push([t, fn]);
    }
    this.render();
  }

  unmount(): void {
    if (this.host?.removeEventListener) for (const [t, fn] of this.listeners) this.host.removeEventListener(t, fn);
    this.listeners.length = 0;
    this.host = null;
  }

  /** Stage pasted text from the host text box. Verification still needs the explicit verify action. */
  importText(text: string): void {
    this.session.importText(text);
    this.render();
  }

  moveFocus(action: UiAction): void {
    this.focused = action;
    this.render();
    this.host?.querySelector?.(`[data-action="${action}"]`)?.focus();
  }

  /** The only place that can write to the clipboard. A disabled action does nothing. */
  async activate(action: UiAction): Promise<void> {
    const view = this.session.view();
    const control = uiControls(view)[action];
    if (!control.enabled) {
      this.notice = control.disabledReason;
      this.render();
      return;
    }
    const s = this.session;
    this.notice = null;
    switch (action) {
      case "verify":
        s.verify();
        break;
      case "showAddress":
        s.showAddress();
        break;
      case "startOver":
        if (this.options.onStartOver) {
          this.session = this.options.onStartOver();
          this.focused = null;
        } else this.notice = "No start over handler is connected.";
        break;
      case "downloadRequest": {
        const r = s.verifiedRequest();
        if (r && this.options.onSaveFile) this.options.onSaveFile(paymentRequestToFile(r));
        else this.notice = "No save handler is connected.";
        break;
      }
      case "copyRequest":
      case "copyAddress": {
        const text = action === "copyRequest" ? s.requestText() : view.address?.stealthAddress ?? null;
        const clip = this.options.clipboard;
        if (!text) break;
        if (!clip) {
          this.notice = "No clipboard is available. Select the text and copy it by hand.";
          break;
        }
        try {
          await clip.writeText(text);
          this.notice = action === "copyRequest" ? "Request copied." : "Address copied.";
        } catch {
          this.notice = "Copy was blocked. Select the text and copy it by hand.";
        }
        break;
      }
    }
    this.render();
  }

  qrMarkup(view: RequestView): string {
    const addr = view.address?.stealthAddress;
    if (!addr) return `<p data-testid="qr-note">No QR code until the address is verified.</p>`;
    if (new TextEncoder().encode(addr).length > QR_MAX_BYTES) return `<p data-testid="qr-note">The address is too long for a QR code. Use the text above.</p>`;
    const svg = qrToSvg(encodeQr(addr), {
      title: "QR code of the payment address",
      description: `Encodes the payment address ${addr} for chain ${view.address?.chainId}. The same address is shown as text.`,
      idPrefix: `${this.id}-qr`
    });
    return `<figure data-testid="qr">${svg}<figcaption>Scan to read the payment address. The text above is the same value.</figcaption></figure>`;
  }

  markup(): string {
    const view = this.session.view();
    const controls = uiControls(view);
    const rejected = view.status === "REJECTED";
    const id = this.id;
    const status = view.statusText + (this.notice ? ` | ${this.notice}` : "");
    const s = view.summary;
    const summary = s
      ? `<dl data-testid="summary"><dt>Amount</dt><dd>${escapeHtml(s.amountText)} ${escapeHtml(s.asset)}</dd><dt>Chain</dt><dd>${s.chainId}</dd><dt>Expires (unix s)</dt><dd>${s.expiry}</dd></dl>`
      : "";
    const address = view.address
      ? `<p><span id="${id}-addr-label">Payment address</span>: <code aria-labelledby="${id}-addr-label" data-testid="address">${escapeHtml(view.address.stealthAddress)}</code></p>`
      : `<p data-testid="address">The address stays hidden until the request and the chain are verified.</p>`;
    const buttons = UI_ACTION_ORDER.map((a) => {
      const c = controls[a];
      const tab = (this.focused ?? UI_ACTION_ORDER[0]) === a ? 0 : -1;
      const describedBy = c.enabled ? "" : ` aria-describedby="${id}-why-${a}"`;
      return `<li><button type="button" data-action="${a}" tabindex="${tab}"${c.enabled ? "" : ` aria-disabled="true"`}${describedBy}>${escapeHtml(LABELS[a])}</button>` +
        `<span id="${id}-why-${a}" data-reason-for="${a}">${c.enabled ? "" : escapeHtml(c.disabledReason ?? "")}</span></li>`;
    }).join("");
    return (
      `<section aria-labelledby="${id}-h"><h2 id="${id}-h">Payment request</h2>` +
      `<p role="${rejected ? "alert" : "status"}" aria-live="${rejected ? "assertive" : "polite"}" data-testid="status">${escapeHtml(status)}</p>` +
      `${summary}${address}${this.qrMarkup(view)}` +
      `<ul role="toolbar" aria-label="Payment request actions" aria-orientation="vertical">${buttons}</ul></section>`
    );
  }

  render(): void {
    if (this.host) this.host.innerHTML = this.markup();
  }
}

export function mountPaymentRequestUi(host: UiHost, options: PaymentRequestUiOptions): PaymentRequestUi {
  const ui = new PaymentRequestUi(options);
  ui.mount(host);
  return ui;
}
