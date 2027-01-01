import {
  derivePaymentRequestAddress,
  formatRequestAmount,
  readRequestFile,
  verifiedRequestToText,
  verifyPaymentRequest,
  type DeriveRequestAddressOptions,
  type RequestFileLike,
  type RequestPaymentAddress,
  type RequestRejectCode,
  type VerifiedPaymentRequest,
  type VerifyRequestOptions
} from "./payment-request.js";

/** One forward-only status line for the import, verify and address flow. */
export type RequestStatus = "IDLE" | "IMPORTED" | "VERIFYING" | "VERIFIED" | "ADDRESS_READY" | "REJECTED";

const RANK: Readonly<Record<RequestStatus, number>> = Object.freeze({
  IDLE: 0,
  IMPORTED: 1,
  VERIFYING: 2,
  VERIFIED: 3,
  ADDRESS_READY: 4,
  REJECTED: 5
});

export class RequestStatusError extends Error {
  constructor(from: RequestStatus, to: RequestStatus) {
    super(`Non-forward request status transition rejected: ${from} -> ${to}`);
    this.name = "RequestStatusError";
  }
}

export class RequestStatusLine {
  private current: RequestStatus = "IDLE";
  private readonly seen: RequestStatus[] = ["IDLE"];

  get status(): RequestStatus {
    return this.current;
  }

  get history(): readonly RequestStatus[] {
    return this.seen;
  }

  transition(next: RequestStatus): void {
    if (this.current === "REJECTED" || RANK[next] <= RANK[this.current]) {
      throw new RequestStatusError(this.current, next);
    }
    this.current = next;
    this.seen.push(next);
  }
}

export interface RequestControl {
  readonly enabled: boolean;
  /** Always non-empty when `enabled` is false, always null when it is true. */
  readonly disabledReason: string | null;
}

export interface RequestControls {
  readonly verify: RequestControl;
  readonly importFile: RequestControl;
  readonly showAddress: RequestControl;
  readonly copyRequest: RequestControl;
  readonly downloadRequest: RequestControl;
  readonly startOver: RequestControl;
  readonly pay: RequestControl;
}

export interface RequestSummary {
  readonly id: string;
  readonly chainId: number;
  readonly asset: string;
  readonly amountText: string;
  readonly expiry: number;
  readonly scheme: string;
  readonly schemeId: number;
  readonly schemeRegistered: boolean;
}

export interface RequestView {
  readonly status: RequestStatus;
  readonly statusText: string;
  readonly rejection: { readonly code: RequestRejectCode; readonly reason: string } | null;
  /** Only set after the request fully verified. */
  readonly summary: RequestSummary | null;
  /** Only set while status is ADDRESS_READY and the request has not expired. */
  readonly address: RequestPaymentAddress | null;
  readonly controls: RequestControls;
}

export interface RequestSessionOptions {
  readonly expectedChainId?: number;
  readonly verify?: Omit<VerifyRequestOptions, "expectedChainId" | "now">;
  /** Unix seconds. Injectable for tests. */
  readonly clock?: () => number;
}

const ON: RequestControl = Object.freeze({ enabled: true, disabledReason: null });
const off = (reason: string): RequestControl => Object.freeze({ enabled: false, disabledReason: reason });

/**
 * Import, verify and derive flow for one payment request. A new import after a rejection or a
 * completed flow is a new session: the status line of a session never goes backward.
 */
export class PaymentRequestSession {
  readonly statusLine = new RequestStatusLine();
  private draft: string | null = null;
  private rejection: { code: RequestRejectCode; reason: string } | null = null;
  private verified: VerifiedPaymentRequest | null = null;
  private address: RequestPaymentAddress | null = null;
  private readonly clock: () => number;

  constructor(private readonly options: RequestSessionOptions = {}) {
    this.clock = options.clock ?? (() => Math.floor(Date.now() / 1000));
  }

  get status(): RequestStatus {
    return this.statusLine.status;
  }

  private fail(code: RequestRejectCode, reason: string): void {
    this.rejection = { code, reason };
    this.verified = null;
    this.address = null;
    this.draft = null;
    this.statusLine.transition("REJECTED");
  }

  /**
   * Stage pasted text. Nothing is verified or derived yet. The first non-blank text moves the line
   * to IMPORTED; later edits replace the draft without moving the line.
   */
  importText(text: string): boolean {
    if (typeof text !== "string") return false;
    if (this.status === "IMPORTED") {
      this.draft = text;
      return text.trim() !== "";
    }
    if (this.status !== "IDLE" || text.trim() === "") return false;
    this.draft = text;
    this.statusLine.transition("IMPORTED");
    return true;
  }

  /** Stage a file. Oversize or unreadable files reject the session. */
  async importFile(file: RequestFileLike): Promise<boolean> {
    if (this.status !== "IDLE") return false;
    const read = await readRequestFile(file);
    if (!read.ok) {
      this.statusLine.transition("IMPORTED");
      this.fail(read.code, read.reason);
      return false;
    }
    return this.importText(read.text);
  }

  /** Verify the staged request. Returns true when it is fully verified. */
  verify(): boolean {
    if (this.status !== "IMPORTED" || this.draft === null) return false;
    this.statusLine.transition("VERIFYING");
    const result = verifyPaymentRequest(this.draft, {
      ...this.options.verify,
      expectedChainId: this.options.expectedChainId,
      now: this.clock()
    });
    if (!result.ok) {
      this.fail(result.code, result.reason);
      return false;
    }
    this.verified = result.request;
    this.draft = null;
    this.statusLine.transition("VERIFIED");
    return true;
  }

  /** Derive a fresh address. Fails closed: an expired or unverified request ends in REJECTED. */
  showAddress(options: Omit<DeriveRequestAddressOptions, "now"> = {}): boolean {
    if (this.status !== "VERIFIED" || !this.verified) return false;
    try {
      this.address = derivePaymentRequestAddress(this.verified, { ...options, now: this.clock() });
    } catch (err) {
      const expired = this.clock() >= this.verified.expiry;
      this.fail(expired ? "EXPIRED" : "UNVERIFIED_CHAIN", err instanceof Error ? err.message : "Address derivation failed.");
      return false;
    }
    this.statusLine.transition("ADDRESS_READY");
    return true;
  }

  /** The verified request, for saving to a file. Null until verification passed. */
  verifiedRequest(): VerifiedPaymentRequest | null {
    return this.verified;
  }

  /** Text for the copy button. Only a verified request can be copied. */
  requestText(): string | null {
    return this.verified ? verifiedRequestToText(this.verified) : null;
  }

  /** Re-checks expiry on every call, so an address is never shown past the request expiry. */
  view(): RequestView {
    if (this.verified && this.clock() >= this.verified.expiry && this.status !== "REJECTED") {
      this.fail("EXPIRED", "Request has expired.");
    }
    const status = this.status;
    const v = this.verified;
    const summary: RequestSummary | null = v
      ? {
          id: v.id,
          chainId: v.chainId,
          asset: v.asset,
          amountText: formatRequestAmount(v.amount, v.decimals),
          expiry: v.expiry,
          scheme: v.scheme,
          schemeId: v.schemeId,
          schemeRegistered: v.schemeRegistered
        }
      : null;
    const rej = this.rejection;
    const statusText = rej ? `REJECTED: ${rej.code}: ${rej.reason}` : status;
    return {
      status,
      statusText,
      rejection: rej,
      summary,
      address: status === "ADDRESS_READY" ? this.address : null,
      controls: this.controls()
    };
  }

  controls(): RequestControls {
    const s = this.status;
    const rejected = s === "REJECTED";
    const rejectNote = rejected ? "Request was rejected. Import a new request." : null;
    return {
      verify: s === "IMPORTED" && (this.draft ?? "").trim() !== "" ? ON : off(
        rejectNote ?? (s === "IDLE" || s === "IMPORTED" ? "Paste a request or import a file first." : s === "VERIFYING" ? "Verification is running." : "Request is already verified.")
      ),
      importFile: s === "IDLE" ? ON : off("A request is already loaded. Use Start over to import another."),
      showAddress: s === "VERIFIED" ? ON : off(
        rejectNote ?? (s === "ADDRESS_READY" ? "Address is already shown." : "Verify the request first.")
      ),
      copyRequest: s === "VERIFIED" || s === "ADDRESS_READY" ? ON : off(rejectNote ?? "Only a verified request can be copied."),
      downloadRequest: s === "VERIFIED" || s === "ADDRESS_READY" ? ON : off(rejectNote ?? "Only a verified request can be saved."),
      startOver: s === "IDLE" ? off("Nothing is loaded yet.") : s === "VERIFYING" ? off("Verification is running.") : ON,
      pay: s === "ADDRESS_READY" ? ON : off(rejectNote ?? "Show the verified address first.")
    };
  }
}
