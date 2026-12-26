export const STRICT_HOST_ALLOWLIST: Set<string>;
export function findExternalUrls(htmlContent: string): string[];
export function buildOfflineHtml(): Promise<{
  outHtmlPath: string;
  outShaPath: string;
  bytes: number;
  sha256: string;
}>;
