/**
 * Local QR encoder. Byte mode, error correction level M, versions 1 to 10 (up to 213 bytes).
 * Pure and offline: no fetch, no storage, no clipboard, no external asset. The SVG output
 * carries its own title and description so assistive technology can name it.
 */

export const QR_MAX_BYTES = 213;

interface VersionInfo {
  readonly ecPerBlock: number;
  /** Pairs of [block count, data codewords per block]. */
  readonly groups: readonly (readonly [number, number])[];
  readonly align: readonly number[];
}

const VERSIONS: readonly VersionInfo[] = [
  { ecPerBlock: 10, groups: [[1, 16]], align: [] },
  { ecPerBlock: 16, groups: [[1, 28]], align: [6, 18] },
  { ecPerBlock: 26, groups: [[1, 44]], align: [6, 22] },
  { ecPerBlock: 18, groups: [[2, 32]], align: [6, 26] },
  { ecPerBlock: 24, groups: [[2, 43]], align: [6, 30] },
  { ecPerBlock: 16, groups: [[4, 27]], align: [6, 34] },
  { ecPerBlock: 18, groups: [[4, 31]], align: [6, 22, 38] },
  { ecPerBlock: 22, groups: [[2, 38], [2, 39]], align: [6, 24, 42] },
  { ecPerBlock: 22, groups: [[3, 36], [2, 37]], align: [6, 26, 46] },
  { ecPerBlock: 26, groups: [[4, 43], [1, 44]], align: [6, 28, 50] }
];

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
}

function gfMul(a: number, b: number): number {
  return a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]];
}

function rsRemainder(data: readonly number[], ecLen: number): number[] {
  let gen = [1];
  for (let i = 0; i < ecLen; i++) {
    const next = new Array<number>(gen.length + 1).fill(0);
    for (let j = 0; j < gen.length; j++) {
      next[j] ^= gen[j];
      next[j + 1] ^= gfMul(gen[j], EXP[i]);
    }
    gen = next;
  }
  const rem = new Array<number>(ecLen).fill(0);
  for (const d of data) {
    const factor = d ^ rem[0];
    rem.shift();
    rem.push(0);
    for (let i = 0; i < ecLen; i++) rem[i] ^= gfMul(gen[i + 1], factor);
  }
  return rem;
}

function dataCapacity(v: VersionInfo): number {
  return v.groups.reduce((n, [count, len]) => n + count * len, 0);
}

function bchFormat(data: number): number {
  let rem = data;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  return ((data << 10) | rem) ^ 0x5412;
}

function bchVersion(version: number): number {
  let rem = version;
  for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
  return (version << 12) | rem;
}

const MASKS: readonly ((r: number, c: number) => boolean)[] = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (_r, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0
];

export interface QrMatrix {
  readonly version: number;
  readonly size: number;
  readonly mask: number;
  /** modules[row][col], true is dark. */
  readonly modules: readonly (readonly boolean[])[];
}

export class QrTooLargeError extends Error {
  constructor(readonly bytes: number) {
    super(`Text is ${bytes} bytes, a QR code here holds at most ${QR_MAX_BYTES}.`);
    this.name = "QrTooLargeError";
  }
}

function penalty(m: boolean[][]): number {
  const n = m.length;
  let score = 0;
  const runScore = (line: boolean[]) => {
    let s = 0;
    let run = 1;
    for (let i = 1; i <= line.length; i++) {
      if (i < line.length && line[i] === line[i - 1]) run++;
      else {
        if (run >= 5) s += run - 2;
        run = 1;
      }
    }
    const pat1 = [true, false, true, true, true, false, true, false, false, false, false];
    const pat2 = [false, false, false, false, true, false, true, true, true, false, true];
    for (let i = 0; i + 11 <= line.length; i++) {
      if (pat1.every((v, k) => line[i + k] === v)) s += 40;
      if (pat2.every((v, k) => line[i + k] === v)) s += 40;
    }
    return s;
  };
  for (let r = 0; r < n; r++) score += runScore(m[r]);
  for (let c = 0; c < n; c++) score += runScore(m.map((row) => row[c]));
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = m[r][c];
      if (v === m[r][c + 1] && v === m[r + 1][c] && v === m[r + 1][c + 1]) score += 3;
    }
  }
  let dark = 0;
  for (const row of m) for (const v of row) if (v) dark++;
  score += Math.floor(Math.abs((dark * 100) / (n * n) - 50) / 5) * 10;
  return score;
}

export function encodeQr(text: string): QrMatrix {
  const bytes = new TextEncoder().encode(text);
  if (bytes.length === 0) throw new Error("Nothing to encode.");
  let version = 0;
  for (let i = 0; i < VERSIONS.length; i++) {
    const countBits = i < 9 ? 8 : 16;
    if (4 + countBits + bytes.length * 8 <= dataCapacity(VERSIONS[i]) * 8) {
      version = i + 1;
      break;
    }
  }
  if (version === 0) throw new QrTooLargeError(bytes.length);
  const info = VERSIONS[version - 1];

  const bits: number[] = [];
  const push = (value: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };
  push(0b0100, 4);
  push(bytes.length, version < 10 ? 8 : 16);
  for (const b of bytes) push(b, 8);
  const capBits = dataCapacity(info) * 8;
  push(0, Math.min(4, capBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);
  const codewords: number[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    codewords.push(b);
  }
  for (let pad = 0xec; codewords.length < dataCapacity(info); pad ^= 0xec ^ 0x11) codewords.push(pad);

  const blocks: { data: number[]; ec: number[] }[] = [];
  let at = 0;
  for (const [count, len] of info.groups) {
    for (let i = 0; i < count; i++) {
      const data = codewords.slice(at, at + len);
      at += len;
      blocks.push({ data, ec: rsRemainder(data, info.ecPerBlock) });
    }
  }
  const final: number[] = [];
  const maxData = Math.max(...blocks.map((b) => b.data.length));
  for (let i = 0; i < maxData; i++) for (const b of blocks) if (i < b.data.length) final.push(b.data[i]);
  for (let i = 0; i < info.ecPerBlock; i++) for (const b of blocks) final.push(b.ec[i]);

  const size = 17 + 4 * version;
  const mod: boolean[][] = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const fn: boolean[][] = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const setFn = (r: number, c: number, dark: boolean) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return;
    mod[r][c] = dark;
    fn[r][c] = true;
  };
  const finder = (r0: number, c0: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const inside = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const dark = inside && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFn(r0 + dr, c0 + dc, dark);
      }
    }
  };
  finder(0, 0);
  finder(0, size - 7);
  finder(size - 7, 0);
  for (let i = 8; i < size - 8; i++) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }
  const al = info.align;
  for (const r of al) {
    for (const c of al) {
      if ((r === 6 && c === 6) || (r === 6 && c === al[al.length - 1]) || (r === al[al.length - 1] && c === 6)) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) setFn(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
      }
    }
  }
  setFn(size - 8, 8, true);
  // Reserve format areas, written after masking.
  for (let i = 0; i < 9; i++) {
    setFn(8, i, false);
    setFn(i, 8, false);
  }
  for (let i = 0; i < 8; i++) {
    setFn(8, size - 1 - i, false);
    setFn(size - 1 - i, 8, false);
  }
  setFn(size - 8, 8, true);
  if (version >= 7) {
    const v = bchVersion(version);
    for (let i = 0; i < 18; i++) {
      const dark = ((v >>> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFn(a, b, dark);
      setFn(b, a, dark);
    }
  }

  // Place data bits in the zigzag order.
  const dataBits: boolean[] = [];
  for (const cw of final) for (let i = 7; i >= 0; i--) dataBits.push(((cw >>> i) & 1) === 1);
  const place: [number, number][] = [];
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let k = 0; k < size; k++) {
      const r = upward ? size - 1 - k : k;
      for (const c of [right, right - 1]) if (!fn[r][c]) place.push([r, c]);
    }
    upward = !upward;
  }

  let best: boolean[][] | null = null;
  let bestScore = Infinity;
  let bestMask = 0;
  for (let mask = 0; mask < 8; mask++) {
    const m = mod.map((row) => row.slice());
    place.forEach(([r, c], i) => {
      const bit = i < dataBits.length ? dataBits[i] : false;
      m[r][c] = bit !== MASKS[mask](r, c);
    });
    const f = bchFormat((0b00 << 3) | mask); // level M is 00
    for (let i = 0; i < 15; i++) {
      const dark = ((f >>> i) & 1) === 1;
      // First copy around the top left finder.
      if (i < 6) m[i][8] = dark;
      else if (i === 6) m[7][8] = dark;
      else if (i === 7) m[8][8] = dark;
      else if (i === 8) m[8][7] = dark;
      else m[8][14 - i] = dark;
      // Second copy split between the top right and bottom left finders.
      if (i < 8) m[8][size - 1 - i] = dark;
      else m[size - 15 + i][8] = dark;
    }
    const score = penalty(m);
    if (score < bestScore) {
      bestScore = score;
      best = m;
      bestMask = mask;
    }
  }
  return { version, size, mask: bestMask, modules: best as boolean[][] };
}

export interface QrSvgOptions {
  /** Short accessible name, for example "QR code of the payment address". */
  readonly title: string;
  /** Longer description. Should include the text the code carries so it is not QR-only. */
  readonly description: string;
  readonly quietZone?: number;
  readonly moduleSize?: number;
  readonly idPrefix?: string;
}

function escapeXml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

/** Self-contained SVG, one path, role="img", named by title and desc. No external reference. */
export function qrToSvg(matrix: QrMatrix, o: QrSvgOptions): string {
  const quiet = o.quietZone ?? 4;
  const px = o.moduleSize ?? 4;
  const dim = matrix.size + quiet * 2;
  const id = o.idPrefix ?? "qr";
  let d = "";
  for (let r = 0; r < matrix.size; r++) {
    let c = 0;
    while (c < matrix.size) {
      if (!matrix.modules[r][c]) {
        c++;
        continue;
      }
      const start = c;
      while (c < matrix.size && matrix.modules[r][c]) c++;
      d += `M${start + quiet} ${r + quiet}h${c - start}v1h-${c - start}z`;
    }
  }
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="${id}-title ${id}-desc" ` +
    `viewBox="0 0 ${dim} ${dim}" width="${dim * px}" height="${dim * px}" shape-rendering="crispEdges">` +
    `<title id="${id}-title">${escapeXml(o.title)}</title><desc id="${id}-desc">${escapeXml(o.description)}</desc>` +
    `<rect width="${dim}" height="${dim}" fill="#ffffff"/><path d="${d}" fill="#000000"/></svg>`
  );
}
