/**
 * Checks a built-in rule's match has to pass before it counts as a value.
 *
 * A faithful port of Magpie's `internal/redact` validators: the rules find
 * candidates by shape, and these say whether a candidate is really an address,
 * a card number, a key of a kind, a host, an IP or a bucket — or an example, a
 * file name, a piece of code or a number that merely looks like one.
 */
import { isIcannTld } from './tlds.js';

export const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
export const TOKEN_CH = ALNUM + '_-';
export const DIGITS = '0123456789';

export function containsAny(s: string, subs: readonly string[]): boolean {
  for (const x of subs) if (s.includes(x)) return true;
  return false;
}

/** Trim the given cutset from both ends (Go's strings.Trim). */
export function trimCutset(s: string, cutset: string): string {
  let a = 0;
  let b = s.length;
  while (a < b && cutset.includes(s[a])) a += 1;
  while (b > a && cutset.includes(s[b - 1])) b -= 1;
  return s.slice(a, b);
}

function trimRightCutset(s: string, cutset: string): string {
  let b = s.length;
  while (b > 0 && cutset.includes(s[b - 1])) b -= 1;
  return s.slice(0, b);
}

function trimLeftCutset(s: string, cutset: string): string {
  let a = 0;
  while (a < s.length && cutset.includes(s[a])) a += 1;
  return s.slice(a);
}

const hasAsciiLetter = (v: string) => /[A-Za-z]/.test(v);
const hasDigit = (v: string) => /[0-9]/.test(v);

/** Turn away what stands in for a value: ${PASS}, <password>, ****. */
export function notAVariable(v: string): boolean {
  if (v.length === 0) return false;
  if ('$%{<[*'.includes(v[0])) return false;
  return trimCutset(v, '*xX.') !== '';
}

/** A key's or a token's value, not a word or a number. */
export function keyValue(v: string): boolean {
  if (!notAVariable(v)) return false;
  return hasAsciiLetter(v) && (hasDigit(v) || v.length >= 16);
}

const KEY_SEPARATORS = ['为', '為', '是', '：', ':', '=', 'は', '는'];
const QUANTITY_UNITS = [
  '位', '比特', '字节', '字節', '个', '個', '次', '秒', '毫秒', '分钟', '分鐘', '小时', '小時', '天', '年',
  'bit', 'byte', 'ms', 'sec', 'min', 'ビット', 'バイト', '비트', '바이트',
];

/**
 * keyValue for s[a:b], or six digits or more right after 为/為/是/：/:/=/は/는
 * that count nothing: 密钥为12231241 is a key, 密钥为 2048 位 a size.
 */
export function keyAt(s: string, a: number, b: number): boolean {
  const v = s.slice(a, b);
  if (keyValue(v)) return true;
  if (v.length < 6 || trimCutset(v, DIGITS) !== '') return false;
  const before = trimRightCutset(s.slice(0, a), ' \t"\'“「\\');
  const after = trimLeftCutset(s.slice(b), ' \t');
  return KEY_SEPARATORS.some((c) => before.endsWith(c))
    && !QUANTITY_UNITS.some((u) => after.startsWith(u));
}

/** A value that looks like a secret, not code: letters and digits both. */
export function secretValue(v: string): boolean {
  if (!notAVariable(v) || v.startsWith('process.env') || v.startsWith('os.')) return false;
  return hasDigit(v) && hasAsciiLetter(v);
}

const IDENT_PATH = /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$/;

/**
 * Turn away a value at s[a:b] that is code naming a secret, not the secret:
 * a call (privateKey: toBase64Url(…)) or a type read unquoted after a colon
 * (secretKey: Uint8Array;). A secret written in code is a string, in quotes.
 */
export function notCode(s: string, a: number, b: number): boolean {
  if (!IDENT_PATH.test(s.slice(a, b))) return true;
  const rest = trimLeftCutset(s.slice(b), ' \t');
  if (rest.startsWith('(')) return false;
  if ((a > 0 && (s[a - 1] === '"' || s[a - 1] === "'")) || !trimRightCutset(s.slice(0, a), ' \t').endsWith(':')) {
    return true;
  }
  return rest === '' || !';,)}]|?&<>'.includes(rest[0]);
}

/** Is s[a] inside a URL's authority (after scheme://, before the host)? */
export function inUserinfo(s: string, a: number): boolean {
  let i = a;
  while (i > 0 && !' \t\r\n/?#"\'<>@`'.includes(s[i - 1])) i -= 1;
  if (i < 3 || s[i - 1] !== '/' || s[i - 2] !== '/' || s[i - 3] !== ':') return false;
  const j = i - 3; // the scheme ends at s[j], its colon
  let k = j;
  while (
    k > 0
    && (/[A-Za-z0-9]/.test(s[k - 1]) || '+.-'.includes(s[k - 1]))
  ) k -= 1;
  while (k < j && !/[A-Za-z]/.test(s[k])) k += 1;
  return k < j;
}

export function notUserinfo(s: string, a: number): boolean {
  return !inUserinfo(s, a);
}

/** Files agents read by name; "@AGENTS.md" after a word is no address. */
const DOC_FILES = new Set([
  'agents.md', 'claude.md', 'gemini.md', 'readme.md', 'skill.md',
  'changelog.md', 'contributing.md', 'license.md', 'lessons.md', 'todo.md',
  'copilot-instructions.md', 'crush.md', 'qwen.md', 'iflow.md', 'warp.md',
]);

/** TLDs an organisation's own mail can end in that no registry has. */
const LOCAL_TLDS = new Set(['local', 'internal', 'lan', 'corp', 'home', 'intranet', 'localdomain']);

function mailTLD(tld: string): boolean {
  if (LOCAL_TLDS.has(tld)) return true;
  return isIcannTld(tld);
}

/** Extensions that are file names, not top-level domains. */
const FILE_EXT = new Set([
  'jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'heic', 'heif',
  'avif', 'bmp', 'tif', 'tiff', 'ico', 'icns', 'pdf',
  'svgz', 'apng', 'jxl', 'psd', 'eps', 'lottie',
  'mp4', 'm4v', 'webm', 'mkv', 'avi', 'mp3', 'm4a', 'wav',
  'ogg', 'flac', 'aac', 'ttf', 'otf', 'woff', 'woff2', 'eot',
  'json', 'yaml', 'yml', 'toml', 'xml', 'txt', 'csv', 'tsv',
  'log', 'html', 'htm', 'css', 'scss', 'less', 'js', 'mjs',
  'cjs', 'jsx', 'ts', 'tsx', 'doc', 'docx', 'xls', 'xlsx',
  'ppt', 'pptx', 'gz', 'tgz', 'tar', 'rar', '7z', 'dmg',
]);

/** Extensions that are TLDs too; a scale before one makes it a file name. */
const SCALE_EXT = new Set(['zip', 'mov', 'md', 'map']);
const SCALE_RE = /^[0-9]+(?:\.[0-9]+)?x$/;

/** Is what follows the @ of an address the end of a file's name? */
function fileHost(host: string): boolean {
  const dot = host.lastIndexOf('.');
  const ext = host.slice(dot + 1);
  return FILE_EXT.has(ext) || (dot > 0 && SCALE_EXT.has(ext) && SCALE_RE.test(host.slice(0, dot)));
}

/** Is v, matched as an address, someone's? */
export function realEmail(v: string): boolean {
  const at = v.lastIndexOf('@');
  if (at <= 0) return false;
  if (v.slice(0, at).toLowerCase() === 'git') return false;
  const host = v.slice(at + 1).toLowerCase();
  const dot = host.lastIndexOf('.');
  if (fileHost(host) || DOC_FILES.has(host) || !mailTLD(host.slice(dot + 1))) return false;
  for (const fake of ['example.com', 'example.org', 'example.net', 'localhost', '.test', '.invalid', '.example']) {
    const bare = fake.startsWith('.') ? fake.slice(1) : fake;
    if (host === bare || host.endsWith(fake)) return false;
  }
  return !host.startsWith('noreply') && !v.includes('noreply@');
}

const ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];

/** A Chinese resident ID's check digit. */
export function chineseID(v: string): boolean {
  if (v.length !== 18) return false;
  let sum = 0;
  for (let i = 0; i < 17; i += 1) {
    const d = v.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    sum += d * ID_WEIGHTS[i];
  }
  return v.slice(17).toUpperCase() === '10X98765432'[sum % 11];
}

/** A bank card number's Luhn checksum. */
export function luhn(v: string): boolean {
  const ds: number[] = [];
  for (const ch of v) {
    if (ch >= '0' && ch <= '9') ds.push(ch.charCodeAt(0) - 48);
  }
  if (ds.length < 15 || ds.length > 19) return false;
  let sum = 0;
  for (let i = 0; i < ds.length; i += 1) {
    let d = ds[ds.length - 1 - i];
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

/** A US Social Security number in the ranges the SSA gives out. */
export function ssnOK(v: string): boolean {
  const d = v.replace(/[- ]/g, '');
  if (d.length !== 9 || d.slice(0, 3) === '000' || d.slice(0, 3) === '666' || d[0] === '9') return false;
  if (d.slice(3, 5) === '00' || d.slice(5) === '0000') return false;
  if (d === '123456789' || d === '078051120' || d === '219099999') return false;
  return trimCutset(d, d[0]) !== '';
}

export function passportOK(v: string): boolean {
  let n = 0;
  for (const c of v) if (c >= '0' && c <= '9') n += 1;
  return n >= 5 && trimCutset(v, v[0]) !== '';
}

/** How long each country's IBAN is. */
const IBAN_LEN: Record<string, number> = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BI: 27, BR: 29, BY: 28,
  CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DJ: 27, DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18,
  FK: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HN: 28, HR: 21, HU: 28,
  IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20,
  LU: 20, LV: 21, LY: 25, MC: 27, MD: 24, ME: 22, MK: 19, MN: 20, MR: 27, MT: 31, MU: 30, NI: 28,
  NL: 18, NO: 15, OM: 23, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, RU: 33, SA: 24,
  SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, SO: 23, ST: 25, SV: 28, TL: 23, TN: 24, TR: 26,
  UA: 29, VA: 22, VG: 24, XK: 20, YE: 30,
};

/** An IBAN: its country's length, and mod 97 of it (first four moved to the end) is 1. */
export function ibanOK(value: string): boolean {
  const v = value.replace(/ /g, '');
  const n = IBAN_LEN[v.slice(0, 2)];
  if (n === undefined || n !== v.length) return false;
  const r = v.slice(4) + v.slice(0, 4);
  let m = 0;
  for (const c of r) {
    if (c >= '0' && c <= '9') {
      m = (m * 10 + (c.charCodeAt(0) - 48)) % 97;
    } else if (c >= 'A' && c <= 'Z') {
      m = (m * 100 + (c.charCodeAt(0) - 65) + 10) % 97;
    } else {
      return false;
    }
  }
  return m === 1;
}

/** The IBAN at s[a:b], or the one before a word in capitals the pattern took. */
export function ibanAt(s: string, a: number, b: number): { a: number; b: number; ok: boolean } {
  for (;;) {
    if (ibanOK(s.slice(a, b))) return { a, b, ok: true };
    const i = s.slice(a, b).lastIndexOf(' ');
    if (i < 0) return { a: 0, b: 0, ok: false };
    b = a + i;
  }
}

const MONTH_NAMES = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];

/** A date that can be someone's birthday: real, 1900-2099, and over a year old. */
export function dateOK(v: string, now: number = Date.now()): boolean {
  const ns = v.match(/\d+/g) ?? [];
  const num = (s: string) => Number.parseInt(s, 10);
  const yearAgo = new Date(now);
  yearAgo.setFullYear(yearAgo.getFullYear() - 1);
  const valid = (y: number, m: number, d: number): boolean => {
    if (!(y >= 1900 && y <= 2099 && m >= 1 && m <= 12 && d >= 1 && d <= 31)) return false;
    const t = new Date(y, m - 1, d, 0, 0, 0, 0).getTime();
    return t < yearAgo.getTime();
  };
  if (ns.length === 2) {
    const l = v.toLowerCase();
    for (let i = 0; i < MONTH_NAMES.length; i += 1) {
      if (l.includes(MONTH_NAMES[i])) {
        let d = num(ns[0]);
        let y = num(ns[1]);
        if (ns[0].length === 4) [d, y] = [y, d];
        return valid(y, i + 1, d);
      }
    }
    return false;
  }
  if (ns.length !== 3) return false;
  if (ns[0].length === 4) return valid(num(ns[0]), num(ns[1]), num(ns[2]));
  const [p, q, y] = [num(ns[0]), num(ns[1]), num(ns[2])];
  return valid(y, p, q) || valid(y, q, p);
}

/** Turn away the examples docs and code use, the broadcast one, and 12 decimal digits. */
export function macOK(v: string): boolean {
  const l = v.replace(/-/g, ':').toLowerCase();
  switch (l) {
    case '00:00:00:00:00:00':
    case 'ff:ff:ff:ff:ff:ff':
    case '00:11:22:33:44:55':
    case 'aa:bb:cc:dd:ee:ff':
    case '01:23:45:67:89:ab':
    case '12:34:56:78:9a:bc':
    case 'xx:xx:xx:xx:xx:xx':
      return false;
    default:
      break;
  }
  return /[abcdef]/.test(l);
}

export function serialOK(v: string): boolean {
  return v.length >= 6 && hasDigit(v) && trimCutset(v, v[0]) !== '';
}

/** What a doc or a container writes for a user's name. */
const NOT_NAMES = new Set([
  'shared', 'public', 'guest', 'default', 'default user', 'all users',
  'user', 'username', 'user_name', 'yourname', 'your-name', 'your_name', 'yourusername',
  'you', 'me', 'name', 'example', 'foo', 'bar', 'someone', 'john', 'jdoe',
  'runner', 'node', 'vscode', 'codespace', 'linuxbrew', '...',
]);

/** The user name in a home folder at s[a:b], without a sentence's full stop. */
export function homeAt(s: string, a: number, b: number): { a: number; b: number; ok: boolean } {
  while (b > a && s[b - 1] === '.') b -= 1;
  if (b === a || s[a] === '.' || NOT_NAMES.has(s.slice(a, b).toLowerCase())) return { a: 0, b: 0, ok: false };
  return { a, b, ok: true };
}

/** The users of a service or a cloud image, and the words a "User:" line has. */
const NOT_USERS = new Set([
  'git', 'root', 'ec2-user', 'ubuntu', 'admin', 'postgres', 'www-data', 'nobody',
  'centos', 'debian', 'fedora', 'azureuser', 'opc', 'core', 'vagrant', 'docker',
  'str', 'string', 'int', 'bool', 'any', 'none', 'null', 'nil', 'true', 'false',
  'undefined', 'hi', 'hello', 'hey', 'yes', 'no', 'ok', 'okay', 'thanks',
  'continue', 'go', 'stop', 'help', 'test', 'y', 'n',
]);

/** What a value in code is read from: user = request.user. */
const CODE_OBJECTS = new Set([
  'self', 'this', 'os', 'process', 'request', 'req', 'ctx', 'context',
  'config', 'cfg', 'conf', 'settings', 'env', 'args', 'opts', 'options',
  'props', 'params', 'session', 'socket', 'platform', 'window', 'location', 'url',
  'u', 'r', 'c', 's', 'm', 'p', 'x', 'data', 'info', 'user',
]);

/** What a "User:" line in a chat's transcript says on its own. */
const CHAT_WORDS = new Set([
  'done', 'why', 'what', 'how', 'sure', 'please', 'retry', 'next', 'again',
  'great', 'good', 'nice', 'cool', 'fix', 'go-ahead', 'proceed', 'lgtm',
  'required', 'optional', 'unknown', 'anonymous', 'guest', 'current', 'me',
]);

/** Hosts everyone's ssh and git go to, and hostname values that are none. */
const PUBLIC_HOSTS = new Set([
  'github.com', 'gitlab.com', 'bitbucket.org', 'ssh.dev.azure.com', 'vs-ssh.visualstudio.com',
  'localhost', 'host', 'hostname', 'server', 'remote', 'example', 'your-server',
  'str', 'string', 'none', 'null', 'true', 'false', 'undefined',
]);

/** Is a dotted value on a "User:" line read from an object in code? */
export function inCode(v: string): boolean {
  const cut = v.toLowerCase().indexOf('.');
  if (cut < 0) return false;
  const first = v.toLowerCase().slice(0, cut);
  const last = v.slice(v.lastIndexOf('.') + 1).toLowerCase();
  return CODE_OBJECTS.has(first) || NOT_USERS.has(last) || NOT_NAMES.has(last)
    || PUBLIC_HOSTS.has(last) || last === 'login' || last === 'username';
}

export function userOK(v: string): boolean {
  const l = v.toLowerCase();
  return v.length >= 2 && !NOT_USERS.has(l) && !NOT_NAMES.has(l);
}

export function lineUserOK(v: string): boolean {
  return userOK(v) && !inCode(v) && !CHAT_WORDS.has(v.toLowerCase());
}

export function lineHostOK(v: string): boolean {
  return hostOK(v) && !inCode(v);
}

export function hostOK(v: string): boolean {
  const l = trimRightCutset(v, '.').toLowerCase();
  if (l.length < 2 || PUBLIC_HOSTS.has(l) || l.startsWith('process.') || l.startsWith('os.') || l.startsWith('env.')) {
    return false;
  }
  if (parseIPv4(l) || parseIPv6(l)) return false; // an address is the IP category's
  for (const ex of ['example.com', 'example.org', 'example.net', '.example', '.test', '.invalid', '.localhost']) {
    const bare = ex.startsWith('.') ? ex.slice(1) : ex;
    if (l === bare || l.endsWith(ex)) return false;
  }
  return true;
}

/** The buckets docs and examples name. */
const NOT_BUCKETS = new Set([
  'bucket', 'my-bucket', 'mybucket', 'bucket-name', 'bucketname', 'my-bucket-name',
  'your-bucket', 'your-bucket-name', 'yourbucket', 'example-bucket', 'examplebucket',
  'amzn-s3-demo-bucket', 'doc-example-bucket', 's3', 'www', 'storage', 'container',
  'mycontainer', 'my-container', 'mystorageaccount', 'account',
  'upload', 'download', 'batch', 'b', 'v1', 'v2', 'api',
]);

export function bucketOK(v: string): boolean {
  const l = v.toLowerCase();
  return l.length >= 3 && !NOT_BUCKETS.has(l) && trimCutset(l, DIGITS) !== '';
}

// ---- IP addresses ---------------------------------------------------------------

/** Parse an IPv4 address the way Go's netip does (no leading zeros). */
export function parseIPv4(s: string): number[] | null {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const p of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

/** Parse an IPv6 address (with :: compression and an embedded IPv4). */
export function parseIPv6(s: string): number[] | null {
  if (s.includes('%') || s.includes('.')) {
    // an embedded IPv4 is only valid at the end
    const cut = s.lastIndexOf(':');
    if (!s.includes('.')) return null;
    const v4 = parseIPv4(s.slice(cut + 1));
    if (!v4) return null;
    const head = s.slice(0, cut + 1);
    const hex = `${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
    return parseIPv6(head + hex);
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const parseGroups = (part: string): number[] | null => {
    if (part === '') return [];
    const out: number[] = [];
    for (const g of part.split(':')) {
      if (!/^[0-9A-Fa-f]{1,4}$/.test(g)) return null;
      out.push(Number.parseInt(g, 16));
    }
    return out;
  };
  const left = parseGroups(halves[0]);
  if (!left) return null;
  if (halves.length === 1) {
    if (left.length !== 8) return null;
    return left.flatMap((g) => [g >> 8, g & 0xff]);
  }
  const right = parseGroups(halves[1]);
  if (!right) return null;
  if (left.length + right.length > 7) return null;
  const groups = [...left, ...new Array(8 - left.length - right.length).fill(0), ...right];
  return groups.flatMap((g) => [g >> 8, g & 0xff]);
}

const RESOLVERS = new Set([
  '8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9', '149.112.112.112',
  '208.67.222.222', '208.67.220.220', '114.114.114.114', '223.5.5.5', '223.6.6.6',
  '119.29.29.29', '180.76.76.76', '2001:4860:4860::8888', '2001:4860:4860::8844',
  '2606:4700:4700::1111', '2606:4700:4700::1001',
]);

/** Ranges that are no one's in particular: private, shared, documentation, reserved. */
const NOT_IP_PREFIXES: Array<[number[], number]> = [
  [[0, 0, 0, 0], 8], [[100, 64, 0, 0], 10], [[192, 0, 0, 0], 24], [[192, 0, 2, 0], 24],
  [[198, 18, 0, 0], 15], [[198, 51, 100, 0], 24], [[203, 0, 113, 0], 24], [[240, 0, 0, 0], 4],
];

function inPrefix4(bytes: number[], prefix: number[], bits: number): boolean {
  let remaining = bits;
  for (let i = 0; i < 4 && remaining > 0; i += 1) {
    const take = Math.min(8, remaining);
    const mask = (0xff << (8 - take)) & 0xff;
    if ((bytes[i] & mask) !== (prefix[i] & mask)) return false;
    remaining -= take;
  }
  return true;
}

function inPrefix(bytes: number[], prefix: number[], bits: number): boolean {
  let remaining = bits;
  for (let i = 0; i < prefix.length && remaining > 0; i += 1) {
    const take = Math.min(8, remaining);
    const mask = (0xff << (8 - take)) & 0xff;
    if ((bytes[i] & mask) !== (prefix[i] & mask)) return false;
    remaining -= take;
  }
  return true;
}

function sameBytes(a: number[], b: number[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

const RESOLVER_BYTES: number[][] = [...RESOLVERS].map((text) => (
  parseIPv4(text) ?? parseIPv6(text) ?? []
));

/** Is this address one of someone's in particular (not private, doc, reserved…)? */
export function publicIP(bytes: number[]): boolean {
  const is4 = bytes.length === 4;
  if (RESOLVER_BYTES.some((resolver) => sameBytes(resolver, bytes))) return false;

  if (is4) {
    const [a, b, c] = bytes;
    if (a === 0 && b === 0 && c === 0) return false; // 0.0.0.0/8
    if (a === 127) return false; // loopback
    if (a === 10) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 169 && b === 254) return false;
    if (a >= 224) return false; // multicast + reserved (224/4, 240/4 covers all)
    for (const [prefix, bits] of NOT_IP_PREFIXES) {
      if (inPrefix4(bytes, prefix, bits)) return false;
    }
    return true;
  }

  // IPv6
  if (bytes.every((b) => b === 0)) return false;
  if (bytes.slice(0, 15).every((b) => b === 0) && bytes[15] === 1) return false; // ::1
  if ((bytes[0] & 0xfe) === 0xfc) return false; // fc00::/7
  if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80) return false; // fe80::/10
  if (bytes[0] === 0xff) return false; // multicast
  if ((bytes[0] & 0xe0) !== 0x20) return false; // only global unicast 2000::/3
  for (const [hex, bits] of [['2001:db8::', 32], ['64:ff9b::', 96], ['100::', 64]] as const) {
    const prefix = parseIPv6(hex);
    if (prefix && inPrefix(bytes, prefix, bits)) return false;
  }
  return true;
}

/**
 * The dotted quad at s[a:b] is a public address, not a piece of a longer one,
 * of a version (Chrome/120.0.6099.109) or a product's number.
 */
export function ipv4At(s: string, a: number, b: number): boolean {
  if (a > 0) {
    const c = s[a - 1];
    if ((ALNUM + '._-=~^').includes(c)) return false;
    if (c === '/' && a >= 2 && (ALNUM + '._-').includes(s[a - 2])) return false;
  }
  if (b < s.length) {
    const c = s[b];
    if ((ALNUM + '_-').includes(c)) return false;
    if (c === '.' && b + 1 < s.length && s[b + 1] >= '0' && s[b + 1] <= '9') return false;
  }
  const before = trimRightCutset(s.slice(Math.max(0, a - 16), a), ' \t:="\'').toLowerCase();
  for (const w of ['version', 'ver', 'release', 'build', 'rev', '版本']) {
    if (before.endsWith(w)) {
      const at = before.length - w.length - 1;
      if (at < 0 || !(ALNUM + '_').includes(before[at])) return false;
    }
  }
  const bytes = parseIPv4(s.slice(a, b));
  return !!bytes && publicIP(bytes);
}

export function ipv6OK(v: string): boolean {
  if (v.split(':').length - 1 < 2) return false;
  const bytes = parseIPv6(v);
  return !!bytes && publicIP(bytes);
}
