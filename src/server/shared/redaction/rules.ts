/**
 * The built-in rules: what each kind of value looks like.
 *
 * A faithful port of Magpie's `internal/redact` rules (rules.go, more.go):
 * the secret families agents paste into prompts (API keys, private keys, JWTs,
 * passwords in connection strings and assignments, in Chinese/Japanese/Korean
 * too), the personal data (emails, phone numbers, Chinese IDs, bank cards by
 * Luhn, IBAN by mod 97), and the optional categories (SSN, passport, birthday,
 * MAC, serial, home folder user, user@host, public IP, cloud bucket).
 *
 * Each rule finds as little as it can be sure of; `validators.ts` holds the
 * checks and `index.ts` the rest.
 */
import type { Category, RuleDef } from './types.js';
import {
  ALNUM, TOKEN_CH, DIGITS,
  bucketOK, chineseID, dateOK, homeAt, hostOK, ibanAt, ipv4At, ipv6OK, keyAt, lineHostOK,
  lineUserOK, luhn, macOK, notAVariable, notCode, notUserinfo, passportOK, realEmail,
  secretValue, serialOK, ssnOK, userOK,
} from './validators.js';

/** What a password is called in Chinese, Japanese and Korean. */
const CJK_PASSWORD_NAMES = ['密码', '密碼', '口令', 'PIN码', 'PIN碼', 'PIN 码', '安全码', '安全碼', 'パスワード', '暗証番号', '비밀번호', '암호', '비번'];

/** What a key, secret or token is called in Chinese, Japanese and Korean. */
const CJK_KEY_NAMES = [
  '密钥', '密鑰', '秘钥', '秘鑰', '私钥', '私鑰', '金钥', '金鑰', '令牌', '权杖', '權杖', '授权码', '授權碼',
  '秘密鍵', 'トークン', 'シークレット', 'APIキー', 'アクセスキー',
  '토큰', '비밀키', 'API 키', 'API키',
];

/** What stands between a name and its value in a Chinese message. */
const CJK_COPULAS = ['为', '為', '是', '：'];

/** What a field holding a secret is called: a pattern, and text any match has in it. */
const SECRET_NAMES: Array<{ re: string; marker: string }> = [
  { re: 'password', marker: 'pass' }, { re: 'passwd', marker: 'pass' },
  { re: 'secret', marker: 'secret' },
  { re: 'token', marker: 'token' },
  { re: 'api[_-]?key', marker: 'key' }, { re: 'access[_-]?key', marker: 'key' }, { re: 'private[_-]?key', marker: 'key' },
  { re: 'credential', marker: 'credential' },
];

/** password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential */
export const SECRET_NAMES_PATTERN = SECRET_NAMES.map((n) => n.re).join('|');

/** Each name's marker as lower case, upper case and capitalised. */
function secretMarkers(): string[] {
  const out: string[] = [];
  for (const n of SECRET_NAMES) {
    const cap = n.marker[0].toUpperCase() + n.marker.slice(1);
    for (const m of [n.marker, n.marker.toUpperCase(), cap]) {
      if (!out.includes(m)) out.push(m);
    }
  }
  return out;
}

/** A field's or a value's quote, if it has one: " or ', or \" inside JSON. */
const QUOTE = '(?:\\\\?["\'])?';
/** The characters of a secret's value. */
const SECRET_CH = '[A-Za-z0-9_\\-./+=~!@#%^&*]';

function lowerAll(names: readonly string[]): string[] {
  return names.map((n) => n.toLowerCase());
}

/** A value after one of `names`: after ：, :, =, 为, 為, 是, は or 는, quoted or not. */
function cjkNamed(names: readonly string[]): RegExp {
  return new RegExp(
    `(?:${names.join('|')})[ \\t]*(?:[:：=][ \\t]*|[为為是][ \\t]*[:：]?[ \\t]*|は[ \\t]*|는[ \\t]*)?(?:\\\\?["'“「])?(${SECRET_CH}{3,63}[A-Za-z0-9_\\-\\/+=~!@#%^&*])`,
    'gi',
  );
}

const MONTHS = '(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\\.?';

/** What may stand between a label and its value: Passport No.: … */
const SEP = '["\']?[ \\t]*(?:[:#=：][ \\t]*)?';
/** A user name in a path: anything a folder's name can have, but no placeholder. */
const PATH_NAME = '[^\\s/\\\\:*?"\'<>|,;()\\[\\]{}' + '`$%]{1,64}';
const HOST_RE = '[A-Za-z0-9][A-Za-z0-9-]{0,62}(?:\\.[A-Za-z0-9-]{1,63})*';
const UNIX_USER = '[a-z_][a-z0-9_.-]{0,31}';
const LINE_USER = '[A-Za-z0-9_][A-Za-z0-9._-]{0,31}';
const BUCKET_RE = '[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?';

/** The first set of rules: secrets and the personal data masked with them. */
const SECRET_RULES: RuleDef[] = [
  {
    kind: 'PRIVATE_KEY',
    re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]+?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g,
    markers: ['PRIVATE KEY'],
  },
  {
    kind: 'API_KEY',
    re: /sk-(?:ant-|proj-|or-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g,
    markers: ['sk-'],
    bound: TOKEN_CH,
  },
  // a gateway's or a relay's own: oc_sk_…, or_sk_…
  {
    kind: 'API_KEY',
    re: /[a-z]{2,4}_sk_[A-Za-z0-9_-]{20,}/g,
    markers: ['_sk_'],
    bound: TOKEN_CH,
    ok: secretValue,
  },
  {
    kind: 'API_KEY',
    re: /(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,})/g,
    markers: ['gh', 'github_pat_', 'glpat-'],
    bound: TOKEN_CH,
  },
  { kind: 'API_KEY', re: /AIza[0-9A-Za-z_-]{35}/g, markers: ['AIza'], bound: TOKEN_CH },
  { kind: 'API_KEY', re: /xox[abposr]-[0-9A-Za-z-]{10,}/g, markers: ['xox'], bound: TOKEN_CH },
  { kind: 'API_KEY', re: /(?:sk|rk)_live_[0-9A-Za-z]{20,}/g, markers: ['_live_'], bound: TOKEN_CH },
  { kind: 'API_KEY', re: /(?:AKIA|ASIA)[0-9A-Z]{16}/g, markers: ['AKIA', 'ASIA'], bound: ALNUM },
  {
    kind: 'API_KEY',
    re: /(?:hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,}|dop_v1_[a-f0-9]{64}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})/g,
    markers: ['hf_', 'gsk_', 'xai-', 'npm_', 'pypi-', 'dop_v1_', 'SG.'],
    bound: TOKEN_CH,
  },
  {
    kind: 'TOKEN',
    re: /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
    markers: ['eyJ'],
    bound: TOKEN_CH,
  },
  // the password of user:password@host, or of :password@host in a Redis URL
  {
    kind: 'PASSWORD',
    re: /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s:@/?#"'<>]*:([^\s@/?#"'<>]{3,})@/g,
    markers: ['://'],
    ok: notAVariable,
  },
  // password = …, API_KEY: "…", as .env files and configs have them
  {
    kind: 'SECRET',
    re: new RegExp(
      `[A-Za-z0-9_.-]*(?:${SECRET_NAMES_PATTERN})[A-Za-z0-9_.-]*${QUOTE}[ \\t]*[:=][ \\t]*${QUOTE}(${SECRET_CH}{8,})`,
      'gi',
    ),
    markers: secretMarkers(),
    ok: secretValue,
    at: notCode,
  },
  // a field called key and nothing more, as providers.json has one
  {
    kind: 'SECRET',
    re: new RegExp(
      `(?:^|[^A-Za-z0-9_.-])${QUOTE}key${QUOTE}[ \\t]*[:=][ \\t]*${QUOTE}(${SECRET_CH}{16,})`,
      'gi',
    ),
    markers: ['key', 'KEY', 'Key'],
    ok: secretValue,
    at: notCode,
  },
  // a password after its name in Chinese, Japanese or Korean
  {
    kind: 'PASSWORD',
    re: cjkNamed(CJK_PASSWORD_NAMES),
    fold: lowerAll(CJK_PASSWORD_NAMES),
    back: 64,
    ahead: 100,
    ok: notAVariable,
  },
  // a key, a secret or a token after its name the same way
  {
    kind: 'SECRET',
    re: cjkNamed(CJK_KEY_NAMES),
    fold: lowerAll(CJK_KEY_NAMES),
    back: 64,
    ahead: 100,
    at: keyAt,
  },
  // an English name for one before 为, 為, 是 or ：, as a Chinese message has it
  {
    kind: 'SECRET',
    re: new RegExp(
      `(?:${SECRET_NAMES_PATTERN}|pwd|api[ ]key|access[ ]key|secret[ ]key|key|\\bpin(?:[ ]?code)?)${QUOTE}`
      + `[ \\t]*(?:[为為是][ \\t]*[:：]?|：)[ \\t]*(?:\\\\?["'“「])?(${SECRET_CH}{3,}[A-Za-z0-9_\\-\\/+=~!@#%^&*])`,
      'gi',
    ),
    fold: CJK_COPULAS,
    back: 24,
    ahead: 260,
    at: keyAt,
  },
  {
    kind: 'EMAIL',
    re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g,
    markers: ['@'],
    // A sentence's full stop is not part of the address; a dot in a local part
    // or between labels is (the regex only consumes those inside the match).
    bound: ALNUM + '_%+-',
    ok: realEmail,
    at: notUserinfo,
    cat: 'personal',
  },
  {
    kind: 'ID_CARD',
    re: /[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]/g,
    bound: ALNUM,
    ok: chineseID,
    cat: 'personal',
  },
  {
    kind: 'PHONE',
    re: /(?:\+?86[- ]?)?1[3-9]\d{9}/g,
    bound: DIGITS,
    cat: 'personal',
  },
  {
    kind: 'BANK_CARD',
    re: /[3-6]\d{3}(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?/g,
    bound: DIGITS,
    ok: luhn,
    cat: 'personal',
  },
];

/** The optional categories of personal data (Settings lists them in this order). */
export const CATEGORIES: Category[] = [
  { id: 'ssn', kinds: ['SSN'], on: true },
  { id: 'passport', kinds: ['PASSPORT'], on: true },
  { id: 'iban', kinds: ['IBAN'], on: true },
  { id: 'birthday', kinds: ['BIRTHDAY'], on: true },
  { id: 'mac', kinds: ['MAC'], on: true },
  { id: 'serial', kinds: ['SERIAL'], on: true },
  { id: 'home', kinds: ['USERNAME'], on: false },
  { id: 'userhost', kinds: ['USERNAME', 'HOSTNAME'], on: false },
  { id: 'ip', kinds: ['IP'], on: false },
  { id: 'bucket', kinds: ['BUCKET'], on: false },
];

export const categoryOn: Record<string, boolean> = Object.fromEntries(
  CATEGORIES.map((c) => [c.id, c.on]),
);

const BUCKET_HOSTS = [
  'amazonaws.com', 'googleapis.com', 'cloud.google.com', 'aliyuncs.com', 'myqcloud.com', 'windows.net',
  'cloudflarestorage.com', 'digitaloceanspaces.com', 'myhuaweicloud.com', 'volces.com',
];

/** The rules of the optional categories. */
const MORE_RULES: RuleDef[] = [
  // US Social Security numbers
  {
    kind: 'SSN',
    cat: 'ssn',
    re: /\d{3}-\d{2}-\d{4}/g,
    markers: ['-'],
    bound: ALNUM + '-',
    ok: ssnOK,
  },
  {
    kind: 'SSN',
    cat: 'ssn',
    re: new RegExp(`(?:\\bssn|\\bsocial[ \\t]+security(?:[ \\t]+(?:number|no\\.?|#))?)${SEP}(?:is[ \\t]+)?["']?(\\d{9}|\\d{3} \\d{2} \\d{4})`, 'gi'),
    fold: ['ssn', 'social'],
    back: 8,
    ahead: 80,
    bound: DIGITS,
    ok: ssnOK,
  },
  {
    kind: 'PASSPORT',
    cat: 'passport',
    anyGroup: true,
    bound: ALNUM,
    ok: passportOK,
    re: new RegExp(
      `(?:\\bpassport(?:[ \\t]*(?:no\\.?|number|num|#))?|\\breisepass(?:nummer)?)${SEP}(?:is[ \\t]+|was[ \\t]+)?["']?([A-Z0-9]{6,9})`
      + '|(?:护照(?:号码|号)?|護照(?:號碼|号码|番号)?|パスポート(?:番号)?)[ \\t]*(?:[:：=][ \\t]*)?(?:是[ \\t]*|は[ \\t]*)?["\']?([A-Z0-9]{6,9})',
      'gi',
    ),
    fold: ['passport', 'reisepass', '护照', '護照', 'パスポート'],
    back: 8,
    ahead: 80,
  },
  {
    kind: 'IBAN',
    cat: 'iban',
    re: /[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,3})?)/g,
    bound: ALNUM,
    fix: ibanAt,
  },
  // a date after the words that say it is a birthday; a date alone is not
  {
    kind: 'BIRTHDAY',
    cat: 'birthday',
    bound: DIGITS,
    ok: dateOK,
    re: new RegExp(
      '(?:(?:\\bdate[ \\t]+of[ \\t]+birth|\\bbirth[ \\t_-]?date|\\bbirthday|\\bdob\\b|\\bd\\.o\\.b\\.?|\\bborn(?:[ \\t]+on)?|\\bgeburtsdatum|\\bgeboren(?:[ \\t]+am)?)|生日|出生日期|出生年月日|出生于|出生於|出生|誕生日|生年月日)'
      + `${SEP}(?:(?:is|was)[ \\t]+|是[ \\t]*|为[ \\t]*|為[ \\t]*|は[ \\t]*)?["']?`
      + '(\\d{4}[-/.]\\d{1,2}[-/.]\\d{1,2}|\\d{4}[ \\t]*年[ \\t]*\\d{1,2}[ \\t]*月[ \\t]*\\d{1,2}[ \\t]*日?|\\d{1,2}[-/.]\\d{1,2}[-/.]\\d{4}'
      + `|${MONTHS}[ \\t]+\\d{1,2}(?:st|nd|rd|th)?,?[ \\t]+\\d{4}|\\d{1,2}(?:st|nd|rd|th)?[ \\t]+${MONTHS},?[ \\t]+\\d{4})`,
      'gi',
    ),
    fold: ['birth', 'dob', 'd.o.b', 'born', 'geburt', 'geboren', '生日', '出生', '誕生日', '生年月日'],
    back: 16,
    ahead: 80,
  },
  // a MAC address; not a piece of an IPv6 address or a fingerprint
  {
    kind: 'MAC',
    cat: 'mac',
    re: /[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}/g,
    bound: ALNUM + ':-',
    ok: macOK,
  },
  // a serial number after S/N, Serial or 序列号; not "serial port"
  {
    kind: 'SERIAL',
    cat: 'serial',
    anyGroup: true,
    bound: ALNUM + '-',
    ok: serialOK,
    re: new RegExp(
      '(?:\\bserial[ \\t_-]?(?:number|num|no\\.?|#)?|\\bs/n|\\bsn)(?:[ \\t]*\\([^)\\n]{1,20}\\))?["\']?[ \\t]*[:#=：][ \\t]*["\']?([A-Za-z0-9][A-Za-z0-9-]{4,39})'
      + '|(?:序列号|序列號|シリアル番号|seriennummer)[ \\t]*[:：=]?[ \\t]*["\']?([A-Za-z0-9][A-Za-z0-9-]{4,39})',
      'gi',
    ),
    fold: ['serial', 's/n', 'sn', '序列', 'シリアル', 'seriennummer'],
    back: 8,
    ahead: 80,
  },
  // the user's name in a home folder: /Users/<name>, /home/<name>, C:\Users\<name>
  {
    kind: 'USERNAME',
    cat: 'home',
    fix: homeAt,
    re: new RegExp(`(?:^|[^A-Za-z0-9_.~/\\\\-])(?:file://)?(?:/mnt/[a-z])?/(?:Users|home)/(${PATH_NAME})`, 'g'),
    fold: ['/users/', '/home/'],
    back: 16,
    ahead: 80,
  },
  {
    kind: 'USERNAME',
    cat: 'home',
    anyGroup: true,
    fix: homeAt,
    re: new RegExp(
      '(?:^|[^A-Za-z0-9])[A-Za-z]:(?:\\\\{1,4}|/)(?:users|documents and settings)(?:\\\\{1,4}|/)'
      + `(?:([A-Za-z0-9._-]+(?: [A-Za-z0-9._-]+)+)(?:\\\\|/)|(${PATH_NAME}))`,
      'gi',
    ),
    fold: ['users', 'documents and settings'],
    back: 12,
    ahead: 100,
  },
  // user@host as a shell prompt has it, or as ssh/scp/rsync are given it
  {
    cat: 'userhost',
    groups: ['USERNAME', 'HOSTNAME'],
    groupOK: [userOK, hostOK],
    markers: ['@'],
    kind: '',
    re: new RegExp(
      `(?:^|[^A-Za-z0-9._%+-])(${UNIX_USER})@(${HOST_RE})(?::[~/]|:[ \\t]*$|[ \\t]+[~/]|[ \\t]*[$%#>][ \\t]|[ \\t]*[$%#>]$)`,
      'gm',
    ),
  },
  {
    cat: 'userhost',
    groups: ['USERNAME', 'HOSTNAME'],
    groupOK: [userOK, hostOK],
    markers: ['@'],
    kind: '',
    re: new RegExp(`\\b(?:ssh|scp|sftp|rsync|mosh|ssh-copy-id)\\b[^\\n@]{0,80}?[ \\t"'](${UNIX_USER})@(${HOST_RE})`, 'gi'),
  },
  // hostname: x, HOSTNAME=x, a line with the value alone after it
  {
    kind: 'HOSTNAME',
    cat: 'userhost',
    anyGroup: true,
    ok: lineHostOK,
    re: new RegExp(
      '^[ \\t]*["\']?(?:(?:host[ \\t_-]?name|computer[ \\t_-]?name|machine[ \\t_-]?name|device[ \\t_-]?name)|主机名|主機名|計算機名|コンピュータ名|コンピューター名)["\']?'
      + `[ \\t]*[:=：][ \\t]*(?:["'](${HOST_RE})["'][ \\t]*[,;]?|(${HOST_RE}))[ \\t]*$|^[ \\t]+HostName[ \\t]+(${HOST_RE})[ \\t]*$`,
      'gmi',
    ),
    fold: ['name', '主机', '主機', '計算機', 'コンピュータ'],
  },
  // User: x, USER=x, a line with the name alone after it
  {
    kind: 'USERNAME',
    cat: 'userhost',
    anyGroup: true,
    ok: lineUserOK,
    re: new RegExp(
      '^[ \\t]*["\']?(?:(?:user[ \\t_-]?name|login[ \\t_-]?name|user|login|logname)|用户名|用戶名|ユーザー名)["\']?'
      + `[ \\t]*[:=：][ \\t]*(?:["'](${LINE_USER})["'][ \\t]*[,;]?|(${LINE_USER}))[ \\t]*$|^[ \\t]+User[ \\t]+(${LINE_USER})[ \\t]*$`,
      'gmi',
    ),
    fold: ['user', 'login', 'logname', '用户', '用戶', 'ユーザー'],
  },
  // a public IP address; not private, loopback, CGNAT, documentation or a version
  {
    kind: 'IP',
    cat: 'ip',
    markers: ['.'],
    at: ipv4At,
    re: /(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}/g,
  },
  {
    kind: 'IP',
    cat: 'ip',
    markers: [':'],
    bound: ALNUM + ':_',
    ok: ipv6OK,
    re: /[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7}/g,
  },
  // a cloud bucket
  {
    cat: 'bucket',
    groups: ['BUCKET', 'BUCKET'],
    groupOK: [bucketOK, bucketOK],
    markers: ['://'],
    kind: '',
    re: new RegExp(
      `\\b(?:s3a?|s3n|gs|oss|cosn?|obs|r2|ks3|bos|tos|az|azure|wasbs?|abfss?)://(${BUCKET_RE})(?:@([a-z0-9]{3,24})\\.(?:blob|dfs)\\.core\\.windows\\.net)?`,
      'gi',
    ),
  },
  {
    kind: 'BUCKET',
    cat: 'bucket',
    ok: bucketOK,
    fold: BUCKET_HOSTS,
    back: 128,
    ahead: 32,
    re: new RegExp(
      '(?:^|[^A-Za-z0-9.-])([a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?)\\.(?:s3(?:[.-](?:dualstack\\.)?[a-z0-9-]+)?\\.amazonaws\\.com(?:\\.cn)?|s3-accelerate\\.amazonaws\\.com'
      + '|storage\\.googleapis\\.com|oss-[a-z0-9-]+\\.aliyuncs\\.com|cos\\.[a-z0-9-]+\\.myqcloud\\.com|obs\\.[a-z0-9-]+\\.myhuaweicloud\\.com|r2\\.cloudflarestorage\\.com'
      + '|(?:blob|dfs)\\.core\\.windows\\.net|[a-z0-9-]+\\.digitaloceanspaces\\.com|tos-[a-z0-9-]+\\.volces\\.com)',
      'g',
    ),
  },
  {
    kind: 'BUCKET',
    cat: 'bucket',
    ok: bucketOK,
    fold: BUCKET_HOSTS,
    back: 48,
    ahead: 80,
    re: new RegExp(
      '(?:^|[^A-Za-z0-9.-])(?:s3(?:[.-](?:dualstack\\.)?[a-z0-9-]+)?\\.amazonaws\\.com(?:\\.cn)?|storage\\.googleapis\\.com|storage\\.cloud\\.google\\.com'
      + `|[a-z0-9]{3,24}\\.blob\\.core\\.windows\\.net|oss-[a-z0-9-]+\\.aliyuncs\\.com|[a-z0-9-]+\\.digitaloceanspaces\\.com)/(${BUCKET_RE})`,
      'g',
    ),
  },
];

/** Every built-in rule, in the order Mask runs them. */
export const RULES: RuleDef[] = [...SECRET_RULES, ...MORE_RULES];

/**
 * Which categories each kind of personal data is found under (Options.covers):
 * a user name is under both home folders and user@host. A kind not in it is a
 * secret's, the user's rules' among them.
 */
export const kindCats: Record<string, string[]> = (() => {
  const m: Record<string, string[]> = {};
  for (const r of RULES) {
    const kinds = r.groups && r.groups.length > 0 ? r.groups : [r.kind];
    for (const k of kinds) {
      if (!k) continue;
      if (r.cat) {
        if (!m[k]) m[k] = [];
        if (!m[k].includes(r.cat)) m[k].push(r.cat);
      }
    }
  }
  return m;
})();
