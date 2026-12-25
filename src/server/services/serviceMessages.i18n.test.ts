import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';
import { translateText } from '../../web/v2g/src/i18n.js';

const servicesRoot = fileURLToPath(new URL('.', import.meta.url));
const serverRoot = resolve(servicesRoot, '..');
const repositoryRoot = resolve(serverRoot, '../..');
const SCAN_DIRS = [
  resolve(serverRoot, 'services'),
  resolve(serverRoot, 'contracts'),
  resolve(serverRoot, 'routes/api'),
];
const HAN = /[\u3400-\u9fff]/;

/**
 * 整文件允许清单：仅限全文均为外部通知正文、不面向管理端界面的文件。
 * 若文件被移除或不再包含中文文案，测试将失败以防止清单过期。
 */
const ALLOWED_FILES: Readonly<Record<string, string>> = {
  'src/server/services/dailySummaryService.ts':
    '全文为发往外部通知渠道（Webhook / Bark / Server酱 / Telegram / SMTP）的每日总结正文，不显示在管理端界面',
};

/**
 * 按「相对路径::归一化文案」精确列出的允许清单（不显示在管理端界面，无需补英文词条）。
 * 若源码中对应文案被修改或删除，测试会因未命中而失败，防止清单过期。
 */
const ALLOWED_UNTRANSLATED_MESSAGES: Readonly<Record<string, string>> = {
  // 独立 OAuth 授权回调页（按 Accept-Language 自带中英双语，不经过 V2g 管理端翻译）
  'src/server/services/oauth/callbackPage.ts::OAuth 授权成功，可以关闭此窗口':
    '独立 OAuth 授权回调页自带中英双语，不经过 V2g 管理端翻译',
  'src/server/services/oauth/callbackPage.ts::OAuth 授权失败，请返回 Metapi 并查看服务端日志':
    '独立 OAuth 授权回调页自带中英双语，不经过 V2g 管理端翻译',

  // 内置默认站点专有名称（初始化写入数据库站点名，界面按用户站点名以 translate="no" 展示）
  'src/server/services/defaultSiteSeedService.ts::OpenAI 官方':
    '默认初始化写入数据库的站点专有名称，界面按用户站点名原样展示',
  'src/server/services/defaultSiteSeedService.ts::Claude 官方':
    '默认初始化写入数据库的站点专有名称，界面按用户站点名原样展示',
  'src/server/services/defaultSiteSeedService.ts::Gemini 官方':
    '默认初始化写入数据库的站点专有名称，界面按用户站点名原样展示',

  // 匹配上游返回内容或内部原因文本的关键词（不展示给用户）
  "src/server/services/operationsRecordService.ts::replace({0}, 'announcement:', '公告 ')":
    '搜索公告时用的 SQL 表达式，不展示给用户',
  'src/server/services/alertRules.ts::无权进行此操作，access token 无效':
    '用于匹配上游返回的中文令牌失效文案，不作为独立提示返回',
  'src/server/services/alertRules.ts::签到端点不存在':
    '用于匹配上游或适配器返回的不支持签到关键词',
  'src/server/services/balanceService.ts::签到端点不存在':
    '用于匹配签到健康原因中的不支持签到关键词',
  'src/server/services/failureReasonService.ts::签到端点不存在':
    '用于归类签到失败原因的关键词匹配',
  'src/server/services/failureReasonService.ts::站点不支持签到':
    '用于归类签到失败原因的关键词匹配',
  'src/server/services/checkinService.ts::今天已签到':
    '用于匹配上游返回的已签到中文关键词',
  'src/server/services/checkinService.ts::今日已经签到':
    '用于匹配上游返回的已签到中文关键词',
  'src/server/services/checkinService.ts::重复签到':
    '用于匹配上游返回的已签到中文关键词',
  'src/server/services/checkinService.ts::签到过':
    '用于匹配上游返回的已签到中文关键词',
  'src/server/services/manualCheckinReminderService.ts::人工签到：':
    '用于 startsWith 匹配签到日志与健康原因中的人工签到前缀',
  'src/server/services/manualCheckinReminderService.ts::签到需要人工验证':
    '用于匹配历史人工签到原因集合以兼容旧记录',
  'src/server/services/modelService.ts::无权':
    '用于匹配上游返回的未授权中文错误关键词',
  'src/server/services/modelService.ts::未提供令牌':
    '用于匹配上游返回的未授权中文错误关键词',
  'src/server/services/platforms/newApi.ts::无权':
    '用于匹配上游返回的会话失效中文错误关键词',
  'src/server/services/platforms/newApi.ts::未授权':
    '用于匹配上游返回的会话失效中文错误关键词',
  'src/server/services/tokenRouter.ts::模型熔断':
    '用于 includes 判断熔断原因是否为模型级熔断，不直接展示该子串',

  // 仅发送到外部通知渠道的标题或正文（不返回接口响应，也不写入程序日志事件）
  'src/server/routes/api/settings.ts::这是一条来自 Metapi 的已保存通知渠道连通性测试。':
    '仅作为发往外部通知渠道的测试消息正文，不显示在管理端界面',
  'src/server/services/balanceNotificationService.ts::{0} @ {1}：余额 ${2}，低于阈值 ${3}':
    '仅发往外部通知渠道的低余额告警正文（程序日志事件使用另一条已翻译文案）',
  'src/server/services/checkinDetectionService.ts::签到检测需要处理':
    '仅作为发往外部通知渠道的签到检测提醒标题，不显示在管理端界面',
  'src/server/services/checkinService.ts::签到奖励未验证':
    '仅作为发往外部通知渠道的签到奖励未验证告警标题，不显示在管理端界面',
  'src/server/services/checkinService.ts::{0}：{1} 报告奖励 {2}，未确认余额增加':
    '仅作为发往外部通知渠道的签到奖励未验证告警正文，不显示在管理端界面',
  'src/server/services/manualCheckinReminderService.ts::站点 ID:{0}':
    '仅用于发往外部通知渠道的人工签到提醒正文，不显示在管理端界面',
  'src/server/services/manualCheckinReminderService.ts::以下账号需要人工签到：':
    '仅用于发往外部通知渠道的人工签到提醒正文，不显示在管理端界面',
  'src/server/services/manualCheckinReminderService.ts::已省略 {0} 个站点、{1} 个账号':
    '仅用于发往外部通知渠道的人工签到提醒正文，不显示在管理端界面',
  'src/server/services/manualCheckinReminderService.ts::人工签到提醒（{0}）':
    '仅作为发往外部通知渠道的人工签到提醒标题，不显示在管理端界面',
  'src/server/services/notifyService.ts::{0}\n\n[通知合并] 冷静期内已合并 {1} 条重复告警':
    '仅追加到发往外部通知渠道的合并告警正文尾部，不显示在管理端界面',
};

function walkNonTestTypeScriptFiles(dir: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walkNonTestTypeScriptFiles(fullPath));
    } else if (entry.name.endsWith('.ts') && !/\.(?:test|spec)\.ts$/.test(entry.name)) {
      files.push(fullPath);
    }
  }
  return files.sort();
}

function isLoggerOrConsoleCall(node: ts.Node, sourceFile: ts.SourceFile): boolean {
  if (!ts.isCallExpression(node)) return false;
  const exprText = node.expression.getText(sourceFile);
  if (/^(?:console|log|logger|app\.log|request\.log|fastify\.log|reply\.log)\b/.test(exprText)) {
    return true;
  }
  if (ts.isPropertyAccessExpression(node.expression)) {
    const receiver = node.expression.expression.getText(sourceFile);
    if (receiver === 'console' || receiver === 'logger' || receiver.endsWith('.log') || receiver.endsWith('Logger')) {
      return true;
    }
  }
  return false;
}

type ScannedLiteral = {
  file: string;
  line: number;
  key: string;
  sample: string;
};

function collectServerChineseLiterals(): ScannedLiteral[] {
  const results: ScannedLiteral[] = [];
  const files = SCAN_DIRS.flatMap((dir) => walkNonTestTypeScriptFiles(dir));

  for (const fullPath of files) {
    const relFile = relative(repositoryRoot, fullPath).replaceAll('\\', '/');
    const sourceFile = ts.createSourceFile(
      fullPath,
      readFileSync(fullPath, 'utf8'),
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.TS,
    );

    const visit = (node: ts.Node) => {
      if (isLoggerOrConsoleCall(node, sourceFile)) return;

      let key: string | null = null;
      let sample: string | null = null;

      if (ts.isStringLiteralLike(node)) {
        key = node.text;
        sample = node.text;
      } else if (ts.isTemplateExpression(node)) {
        key = node.head.text
          + node.templateSpans.map((span, index) => `{${index}}${span.literal.text}`).join('');
        sample = node.head.text
          + node.templateSpans.map((span, index) => `${index + 3}${span.literal.text}`).join('');
      }

      if (key && sample && HAN.test(key)) {
        const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
        results.push({ file: relFile, line, key, sample });
      }

      ts.forEachChild(node, visit);
    };

    visit(sourceFile);
  }

  return results;
}

describe('服务端中文提示在 V2g 英文界面的翻译覆盖', () => {
  const literals = collectServerChineseLiterals();

  it('src/server/{services,contracts,routes/api} 中的中文文案均可在英文界面完整翻译（允许清单除外）', () => {
    expect(literals.length).toBeGreaterThan(500);

    const untranslated: string[] = [];
    const seenAllowedFiles = new Set<string>();
    const seenAllowedMessages = new Set<string>();

    for (const item of literals) {
      if (item.file in ALLOWED_FILES) {
        seenAllowedFiles.add(item.file);
        continue;
      }

      const allowKey = `${item.file}::${item.key}`;
      if (allowKey in ALLOWED_UNTRANSLATED_MESSAGES) {
        seenAllowedMessages.add(allowKey);
        continue;
      }

      const translated = translateText(item.sample, 'en');
      if (HAN.test(translated)) {
        untranslated.push(
          `${item.file}:${item.line} ${JSON.stringify(item.key)} => ${JSON.stringify(translated)}`,
        );
      }
    }

    expect(
      untranslated,
      '请在 src/web/serverTranslations.ts 为这些服务端中文提示补齐英文词条，或确认不展示给用户后加入允许清单',
    ).toEqual([]);

    expect(
      [...seenAllowedFiles].sort(),
      '整文件允许清单中存在已删除或不再含中文的文件，请清理过期项',
    ).toEqual(Object.keys(ALLOWED_FILES).sort());

    expect(
      [...seenAllowedMessages].sort(),
      '允许清单中存在源码已移除或已变更的文案，请清理过期项',
    ).toEqual(Object.keys(ALLOWED_UNTRANSLATED_MESSAGES).sort());
  });

  it('路由模拟决策摘要与候选说明在英文界面能完整翻译', () => {
    const samples = [
      '稳定优先：可用 4，主池站点 2，观察池站点 1，按近期成功率分层后按配置顺序轮询站点，本次命中观察池灰度流量，运行时熔断避让 1，最近失败避让 2',
      '稳定优先：可用 4，主池站点 1，观察池站点 1，按近期成功率分层后按配置顺序轮询站点，观察池已到灰度窗口，但候选站点仍在观察冷却',
      '稳定优先：可用 2，观察池站点 1，按近期成功率分层后按配置顺序轮询站点，当前主池为空，由观察池承接流量',
      '稳定优先：可用 3，主池站点 1，观察池站点 1，按近期成功率分层后按配置顺序轮询站点，观察池仅消耗少量真实请求灰度流量（当前还需 1 次主池请求）',
      '优先级 P0：可用 3，站点熔断避让 1，最近失败避让 2',
      '主池：本次让位给观察池灰度请求；稳定优先（综合评分第 1 / 2，近期成功率=98.0%（样本=50.00，置信=1.00），回退成功率=95.0%，综合近期成功率=98.0%，运行时健康=0.90（站点=1.00，模型=0.90），会话负载=0.80（活跃=4/5，等待=1），同站点通道=2，轮到第 1 位，评分占比≈60.0%）',
      '观察池：近期成功率暂时落后，仅灰度真实流量会命中；本次命中灰度真实请求；稳定优先（唯一可用候选，近期成功率=80.0%（样本=10.00，置信=0.50），回退成功率=—，综合近期成功率=80.0%，运行时健康=1.00，会话负载=未限流，同站点通道=1，轮到第 1 位，评分占比≈100.0%）',
      '按权重随机（W=10，成本=实测:0.001000，站点权重=1.50x下游倍率=2.00=3.00，运行时健康=0.80（站点=0.80，模型=1.00），会话负载=0.80（活跃=4/5，等待=1），历史健康=0.95（成功率=—，均延迟=—，样本=0），同站点通道=2，概率≈50.0%）',
    ];

    for (const sample of samples) {
      const translated = translateText(sample, 'en');
      expect(translated, sample).not.toMatch(HAN);
    }

    expect(translateText('URL 不能超过 1 个字符', 'en')).toBe('URL cannot exceed 1 character');
    expect(translateText('URL 不能超过 8192 个字符', 'en')).toBe('URL cannot exceed 8192 characters');
    expect(translateText('当前还需 1 次主池请求', 'en')).toBe('1 more primary pool request needed');
    expect(translateText('当前还需 4 次主池请求', 'en')).toBe('4 more primary pool requests needed');
  });
});
