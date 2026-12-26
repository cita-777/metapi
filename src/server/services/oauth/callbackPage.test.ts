import { describe, expect, it } from 'vitest';
import { renderOauthCallbackPage } from './callbackPage.js';

describe('OAuth 回调页', () => {
  it.each([
    ['zh-CN,zh;q=0.9,en;q=0.8', '授权成功，可以关闭此窗口', '授权失败，请返回 Metapi'],
    [undefined, '授权成功，可以关闭此窗口', '授权失败，请返回 Metapi'],
    ['en-US,en;q=0.9,zh;q=0.8', 'authorization succeeded', 'authorization failed'],
    ['en;q=0.1,zh-CN;q=1', '授权成功，可以关闭此窗口', '授权失败，请返回 Metapi'],
    ['zh;q=0,en;q=0.5', 'authorization succeeded', 'authorization failed'],
    ['fr-FR,fr;q=0.9,*;q=0.5', 'authorization succeeded', 'authorization failed'],
    ['fr,zh;q=0.5', '授权成功，可以关闭此窗口', '授权失败，请返回 Metapi'],
  ])('浏览器语言为 %s 时使用对应的语言', (language, succeeded, failed) => {
    expect(renderOauthCallbackPage(true, language)).toContain(succeeded);
    expect(renderOauthCallbackPage(false, language)).toContain(failed);
  });
});
