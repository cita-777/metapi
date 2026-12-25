// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { announcementPreview } from './announcementText.js';
import { MarkdownContent } from './siteAnnouncementPresentation.js';

afterEach(cleanup);

describe('公告预览', () => {
  it('去掉 HTML 和 Markdown 记号，连成一行', () => {
    expect(announcementPreview('# 标题\n\n- **甲**\n- [文档](https://docs.example.test)\n\n```js\nrun()\n```')).toBe('标题 甲 文档 run()');
    expect(announcementPreview('<h2>通知</h2><p>今晚<b>维护</b></p><style>p{}</style>')).toBe('通知 今晚维护');
    expect(announcementPreview('<table><tr><th>分组</th><th>倍率</th></tr><tr><td>default</td><td>1.0</td></tr></table>')).toBe('分组 倍率 default 1.0');
  });

  it('没有内容时为空', () => {
    expect(announcementPreview(null)).toBe('');
  });
});

describe('模型回复的排版', () => {
  it('外部图片写成链接，不自动加载', () => {
    render(<MarkdownContent content="![示意图](https://img.example.test/a.png)" />);
    expect(screen.queryByRole('img')).toBeNull();
    expect(screen.getByRole('link', { name: '示意图' }).getAttribute('href')).toBe('https://img.example.test/a.png');
  });

  it('代码块里的标签原样显示，不认识的标签不丢掉', () => {
    const { container } = render(<MarkdownContent content={'```html\n<script>run()</script>\n```\n\n<thinking>想一想</thinking>'} />);
    expect(screen.getByText('<script>run()</script>')).toBeTruthy();
    expect(container.textContent).toContain('<thinking>想一想');
    expect(container.querySelector('script')).toBeNull();
  });
});
