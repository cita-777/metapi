import { describe, expect, it, vi } from 'vitest';
import { create } from 'react-test-renderer';
import { collectText } from './test-utils/renderer.js';
import { Login } from './App.js';

describe('Login surface', () => {
  it('renders a poster-style hero with a floating admin login panel', () => {
    const root = create(
      <Login onLogin={vi.fn()} t={(text) => text} />,
    );

    try {
      const pageText = collectText(root.root);
      const lightBrandPanel = root.root.find((node) => (
        node.type === 'section'
        && typeof node.props.className === 'string'
        && node.props.className.includes('login-brand-panel-light')
      ));
      const authStage = root.root.find((node) => (
        node.type === 'section'
        && typeof node.props.className === 'string'
        && node.props.className.includes('login-auth-stage')
      ));
      const brandMarkCanvas = root.root.find((node) => (
        node.type === 'div'
        && typeof node.props.className === 'string'
        && node.props.className.includes('brand-mark-canvas')
      ));

      expect(pageText).toContain('Metapi');
      expect(pageText).toContain('中转站的中转站');
      expect(pageText).toContain('兼容 New API / One API / OneHub / DoneHub / Veloera / AnyRouter / Sub2API');
      expect(pageText).toContain('统一代理网关');
      expect(pageText).toContain('智能路由引擎');
      expect(pageText).toContain('自动模型发现');
      expect(pageText).toContain('部署文档');
      expect(lightBrandPanel).toBeTruthy();
      expect(authStage).toBeTruthy();
      expect(brandMarkCanvas).toBeTruthy();

      const docsLink = root.root.find((node) => (
        node.type === 'a'
        && node.props.href === 'https://metapi.cita777.me'
      ));
      const tokenInput = root.root.find((node) => (
        node.type === 'input'
        && node.props.placeholder === '管理员令牌'
      ));
      const githubLink = root.root.find((node) => (
        node.type === 'a'
        && node.props.href === 'https://github.com/cita-777'
      ));

      expect(docsLink.props.target).toBe('_blank');
      expect(githubLink.props['aria-label']).toBe('GitHub');
      expect(githubLink.props.target).toBe('_blank');
      expect(tokenInput.props.type).toBe('password');
    } finally {
      root?.unmount();
    }
  });
});
