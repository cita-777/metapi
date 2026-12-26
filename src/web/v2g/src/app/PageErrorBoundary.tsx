import { Component, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/primitives';
import { EmptyMessage } from '@/components/shared/ManagementUi';
import { ErrorText } from '@/components/shared/ErrorText';

// 动态 import 失败时，各浏览器给出的英文提示不同；多见于刚升级过版本、旧页面还开着。
const LOAD_FAILURE =
  /dynamically imported module|importing a module script failed|module script failed|unable to preload css/i;

/** 单个页面出错时保留导航，并说明怎么恢复。resetKey 变化（切换页面）后重新渲染。 */
export class PageErrorBoundary extends Component<
  { resetKey: string; children: ReactNode },
  { error: Error | null; resetKey: string }
> {
  state = { error: null as Error | null, resetKey: this.props.resetKey };

  static getDerivedStateFromError(cause: unknown) {
    return { error: cause instanceof Error ? cause : new Error(String(cause)) };
  }

  static getDerivedStateFromProps(props: { resetKey: string }, state: { resetKey: string }) {
    return props.resetKey === state.resetKey ? null : { error: null, resetKey: props.resetKey };
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    const loadFailed = LOAD_FAILURE.test(error.message);
    return (
      <Card role="alert" material="thick" elevation="flat" className="gap-0 py-0">
        <EmptyMessage
          state="error"
          title={loadFailed ? '页面没有加载成功' : '这个页面出错了'}
          action={
            <>
              {/* React.lazy 会记住失败的加载，只能刷新整个页面重新获取。 */}
              <Button
                onClick={() =>
                  loadFailed ? window.location.reload() : this.setState({ error: null })
                }
              >
                {loadFailed ? '刷新页面' : '重试'}
              </Button>
              <Button asChild variant="secondary">
                <Link to="/">返回仪表盘</Link>
              </Button>
            </>
          }
        >
          {loadFailed ? (
            '网络中断，或服务刚升级过版本。刷新后会重新加载。'
          ) : (
            <>
              可以重试，或先去其他页面。错误信息：
              <ErrorText error={error} expandable />
            </>
          )}
        </EmptyMessage>
      </Card>
    );
  }
}
