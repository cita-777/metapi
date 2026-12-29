import { useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { ArrowUp, Paperclip, SlidersHorizontal, Square, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/primitives';
import { ErrorText } from '@/components/shared/ErrorText';
import { FilePicker } from '@/components/shared/FilePicker';
import { PiPerch } from '@/components/shared/PiPerch';
import type { PiState } from '@/components/shared/PiMascot';
import { cn } from '@/lib/utils';
import type { ConversationUploadedFile } from '../../../../domain/conversationRequest';
import {
  buildConversationFileAccept,
  isConversationUploadedFileSupported,
  resolveConversationFileCapability,
} from '../../../../domain/conversationFileCapabilities';
import { readPlaygroundFile } from './readFile';
import { isSendKey } from './sendKey';
import type { ConversationOptions } from './useConversation';

/** 对话的输入框。会话还没开始时 π 坐在正中间，开始后缩到右上角。 */
export function Composer({
  value,
  onChange,
  files,
  onFilesChange,
  onSend,
  onStop,
  running,
  ready,
  started,
  piState,
  protocol,
  optionsOpen,
  optionsChanged,
  onToggleOptions,
  modelPicker,
}: {
  value: string;
  onChange: (value: string) => void;
  files: readonly ConversationUploadedFile[];
  onFilesChange: (files: ConversationUploadedFile[]) => void;
  onSend: () => void;
  onStop: () => void;
  running: boolean;
  /** 已经选好模型。 */
  ready: boolean;
  started: boolean;
  piState: PiState;
  protocol: ConversationOptions['protocol'];
  optionsOpen: boolean;
  /** 参数改过，不再是默认值。 */
  optionsChanged: boolean;
  onToggleOptions: () => void;
  modelPicker: ReactNode;
}) {
  const [fileError, setFileError] = useState('');
  const [rejectedFiles, setRejectedFiles] = useState('');
  /** 正在读取的批次。读完之前不能发送，否则附件会漏掉。 */
  const [reading, setReading] = useState(0);
  const latestFiles = useRef(files);
  latestFiles.current = files;
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const capability = resolveConversationFileCapability(protocol);
  const canSend = ready && reading === 0 && (value.trim() !== '' || files.length > 0);

  const addFiles = async (picked: File[]) => {
    if (picked.length === 0) return;
    setFileError('');
    setRejectedFiles('');
    setReading((count) => count + 1);
    try {
      const read = (await Promise.all(picked.map(readPlaygroundFile))).map((file) => ({
        filename: file.name,
        mimeType: file.mimeType,
        data: file.dataUrl,
      }));
      if (!mounted.current) return;
      const accepted = read.filter((file) => isConversationUploadedFileSupported(capability, file));
      const rejected = read.filter((file) => !accepted.includes(file));
      if (rejected.length > 0)
        setRejectedFiles(rejected.map((file) => file.filename).join('、'));
      onFilesChange([...latestFiles.current, ...accepted]);
    } catch (error) {
      if (mounted.current) setFileError(error instanceof Error ? error.message : '读取附件失败');
    } finally {
      if (mounted.current) setReading((count) => count - 1);
    }
  };

  const onKeyDown = (event: KeyboardEvent) => {
    if (!isSendKey(event)) return;
    event.preventDefault();
    if (canSend && !running) onSend();
  };

  return (
    <div className="relative">
      <PiPerch
        state={piState}
        className={cn(
          '-translate-x-1/2 transition-[left,scale] duration-700 ease-[cubic-bezier(0.16,1,0.3,1)] motion-reduce:transition-none',
          started ? 'left-[calc(100%-3.25rem)] scale-42' : 'left-1/2',
        )}
      />
      <form
        className="cb-ocean cb-ink cb-lifted relative rounded-[28px]! p-2.5"
        onSubmit={(event) => {
          event.preventDefault();
          if (canSend && !running) onSend();
        }}
      >
        {files.length > 0 && (
          <ul className="flex flex-wrap gap-1.5 px-1.5 pt-1.5">
            {files.map((file, index) => (
              <li
                key={index}
                className="cb-well inline-flex h-8 max-w-full min-w-0 items-center gap-0.5 rounded-full pl-3.5 text-xs font-medium"
              >
                <span translate="no" className="truncate">
                  {file.filename}
                </span>
                <Button
                  size="icon-xs"
                  variant="ghost"
                  aria-label={`移除 ${file.filename ?? '附件'}`}
                  onClick={() => onFilesChange(files.filter((_, at) => at !== index))}
                >
                  <X />
                </Button>
              </li>
            ))}
          </ul>
        )}
        <Textarea
          aria-label="输入消息"
          rows={1}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          onKeyDown={onKeyDown}
          onPaste={(event) => {
            const pasted = Array.from(event.clipboardData.files);
            if (pasted.length === 0) return;
            event.preventDefault();
            void addFiles(pasted);
          }}
          placeholder="给模型发消息"
          className="max-h-[40svh] min-h-0 resize-none border-0 bg-transparent px-3 pt-2.5 pb-3 text-base! hover:bg-transparent focus-visible:border-0 focus-visible:bg-transparent focus-visible:ring-0"
        />
        {(fileError || rejectedFiles) && (
          <p role="alert" className="px-3 pb-2 text-xs break-words text-[var(--cb-down)]">
            {fileError ? <ErrorText error={fileError} /> : <>当前协议不支持附件：<span translate="no" className="ml-0.5">{rejectedFiles}</span></>}
          </p>
        )}
        <div className="flex min-w-0 items-center gap-0.5">
          <FilePicker
            label="添加附件"
            icon={<Paperclip />}
            multiple
            accept={buildConversationFileAccept(capability)}
            disabled={running}
            onChange={(event) => {
              const picked = Array.from(event.target.files ?? []);
              // 清空后再次选择同一个文件也会触发。
              event.target.value = '';
              void addFiles(picked);
            }}
          />
          <Button
            size="sm"
            variant="ghost"
            aria-expanded={optionsOpen}
            aria-label={optionsChanged ? '参数，已修改' : '参数'}
            onClick={onToggleOptions}
            className="px-2.5"
          >
            <SlidersHorizontal className="size-4" />
            <span className="max-sm:hidden">参数</span>
            {optionsChanged && <span data-state="warn" className="cb-lamp size-1.5 rounded-full" />}
          </Button>
          <span className="min-w-2 flex-1" />
          {modelPicker}
          {running ? (
            <Button
              size="icon"
              aria-label="停止生成"
              title="停止生成"
              className="ml-1.5"
              onClick={onStop}
            >
              <Square className="size-3.5 fill-current" />
            </Button>
          ) : (
            <Button
              size="icon"
              type="submit"
              aria-label="发送"
              title="发送"
              className="ml-1.5"
              disabled={!canSend}
            >
              <ArrowUp className="size-4.5" strokeWidth={2.5} />
            </Button>
          )}
        </div>
      </form>
    </div>
  );
}
