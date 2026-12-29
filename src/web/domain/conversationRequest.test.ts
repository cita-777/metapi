import { describe, expect, it } from 'vitest';
import {
  buildConversationRequest, buildFileUploadRequestEnvelope,
  type ConversationOptions, type ConversationUploadedFile, type PlaygroundProtocol,
} from './conversationRequest.js';

const options: ConversationOptions = {
  model: 'family/example', system: '', protocol: 'openai', stream: false,
};
const file = {
  filename: 'notes.txt', mimeType: 'text/plain', data: 'data:text/plain;base64,aGk=',
};

function withFiles(protocol: PlaygroundProtocol, files: ConversationUploadedFile[]) {
  return buildConversationRequest({ ...options, protocol }, [
    { role: 'user', text: 'read', files },
  ]).jsonBody;
}

describe('模型操练场对话请求', () => {
  it('上传文件使用 multipart，文件名、类型和数据原样发送', () => {
    const input = { name: file.filename, mimeType: file.mimeType, dataUrl: file.data };
    expect(buildFileUploadRequestEnvelope(input)).toEqual({
      method: 'POST', path: '/v1/files', requestKind: 'multipart', stream: false,
      jobMode: false, rawMode: false, multipartFields: { purpose: 'assistants' },
      multipartFiles: [{ field: 'file', ...input }],
    });
  });

  it('Chat 和 Responses 优先使用文件 ID，回退到内联文件时只有 Chat 去掉 data URL 头', () => {
    const files = [{ ...file, fileId: 'file-first' }, file];
    expect(withFiles('openai', files)).toMatchObject({
      messages: [{ role: 'user', content: [
        { type: 'text', text: 'read' },
        { type: 'file', file: { file_id: 'file-first', filename: file.filename, mime_type: file.mimeType } },
        { type: 'file', file: { file_data: 'aGk=', filename: file.filename, mime_type: file.mimeType } },
      ] }],
    });
    const responses = withFiles('responses', files);
    expect(responses).toEqual({
      model: options.model, stream: false,
      input: [{ role: 'user', content: [
        { type: 'input_text', text: 'read' },
        { type: 'input_file', file_id: 'file-first', filename: file.filename },
        { type: 'input_file', file_data: file.data, filename: file.filename },
      ] }],
    });
    expect(JSON.stringify(withFiles('openai', files.slice(0, 1)))).not.toContain('file_data');
  });

  it('Responses 多轮历史区分用户输入和助手输出，单条纯文本保留简写', () => {
    const request = { ...options, protocol: 'responses' as const };
    const user = { role: 'user' as const, text: 'hello' };
    expect(buildConversationRequest(request, [user]).jsonBody).toMatchObject({ input: 'hello' });
    expect(buildConversationRequest(request, [user, { role: 'assistant', text: 'reply' }]).jsonBody)
      .toMatchObject({ input: [
        { role: 'user', content: [{ type: 'input_text', text: 'hello' }] },
        { role: 'assistant', content: [{ type: 'output_text', text: 'reply' }] },
      ] });
  });

  it('Claude 区分图片与文档，Gemini 保留原始文件内容和 MIME 类型', () => {
    const files = [{ ...file, fileId: 'local' }, { data: 'data:image/png;base64,YWJj' }];
    expect(withFiles('claude', files)).toEqual({
      model: options.model, stream: false, max_tokens: 4096,
      messages: [{ role: 'user', content: [
        { type: 'text', text: 'read' },
        { type: 'document', title: file.filename, source: { type: 'base64', media_type: file.mimeType, data: 'aGk=' } },
        { type: 'image', source: { type: 'base64', media_type: 'image/png', data: 'YWJj' } },
      ] }],
    });
    expect(withFiles('gemini', files)).toEqual({
      contents: [{ role: 'user', parts: [
        { text: 'read' },
        { inlineData: { mimeType: file.mimeType, data: 'aGk=' } },
        { inlineData: { mimeType: 'image/png', data: 'YWJj' } },
      ] }],
    });
  });

  it('未填写的采样参数不发送，显式零值、强制通道和流式用量选项保留', () => {
    const request = buildConversationRequest({
      ...options, stream: true, forcedChannelId: 12, temperature: 0, seed: 0, presencePenalty: 0,
    }, [{ role: 'user', text: 'hi' }]);
    expect(request).toEqual({
      method: 'POST', path: '/v1/chat/completions', requestKind: 'json',
      jobMode: false, rawMode: false, stream: true, forcedChannelId: 12,
      jsonBody: {
        model: options.model, messages: [{ role: 'user', content: 'hi' }], stream: true,
        temperature: 0, seed: 0, presence_penalty: 0, stream_options: { include_usage: true },
      },
    });
  });
});
