import '../test-fixtures/isolatedDb.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ProxyInputFileResolutionError,
  resolveOpenAiBodyInputFiles,
  resolveResponsesBodyInputFiles,
} from './proxyInputFileResolver.js';

const getProxyFileByPublicIdForOwnerMock = vi.fn();

vi.mock('./proxyFileStore.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./proxyFileStore.js')>();
  return {
    ...actual,
    getProxyFileByPublicIdForOwner: (...args: unknown[]) => getProxyFileByPublicIdForOwnerMock(...args),
  };
});

describe('proxyInputFileResolver', () => {
  beforeEach(() => {
    getProxyFileByPublicIdForOwnerMock.mockReset();
  });

  it('Chat 和 Responses 的对象内容都保留外部文件 ID，不查询本地库', async () => {
    const owner = { ownerType: 'managed_key', ownerId: '7' } as const;
    const file_id = 'file_external_123';
    const chat = { messages: [{ role: 'user', content: { type: 'file', file: { file_id } } }] };
    const responses = { input: { role: 'user', content: { type: 'input_file', file_id } } };

    await expect(resolveOpenAiBodyInputFiles(chat, owner)).resolves.toEqual(chat);
    await expect(resolveResponsesBodyInputFiles(responses, owner)).resolves.toEqual(responses);
    expect(getProxyFileByPublicIdForOwnerMock).not.toHaveBeenCalled();
  });

  it('preserves non-local file ids without resolving them from the local store', async () => {
    const body = {
      model: 'gpt-5',
      input: [
        {
          type: 'message',
          role: 'user',
          content: [
            {
              type: 'input_file',
              file_id: 'file_external_123',
            },
          ],
        },
      ],
    };

    await expect(resolveResponsesBodyInputFiles(
      body,
      { ownerType: 'global_proxy_token', ownerId: 'global' },
    )).resolves.toEqual(body);
    expect(getProxyFileByPublicIdForOwnerMock).not.toHaveBeenCalled();
  });

  it('单个本地文件仍按所有者读取，不能绕过缺失文件检查', async () => {
    const owner = { ownerType: 'managed_key', ownerId: '8' } as const;
    const file_id = 'file-metapi-missing';
    getProxyFileByPublicIdForOwnerMock.mockResolvedValue(null);
    const body = { messages: [{ role: 'user', content: { type: 'file', file: { file_id } } }] };
    await expect(resolveOpenAiBodyInputFiles(body, owner)).rejects.toMatchObject({ statusCode: 404 });
    expect(getProxyFileByPublicIdForOwnerMock).toHaveBeenCalledExactlyOnceWith(file_id, owner);
  });

  it('resolves object-form responses input payloads with local file ids into inline-only uploads', async () => {
    getProxyFileByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'file-metapi-123',
      filename: 'brief.pdf',
      mimeType: 'application/pdf',
      contentBase64: Buffer.from('%PDF-local').toString('base64'),
    });

    await expect(resolveResponsesBodyInputFiles(
      {
        model: 'gpt-5',
        input: {
          type: 'message',
          role: 'user',
          content: [
            {
              type: 'input_file',
              file_id: 'file-metapi-123',
            },
          ],
        },
      },
      { ownerType: 'managed_key', ownerId: '9' },
    )).resolves.toEqual({
      model: 'gpt-5',
      input: {
        type: 'message',
        role: 'user',
        content: [
          {
            type: 'input_file',
            filename: 'brief.pdf',
            file_data: `data:application/pdf;base64,${Buffer.from('%PDF-local').toString('base64')}`,
          },
        ],
      },
    });
  });

  it('resolves local documents in Chat messages for their owner', async () => {
    getProxyFileByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'file-metapi-abc',
      filename: 'notes.md',
      mimeType: 'text/markdown',
      contentBase64: Buffer.from('# hello').toString('base64'),
    });

    await expect(resolveOpenAiBodyInputFiles(
      {
        model: 'gpt-5',
        messages: [
          {
            role: 'user',
            content: [
              {
                type: 'file',
                file: {
                  file_id: 'file-metapi-abc',
                },
              },
            ],
          },
        ],
      },
      { ownerType: 'managed_key', ownerId: '7' },
    )).resolves.toEqual({
      model: 'gpt-5',
      messages: [
        {
          role: 'user',
          content: [
            {
              type: 'file',
              file: {
                file_data: Buffer.from('# hello').toString('base64'),
                filename: 'notes.md',
                mime_type: 'text/markdown',
              },
            },
          ],
        },
      ],
    });
  });

  it('falls back from application/octet-stream to filename-based mime inference', async () => {
    await expect(resolveOpenAiBodyInputFiles(
      {
        model: 'gpt-5',
        messages: [
          {
            role: 'user',
            content: [
              {
                type: 'file',
                file: {
                  filename: 'paper.pdf',
                  mime_type: 'application/octet-stream',
                  file_data: Buffer.from('%PDF-octet').toString('base64'),
                },
              },
            ],
          },
        ],
      },
      { ownerType: 'managed_key', ownerId: '7' },
    )).resolves.toEqual({
      model: 'gpt-5',
      messages: [
        {
          role: 'user',
          content: [
            {
              type: 'file',
              file: {
                file_data: Buffer.from('%PDF-octet').toString('base64'),
                filename: 'paper.pdf',
                mime_type: 'application/pdf',
              },
            },
          ],
        },
      ],
    });
  });

  it('replaces local responses input_file ids with inline-only file_data payloads', async () => {
    getProxyFileByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'file-metapi-123',
      filename: 'report.pdf',
      mimeType: 'application/pdf',
      contentBase64: Buffer.from('%PDF-demo').toString('base64'),
    });

    const result = await resolveResponsesBodyInputFiles(
      {
        model: 'gpt-5',
        input: [
          {
            type: 'message',
            role: 'user',
            content: [
              {
                type: 'input_file',
                file_id: 'file-metapi-123',
              },
            ],
          },
        ],
      },
      { ownerType: 'global_proxy_token', ownerId: 'global' },
    );

    expect(result).toEqual({
      model: 'gpt-5',
      input: [
        {
          type: 'message',
          role: 'user',
          content: [
            {
              type: 'input_file',
              filename: 'report.pdf',
              file_data: `data:application/pdf;base64,${Buffer.from('%PDF-demo').toString('base64')}`,
            },
          ],
        },
      ],
    });
  });

  it('throws 404 when a local file id cannot be resolved for the owner', async () => {
    getProxyFileByPublicIdForOwnerMock.mockResolvedValue(null);

    const result = resolveResponsesBodyInputFiles(
      {
        input: [{ type: 'message', role: 'user', content: [{ type: 'input_file', file_id: 'file-metapi-missing' }] }],
      },
      { ownerType: 'managed_key', ownerId: '9' },
    );
    await expect(result).rejects.toBeInstanceOf(ProxyInputFileResolutionError);
    await expect(result).rejects.toMatchObject({ statusCode: 404 });
  });

  it('rejects unsupported inline file mime types with a clear 400 error', async () => {
    const result = resolveResponsesBodyInputFiles(
      {
        input: [
          {
            type: 'message',
            role: 'user',
            content: [
              {
                type: 'input_file',
                filename: 'archive.exe',
                file_data: Buffer.from('MZ').toString('base64'),
              },
            ],
          },
        ],
      },
      { ownerType: 'global_proxy_token', ownerId: 'global' },
    );
    await expect(result).rejects.toBeInstanceOf(ProxyInputFileResolutionError);
    await expect(result).rejects.toMatchObject({ statusCode: 400 });
  });
});

it('解析同一张图片时分别生成 Chat 对象和 Responses 字符串', async () => {
  const file = { filename: 'pic.png', mime_type: 'image/png', file_data: 'AA==' };
  const url = 'data:image/png;base64,AA==';
  const owner = { ownerType: 'managed_key', ownerId: '7' } as const;
  await expect(resolveOpenAiBodyInputFiles({
    messages: [{ content: [{ type: 'file', file }] }],
  }, owner)).resolves.toEqual({
    messages: [{ content: [{ type: 'image_url', image_url: { url } }] }],
  });
  await expect(resolveResponsesBodyInputFiles({
    input: [{ type: 'input_file', ...file }],
  }, owner)).resolves.toEqual({
    input: [{ type: 'input_image', image_url: url }],
  });
});
