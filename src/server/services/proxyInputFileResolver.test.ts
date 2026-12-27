import '../test-fixtures/isolatedDb.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';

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

  it('preserves non-local file ids without resolving them from the local store', async () => {
    const { resolveResponsesBodyInputFiles } = await import('./proxyInputFileResolver.js');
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

  it('resolves object-form responses input payloads with local file ids into inline-only uploads', async () => {
    getProxyFileByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'file-metapi-123',
      filename: 'brief.pdf',
      mimeType: 'application/pdf',
      contentBase64: Buffer.from('%PDF-local').toString('base64'),
    });

    const { resolveResponsesBodyInputFiles } = await import('./proxyInputFileResolver.js');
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

  it('exports generic inline local file resolution for route-level callers', async () => {
    getProxyFileByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'file-metapi-abc',
      filename: 'notes.md',
      mimeType: 'text/markdown',
      contentBase64: Buffer.from('# hello').toString('base64'),
    });

    const { inlineLocalInputFileReferences } = await import('./proxyInputFileResolver.js');
    await expect(inlineLocalInputFileReferences(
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
    const { inlineLocalInputFileReferences } = await import('./proxyInputFileResolver.js');
    await expect(inlineLocalInputFileReferences(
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

    const { inlineLocalInputFileReferences } = await import('./proxyInputFileResolver.js');
    const result = await inlineLocalInputFileReferences(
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

    const { inlineLocalInputFileReferences, ProxyInputFileResolutionError } = await import('./proxyInputFileResolver.js');
    await expect(inlineLocalInputFileReferences(
      {
        input: [{ type: 'message', role: 'user', content: [{ type: 'input_file', file_id: 'file-metapi-missing' }] }],
      },
      { ownerType: 'managed_key', ownerId: '9' },
    )).rejects.toBeInstanceOf(ProxyInputFileResolutionError);
  });

  it('rejects unsupported inline file mime types with a clear 400 error', async () => {
    const { inlineLocalInputFileReferences, ProxyInputFileResolutionError } = await import('./proxyInputFileResolver.js');
    await expect(inlineLocalInputFileReferences(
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
    )).rejects.toBeInstanceOf(ProxyInputFileResolutionError);
  });
});

it('解析同一张图片时分别生成 Chat 对象和 Responses 字符串', async () => {
  const { inlineLocalInputFileReferences } = await import('./proxyInputFileResolver.js');
  const file = { filename: 'pic.png', mime_type: 'image/png', file_data: 'AA==' };
  const url = 'data:image/png;base64,AA==';
  await expect(inlineLocalInputFileReferences(
    [{ type: 'file', file }, { type: 'input_file', ...file }],
    { ownerType: 'managed_key', ownerId: '7' },
  )).resolves.toEqual([
    { type: 'image_url', image_url: { url } }, { type: 'input_image', image_url: url },
  ]);
});
