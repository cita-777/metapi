import { beforeAll } from 'vitest';
import { openTestDb } from './tempDb.js';

// 纯服务测试的静态依赖在收集时就会打开连接；使用内存库，无需迁移或写入磁盘。
process.env.DB_URL = ':memory:';
beforeAll(async () => { await openTestDb(); });
