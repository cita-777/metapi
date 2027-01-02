// 在 /app/bootstrap 以应用身份运行。构建和本地镜像复验使用同一份脚本，不需要开发依赖。
const fs = require('node:fs');
const assert = require('node:assert/strict');
assert.equal(process.getuid(), 1000);
fs.accessSync('/app/docker-runner.mjs', fs.constants.R_OK);
const release = require('./release.json');
assert.equal(release.version, require('./package.json').version);
assert.equal(release.nodeMajor, Number(process.versions.node.split('.')[0]));
assert.equal(release.arch, process.arch === 'x64' ? 'amd64' : process.arch);
assert.equal(release.platform, process.platform);
assert.equal(release.artifactName, null);
assert.equal(release.artifactSha256, null);
for (const path of [release.entrypoint, release.migrationEntrypoint, 'dist/web/index.html', 'drizzle/meta/_journal.json']) {
  fs.accessSync(path, fs.constants.R_OK);
}
fs.accessSync('/usr/local/bin/cosign', fs.constants.X_OK);
assert.equal(process.env.UPDATE_CENTER_RUNTIME_PERSISTENT, undefined);
for (const path of ['dist/web/mockServiceWorker.js', 'node_modules/vitest', '/app/node_modules']) {
  assert.equal(fs.existsSync(path), false, path);
}
for (const file of fs.readdirSync('.', { recursive: true, withFileTypes: true })) {
  assert.ok(!file.isSymbolicLink(), file.name);
  assert.notEqual(file.name, 'test_extension.node');
  assert.ok(!/^resvg-js-linux-.*-musl$/.test(file.name), file.name);
}
const db = require('better-sqlite3')(':memory:');
assert.equal(db.prepare('select 1').pluck().get(), 1);
db.close();
