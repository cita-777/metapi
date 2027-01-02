import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export function getMacAppPath(context) {
  return `${context.appOutDir}/${context.packager.appInfo.productFilename}.app`;
}

export async function macSignatureKind(appPath) {
  try {
    const { stderr } = await execFileAsync('codesign', ['--display', '--verbose=4', appPath], {
      env: { ...process.env, LC_ALL: 'C' },
    });
    if (/^Signature=adhoc$/m.test(stderr)) return 'adhoc';
    if (/^Authority=/m.test(stderr)) return 'certificate';
    throw new Error('Unrecognized macOS app signature.');
  } catch (error) {
    if (error.code === 1 && error.stderr?.includes('code object is not signed at all')) return 'unsigned';
    throw error;
  }
}

export function verifyMacSignature(appPath) {
  return execFileAsync('codesign', ['--verify', '--deep', '--strict', appPath]);
}

export async function ensureAdHocSignature(appPath) {
  // 链接器能给单个可执行文件加临时签名，只有校验整个 .app 才知道资源是否也已签入。
  try {
    await verifyMacSignature(appPath);
    return;
  } catch (error) {
    if (error.code !== 1 || await macSignatureKind(appPath) === 'certificate') throw error;
  }

  console.log('[metapi-desktop] Applying ad-hoc signature to the macOS app bundle.');
  await execFileAsync('codesign', ['--force', '--deep', '--sign', '-', appPath]);
  await verifyMacSignature(appPath);
}
