import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
const source=(path:string)=>readFileSync(resolve(process.cwd(),path),'utf8');
describe('runtime setting ownership',()=>{
  it('uses one registry for management writes, boot hydration, and imported preferences',()=>{
    expect(source('src/server/services/adminSettingsService.ts')).toContain('saveRuntimeSettings(patch, clientIp)');
    expect(source('src/server/services/adminSettingsService.ts')).not.toContain('applyImportedSettingToRuntime');
    expect(source('src/server/runtimeSettingsHydration.ts')).toContain('hydrateRegisteredRuntimeSettings');
    expect(source('src/server/services/backupService.ts')).toContain('commitImportedRuntimeSettings');
    expect(source('src/server/services/runtimeSettingsService.ts')).toContain('prepareImportedRuntimeSettings');
  });
  it('keeps operations production pages outside legacy pages and demo stores',()=>{
    for(const name of ['Checkin','Events','Announcements','Settings','Notifications','ImportExport']){
      const page=source(`src/web/v2g/src/pages/${name}Page.tsx`);expect(page).not.toMatch(/from ['"][^'"]*(?:state\/(?:store|management|domain|configTransfer)|web\/pages|\.\.\/\.\.\/\.\.\/pages)/);
    }
  });
});
