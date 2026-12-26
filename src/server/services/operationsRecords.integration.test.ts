import Fastify, { type FastifyInstance } from 'fastify';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { eq } from 'drizzle-orm';
import { beforeAll, beforeEach, afterAll, describe, expect, it } from 'vitest';
let database: typeof import('../db/index.js');
let records: typeof import('./operationsRecordService.js');
let app:FastifyInstance;
const originalDataDir=process.env.DATA_DIR;
beforeAll(async()=>{
  process.env.DATA_DIR=mkdtempSync(join(tmpdir(),'metapi-operations-records-'));await import('../db/migrate.js');database=await import('../db/index.js');records=await import('./operationsRecordService.js');app=Fastify();await app.register((await import('../routes/api/siteAnnouncements.js')).siteAnnouncementsRoutes);
});
beforeEach(async()=>{const {db,schema}=database;await db.delete(schema.events).run();await db.delete(schema.accounts).run();await db.delete(schema.sites).run();});
afterAll(async()=>{await app.close();if(originalDataDir===undefined){delete process.env.DATA_DIR;return;}process.env.DATA_DIR=originalDataDir;});

describe('operation record queries',()=>{
  it('filters historical check-ins by frozen identity and retries only the latest eligible failure',async()=>{
    const {db,schema}=database;await db.insert(schema.sites).values([{id:1,name:'old site',url:'https://old.example',platform:'new-api'},{id:2,name:'new site',url:'https://new.example',platform:'new-api'}]).run();
    await db.insert(schema.accounts).values([{id:1,siteId:2,accessToken:'new-secret',identityRevision:2},{id:2,siteId:1,accessToken:'second-secret'},{id:3,siteId:1,accessToken:'third-secret'}]).run();
    const snapshot=(accountId:number)=>JSON.stringify({version:1,accountId,accountName:`original-${accountId}`,siteId:1,siteName:'old site',platform:'new-api',accountIdentityRevision:1,credentialType:'session'});
    await db.insert(schema.checkinLogs).values([{accountId:1,status:'failed',identitySnapshot:snapshot(1),createdAt:'2026-12-01 08:00:00'},{accountId:2,status:'failed',identitySnapshot:snapshot(2),createdAt:'2026-12-01 08:00:00'},{accountId:2,status:'success',identitySnapshot:snapshot(2),createdAt:'2026-12-01 09:00:00'},{accountId:3,status:'failed',identitySnapshot:snapshot(3),createdAt:'2026-12-01 09:00:00'},{accountId:1,status:'failed',identitySnapshot:null,createdAt:'2026-12-01 07:00:00'}]).run();
    const result=await records.queryCheckinLogs(records.operationsQuerySchema.parse({siteId:1,limit:2,status:'failed'}));expect(result.total).toBe(3);expect(result.items).toHaveLength(2);expect(result.retryAccountIds).toEqual([3]);expect(result.summary.failed).toBe(3);
    const all=await records.queryCheckinLogs(records.operationsQuerySchema.parse({}));expect(all.items.find((row)=>row.siteId===null)).toMatchObject({accountName:null,siteName:null,canRetry:false});expect(JSON.stringify(all)).not.toContain('new-secret');expect(all.items.find((row)=>row.accountId===1&&row.siteId===1)).toMatchObject({siteName:'old site',canRetry:false});
  });
  it('uses the same event predicate for totals and pages and marks only the supplied IDs',async()=>{
    const {db,schema}=database;await db.insert(schema.events).values(Array.from({length:61},(_,index)=>({id:index+1,type:'status',title:index%2?'needle':'other',message:'message',level:index%3?'warning':'info',read:false}))).run();
    const result=await records.queryEvents(records.operationsQuerySchema.parse({q:'needle',level:'warning',limit:5,offset:5}));expect(result.total).toBe(20);expect(result.items).toHaveLength(5);expect(result.globalUnread).toBe(61);
    const ids=result.items.map((row:{id:number})=>row.id);const updated=await records.markRecordsRead('events',[...ids,9999]);expect(updated.success).toBe(false);expect(updated.successIds).toEqual(ids);expect(updated.failedItems).toEqual([{id:9999,message:'记录不存在'}]);
    const after=await records.queryEvents(records.operationsQuerySchema.parse({q:'needle',level:'warning',read:'false'}));expect(after.total).toBe(15);expect(after.globalUnread).toBe(56);
  });
  it('paginates searched announcements and preserves the explicit current-page read scope',async()=>{
    const {db,schema}=database;await db.insert(schema.sites).values({id:1,name:'site',url:'https://site.example',platform:'new-api'}).run();await db.insert(schema.siteAnnouncements).values(Array.from({length:37},(_,index)=>({id:index+1,siteId:1,platform:'new-api',sourceKey:String(index),title:'notice',content:index%2?'needle':'other',level:'info'}))).run();
    const response=await app.inject({method:'GET',url:'/api/site-announcements?view=query&q=needle&limit=5&offset=5&read=false'});expect(response.statusCode).toBe(200);const result=response.json<{total:number;globalUnread:number;items:Array<{id:number}>}>();expect(result.total).toBe(18);expect(result.items).toHaveLength(5);
    const marked=await app.inject({method:'POST',url:'/api/site-announcements/read-batch',payload:{ids:result.items.map((row)=>row.id)}});expect(marked.json().successIds).toHaveLength(5);const unread=await db.select().from(schema.siteAnnouncements).where(eq(schema.siteAnnouncements.id,1)).get();expect(unread.readAt).toBeNull();
  });
  it('签到事件的新旧标题用哪种写法都能搜到',async()=>{
    const {db,schema}=database;const titles=['checkin success','签到成功','checkin summary','签到汇总','余额已刷新'];
    await db.insert(schema.events).values(titles.map((title,index)=>({id:index+1,type:'status',title,message:'message',level:'info',read:false}))).run();
    const found=async(q:string)=>(await records.queryEvents(records.operationsQuerySchema.parse({q}))).items.map((row:{title:string})=>row.title).sort();
    expect(await found('checkin')).toEqual(titles.slice(0,4).sort());
    expect(await found('签到成功')).toEqual(['checkin success','签到成功'].sort());
    expect(await found('余额')).toEqual(['余额已刷新']);
  });
  it('自动起的公告标题用中英文都能搜到，站点自己写的标题只按原文搜索',async()=>{
    const {db,schema}=database;await db.insert(schema.sites).values({id:1,name:'site',url:'https://site.example',platform:'sub2api'}).run();
    const rows:Array<[string,string]>=[['notice:a','站点公告'],['notice:b','Site notice'],['announcement:11','公告 11'],['announcement:12','Announcement 12'],['announcement:13','维护公告 13']];
    await db.insert(schema.siteAnnouncements).values(rows.map(([sourceKey,title],index)=>({id:index+1,siteId:1,platform:'sub2api',sourceKey,title,content:'body',level:'info'}))).run();
    const found=async(q:string)=>(await records.queryAnnouncements(records.operationsQuerySchema.parse({q}))).items.map((row:{id:number})=>row.id).sort();
    expect(await found('Site notice')).toEqual([1,2]);
    expect(await found('站点公告')).toEqual([1,2]);
    expect(await found('announcement 11')).toEqual([3]);
    expect(await found('announcement')).toEqual([3,4]);
    expect(await found('公告 12')).toEqual([4]);
    expect(await found('维护')).toEqual([5]);
  });
});
