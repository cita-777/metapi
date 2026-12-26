import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import { formatUtcSqlDateTime } from "./localTimeService.js";

type DbModule = typeof import("../db/index.js");
type ProjectorModule = typeof import("./usageAggregationService.js");

describe("usageAggregationService", () => {
  let db: DbModule["db"];
  let schema: DbModule["schema"];
  let runUsageAggregationProjectionPass: ProjectorModule["runUsageAggregationProjectionPass"];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const projectorModule = await import("./usageAggregationService.js");
    runUsageAggregationProjectionPass = projectorModule.runUsageAggregationProjectionPass;
  });

  beforeEach(async () => {
    await db.delete(schema.analyticsProjectionCheckpoints).run();
    await db.delete(schema.modelDayUsage).run();
    await db.delete(schema.siteHourUsage).run();
    await db.delete(schema.siteDayUsage).run();
    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it("projects proxy logs into day/hour/model aggregates and supports recompute requests", async () => {
    const site = await db
      .insert(schema.sites)
      .values({
        name: "agg-site",
        url: "https://agg.example.com",
        platform: "new-api",
        status: "active",
      })
      .returning()
      .get();
    const account = await db
      .insert(schema.accounts)
      .values({
        siteId: site.id,
        username: "agg-user",
        accessToken: "agg-token",
        status: "active",
      })
      .returning()
      .get();

    await db.insert(schema.proxyLogs).values([
      {
        accountId: null,
        status: "success",
        sourceSnapshot: JSON.stringify({ version: 1, kind: "site", siteId: site.id, platform: " AnyRouter " }),
        modelRequested: "gpt-5",
        modelActual: "gpt-5",
        totalTokens: 100,
        estimatedCost: 0.2,
        latencyMs: 120,
        createdAt: formatUtcSqlDateTime(new Date("2026-04-08T02:10:00.000Z")),
      },
      {
        accountId: account.id,
        status: "failed",
        modelRequested: "gpt-5-mini",
        modelActual: "gpt-5-mini",
        totalTokens: 50,
        estimatedCost: 0.1,
        latencyMs: 80,
        createdAt: formatUtcSqlDateTime(new Date("2026-04-08T02:45:00.000Z")),
      },
    ]).run();

    const firstPass = await runUsageAggregationProjectionPass();
    expect(firstPass.processedLogs).toBe(2);

    const dayRows = await db.select().from(schema.siteDayUsage).all();
    expect(dayRows).toHaveLength(1);
    expect(dayRows[0]).toEqual(
      expect.objectContaining({
        siteId: site.id,
        totalCalls: 2,
        successCalls: 1,
        failedCalls: 1,
        totalTokens: 150,
      }),
    );
    expect(dayRows[0].totalSummarySpend).toBeCloseTo(0.3, 6);
    expect(dayRows[0].totalSiteSpend).toBeCloseTo(0.3, 6);

    const hourRows = await db.select().from(schema.siteHourUsage).all();
    expect(hourRows).toHaveLength(1);
    expect(hourRows[0]).toEqual(
      expect.objectContaining({
        siteId: site.id,
        totalCalls: 2,
        successCalls: 1,
        failedCalls: 1,
      }),
    );

    const modelRows = await db.select().from(schema.modelDayUsage).all();
    expect(modelRows).toHaveLength(2);

    await db.insert(schema.proxyLogs).values({
      accountId: account.id,
      status: "success",
      modelRequested: "gpt-5",
      modelActual: "gpt-5",
      totalTokens: 20,
      estimatedCost: 0.04,
      latencyMs: 60,
      createdAt: formatUtcSqlDateTime(new Date("2026-04-08T02:50:00.000Z")),
    }).run();

    const secondPass = await runUsageAggregationProjectionPass();
    expect(secondPass.processedLogs).toBe(1);

    const updatedDayRows = await db.select().from(schema.siteDayUsage).all();
    expect(updatedDayRows[0]).toEqual(
      expect.objectContaining({
        siteId: site.id,
        totalCalls: 3,
        successCalls: 2,
        failedCalls: 1,
        totalTokens: 170,
      }),
    );
    expect(updatedDayRows[0].totalSummarySpend).toBeCloseTo(0.34, 6);
    expect(updatedDayRows[0].totalSiteSpend).toBeCloseTo(0.34, 6);

    await db.update(schema.analyticsProjectionCheckpoints)
      .set({ recomputeFromId: 1, recomputeRequestedAt: new Date().toISOString() })
      .where(eq(schema.analyticsProjectionCheckpoints.projectorKey, "usage-aggregates-v1")).run();
    const recomputePass = await runUsageAggregationProjectionPass();
    expect(recomputePass.recomputed).toBe(true);

    const recomputedDayRows = await db.select().from(schema.siteDayUsage).all();
    expect(recomputedDayRows[0]).toEqual(
      expect.objectContaining({
        siteId: site.id,
        totalCalls: 3,
        successCalls: 2,
        failedCalls: 1,
        totalTokens: 170,
      }),
    );
    expect(recomputedDayRows[0].totalSummarySpend).toBeCloseTo(0.34, 6);
    expect(recomputedDayRows[0].totalSiteSpend).toBeCloseTo(0.34, 6);
  });

  it.each(["siteDayUsage", "siteHourUsage", "modelDayUsage"] as const)(
    "%s 跨投影批次只累加相同冲突键的所有指标",
    async (tableName) => {
      const site = await db.insert(schema.sites).values({
        name: "aggregate", url: "https://aggregate.example", platform: "new-api",
      }).returning().get();
      const account = await db.insert(schema.accounts).values({
        siteId: site.id, username: "test", accessToken: "test-token",
      }).returning().get();
      const first = {
        createdAt: "2026-04-08 02:10:00", accountId: account.id, modelActual: "one",
        status: "success", totalTokens: 125000, estimatedCost: 0, latencyMs: 30,
      };
      await db.insert(schema.proxyLogs).values(first).run();
      await runUsageAggregationProjectionPass();
      const table = schema[tableName];
      const firstRow = await db.select().from(table).get();
      await db.insert(schema.proxyLogs).values([
        { ...first, status: "failed", totalTokens: 8, estimatedCost: 0.5, latencyMs: 70 },
        { ...first, modelActual: "two", createdAt: "2026-04-10 03:10:00" },
      ]).run();
      await runUsageAggregationProjectionPass();

      const rows = await db.select().from(table).all();
      expect(rows).toHaveLength(2);
      const spend = tableName === "modelDayUsage"
        ? { totalSpend: 0.75 }
        : { totalSummarySpend: 0.75, totalSiteSpend: 0.75 };
      expect(rows).toContainEqual({
        ...firstRow, totalCalls: 2, successCalls: 1, failedCalls: 1, totalTokens: 125008,
        totalLatencyMs: 100, latencyCount: 2, ...spend, updatedAt: expect.any(String),
      });
    },
  );

  it("skips projection while another process lease is active and clears lease after success", async () => {
    const site = await db
      .insert(schema.sites)
      .values({
        name: "leased-site",
        url: "https://leased.example.com",
        platform: "new-api",
        status: "active",
      })
      .returning()
      .get();
    const account = await db
      .insert(schema.accounts)
      .values({
        siteId: site.id,
        username: "leased-user",
        accessToken: "leased-token",
        status: "active",
      })
      .returning()
      .get();

    await db.insert(schema.proxyLogs).values({
      accountId: account.id,
      status: "success",
      modelRequested: "gpt-5",
      modelActual: "gpt-5",
      totalTokens: 10,
      estimatedCost: 0.02,
      latencyMs: 50,
      createdAt: formatUtcSqlDateTime(new Date("2026-04-08T03:00:00.000Z")),
    }).run();

    await db.insert(schema.analyticsProjectionCheckpoints).values({
      projectorKey: "usage-aggregates-v1",
      timeZone: "Local",
      lastProxyLogId: 0,
      leaseOwner: "other-process",
      leaseToken: "other-token",
      leaseExpiresAt: new Date(Date.now() + 60_000).toISOString(),
    }).run();

    const blockedPass = await runUsageAggregationProjectionPass();
    expect(blockedPass.processedLogs).toBe(0);
    expect(await db.select().from(schema.siteDayUsage).all()).toHaveLength(0);

    await db
      .update(schema.analyticsProjectionCheckpoints)
      .set({
        leaseExpiresAt: new Date(Date.now() - 60_000).toISOString(),
      })
      .where(eq(schema.analyticsProjectionCheckpoints.projectorKey, "usage-aggregates-v1"))
      .run();

    const successfulPass = await runUsageAggregationProjectionPass();
    expect(successfulPass.processedLogs).toBe(1);

    const checkpoint = await db
      .select()
      .from(schema.analyticsProjectionCheckpoints)
      .where(eq(schema.analyticsProjectionCheckpoints.projectorKey, "usage-aggregates-v1"))
      .get();
    expect(checkpoint?.leaseOwner).toBeNull();
    expect(checkpoint?.leaseToken).toBeNull();
    expect(checkpoint?.leaseExpiresAt).toBeNull();
    expect(checkpoint?.lastError).toBeNull();
  });
});
