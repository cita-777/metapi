import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { resetSnapshots } from '../../test-fixtures/resetSnapshots.js';
import type { FastifyInstance } from "fastify";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { siteStatsSchema } from "../../../shared/adminOverviewContract.js";
import { formatLocalDate, formatUtcSqlDateTime } from "../../services/localTimeService.js";
import { clearSnapshotCache } from "../../services/snapshotCacheService.js";

type DbModule = typeof import("../../db/index.js");

describe("stats snapshot v2 routes", () => {
  let app: FastifyInstance;
  let db: DbModule["db"];
  let schema: DbModule["schema"];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import("../../trpc/index.js");
    const adminHttpRoutesModule = await import("./adminHttp.js");

    app = await createRouteApp(routesModule.registerAdminRpc, adminHttpRoutesModule.adminHttpRoutes);
  });

  beforeEach(async () => {
    await resetSnapshots();
    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.checkinLogs).run();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it("returns dashboard and site snapshot payloads for progressive loading", async () => {
    const recentLogCreatedAt = formatUtcSqlDateTime(new Date());
    const site = await db
      .insert(schema.sites)
      .values({
        name: "stats-site",
        url: "https://stats-site.example.com",
        platform: "new-api",
      })
      .returning()
      .get();
    const account = await db
      .insert(schema.accounts)
      .values({
        siteId: site.id,
        username: "stats-user",
        accessToken: "stats-token",
        balance: 42,
        status: "active",
      })
      .returning()
      .get();

    await db
      .insert(schema.proxyLogs)
      .values([
        {
          accountId: account.id,
          status: "success",
          modelRequested: "gpt-4o",
          modelActual: "gpt-4o",
          totalTokens: 120,
          estimatedCost: 0.5,
          latencyMs: 320,
          createdAt: recentLogCreatedAt,
        },
        {
          accountId: account.id,
          status: "failed",
          modelRequested: "gpt-4o-mini",
          modelActual: "gpt-4o-mini",
          totalTokens: 60,
          estimatedCost: 0.25,
          latencyMs: 220,
          createdAt: recentLogCreatedAt,
        },
        {
          accountId: account.id,
          status: "success",
          modelRequested: "gpt-4.1-mini",
          modelActual: "gpt-4.1-mini",
          totalTokens: 40,
          estimatedCost: 0.1,
          latencyMs: 180,
          createdAt: formatUtcSqlDateTime(
            new Date(Date.now() - (24 * 60 + 30) * 60_000),
          ),
        },
      ])
      .run();

    const summaryResponse = await app.inject({
      method: "GET",
      url: "/api/trpc/dashboard.summary",
    });
    expect(summaryResponse.statusCode).toBe(200);
    const summary = summaryResponse.json().result.data as {
      generatedAt: string;
      totalBalance: number;
      proxy24h: { total: number };
    };
    expect(Date.parse(summary.generatedAt)).not.toBeNaN();
    expect(summary.totalBalance).toBe(42);
    expect(summary.proxy24h.total).toBe(2);

    const insightsResponse = await app.inject({
      method: "GET",
      url: "/api/trpc/dashboard.history",
    });
    expect(insightsResponse.statusCode).toBe(200);
    const insights = insightsResponse.json().result.data as {
      siteAvailability: Array<{ siteId: number }>;
      modelAnalysis: { callRanking: Array<{ calls: number }> };
    };
    expect(insights.siteAvailability).toEqual([
      expect.objectContaining({ siteId: site.id }),
    ]);
    expect(insights.modelAnalysis.callRanking.reduce((sum, row) => sum + row.calls, 0)).toBe(3);

    const siteDistributionResponse = await app.inject({
      method: "GET",
      url: "/api/trpc/dashboard.sites?input=%7B%22days%22%3A7%7D",
    });
    expect(siteDistributionResponse.statusCode).toBe(200);
    const siteDistribution = siteDistributionResponse.json().result.data as {
      distribution: Array<{ siteId: number; totalSpend: number }>;
    };
    expect(siteDistribution.distribution).toEqual([
      expect.objectContaining({ siteId: site.id, totalSpend: 0.85 }),
    ]);

    expect(siteDistributionResponse.json().result.data.trend.length).toBeGreaterThan(0);

    const sitesResponse = await app.inject({
      method: "GET",
      url: "/api/sites",
    });
    expect(sitesResponse.statusCode).toBe(200);
    const sites = sitesResponse.json() as Array<{ id: number; name: string }>;
    expect(sites).toEqual([
      expect.objectContaining({ id: site.id, name: "stats-site" }),
    ]);
  });

  it("站点名与对象属性同名时，快照、接口和客户端仍保留每天的费用与调用", async () => {
    const { getSiteStatsSnapshot } = await import("../../services/siteStatsSnapshotService.js");
    const sites = [
      ["constructor", 1], ["toString", 2], ["__proto__", 3],
      ["普通站点", 0.1], ["普通站点", 0.2], ["sk-abcdef", 0.3], ["sk-ghijkl", 0.000001],
    ] as const;
    await db.insert(schema.sites).values(sites.map(([name], i) => ({
      id: i + 1, name, url: `https://site-${i}.invalid`, platform: "new-api",
    }))).run();
    await db.insert(schema.accounts).values(sites.map((_, i) => ({
      id: i + 1, siteId: i + 1, accessToken: "fixture",
    }))).run();
    const today = new Date();
    const yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1, 12);
    const log = { status: "success", modelRequested: "demo", createdAt: formatUtcSqlDateTime(today) };
    await db.insert(schema.proxyLogs).values([
      ...sites.map(([, estimatedCost], i) => ({ ...log, accountId: i + 1, estimatedCost })),
      { ...log, accountId: 3, estimatedCost: 0.5, createdAt: formatUtcSqlDateTime(yesterday) },
    ]).run();

    const { payload } = await getSiteStatsSnapshot({ days: 7 });
    const original = structuredClone(payload.trend);
    const read = async () => {
      const response = await app.inject({
        method: "GET", url: "/api/trpc/dashboard.sites", query: { input: JSON.stringify({ days: 7 }) },
      });
      expect(response.statusCode, response.body).toBe(200);
      expect(response.body).not.toMatch(/sk-abcdef|sk-ghijkl/);
      return siteStatsSchema.parse(response.json().result.data);
    };
    const { distribution, trend } = await read();
    expect(distribution).toHaveLength(sites.length);
    expect(distribution.reduce((sum, site) => sum + site.totalSpend, 0)).toBeCloseTo(7.100001, 6);
    const expected: typeof trend = [
      { date: formatLocalDate(yesterday), sites: { ["__proto__"]: { spend: 0.5, calls: 1 } } },
      { date: formatLocalDate(today), sites: {
        constructor: { spend: 1, calls: 1 }, toString: { spend: 2, calls: 1 }, ["__proto__"]: { spend: 3, calls: 1 },
        "普通站点": { spend: 0.3, calls: 2 }, "[redacted]": { spend: 0.300001, calls: 2 },
      } },
    ];
    expect(trend).toEqual(expected);
    expect(trend[0].sites["constructor"]).toBeUndefined();
    expect(payload.trend).toEqual(original);
    clearSnapshotCache();
    expect((await read()).trend).toEqual(trend);
  });
});
