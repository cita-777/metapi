# 跨领域的坑

名字相近、含义不同的共享工具最容易用错。

- **服务端数值。** `asFiniteNumber` 只接受数字类型，`parseFiniteNumber` 还接受完整的数字字符串，`parseFloatPrefix` 允许数字后面跟着别的字符。用错会把无效输入当成有效值。
- **网页数值。** 表单里的字符串用 `parseNumberInput`，已经是数字的指标用 `toFiniteNumber`。把字符串交给后者只会得到兜底值。
- **请求头。** 单值、多值和响应头有各自的读取函数，在 [headers.ts](../../../src/server/shared/headers.ts)。同名头可能以不同大小写重复出现。
- **站点列表有两种视图。** 完整列表供模型、日志和路由使用，管理视图供站点页使用，后者会裁剪字段。新增字段时，[共享类型](../../../src/shared/managementResources.ts)、服务端投影和两套管理端要一起改，漏掉投影时页面只会拿到空值。
- **去掉 URL 末尾斜杠。** 用 `stripTrailingSlashes`，不用 `/\/+$/`，后者遇到大量斜杠会退化成平方复杂度。它会把根路径也去掉，需要 `/` 的地方由调用方补回。
