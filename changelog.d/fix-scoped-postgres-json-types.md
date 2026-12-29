### 修复

- PostgreSQL 连接的 JSON 字段解析限制在 Metapi 自己的连接配置内，不再修改同一进程中其他 PostgreSQL 客户端的默认解析行为。
