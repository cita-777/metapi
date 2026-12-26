### 修复

- 启用数据库 SSL 后，MySQL 和 PostgreSQL 连接会校验服务器证书和主机名。使用私有 CA 的部署可通过 `DB_SSL_CA_PATH` 指定 PEM 证书文件，升级前请确认连接地址和证书匹配。
