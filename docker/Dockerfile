FROM node:26-bookworm-slim AS builder

WORKDIR /app

ARG TARGETARCH

RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ ca-certificates curl \
  && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) digest=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 ;; \
      arm64) digest=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334 ;; \
      *) exit 1 ;; \
    esac; \
    curl --fail --silent --show-error --location --retry 3 \
      "https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-${TARGETARCH}" \
      --output /tmp/cosign; \
    echo "$digest  /tmp/cosign" | sha256sum --check -; \
    chmod 0755 /tmp/cosign

ENV PYTHON=/usr/bin/python3

COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
RUN npm rebuild esbuild sharp --no-audit --no-fund

COPY . .
RUN npm run build:web && npm run build:server

# 与服务器安装包共用入口和运行依赖。构建环境使用严格 umask 时，也要保证应用用户可读。
RUN node scripts/release/build-server-bundle.mjs --bootstrap --arch "$TARGETARCH" --out-dir /tmp/metapi \
  && chmod -R u=rwX,go=rX /tmp/metapi/bootstrap

FROM node:26-bookworm-slim

WORKDIR /app

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates \
  && rm -rf /var/lib/apt/lists/*

ENV NODE_ENV=production
ENV DATA_DIR=/app/data
ENV UPDATE_CENTER_RUNTIME_DIR=/app/runtime
ENV METAPI_BOOTSTRAP_DIR=/app/bootstrap

COPY --from=builder /tmp/cosign /usr/local/bin/cosign
COPY --from=builder /tmp/metapi/bootstrap ./bootstrap
COPY --from=builder /tmp/metapi/bootstrap/scripts/runtime/ ./
COPY --chmod=0644 docker/volume-access.mjs ./

RUN install -d -o 1000 -g 1000 /app/data /app/runtime \
  && command -v setpriv \
  && mv /usr/local/bin/docker-entrypoint.sh /usr/local/bin/node-entrypoint.sh

# Keep the entrypoint name inherited by containers created from 1.3.x.
COPY --chmod=755 docker/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# 三个镜像工作流在推送前都会走到这里。检查代码仅在这个构建步骤挂载。
RUN --network=none --mount=type=bind,source=docker/verify-bootstrap.cjs,target=/tmp/verify-bootstrap.cjs \
  cd /app/bootstrap && /usr/local/bin/docker-entrypoint.sh node --input-type=commonjs < /tmp/verify-bootstrap.cjs

VOLUME ["/app/data", "/app/runtime"]

EXPOSE 4000

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["node", "/app/docker-runner.mjs"]
