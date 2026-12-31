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
RUN npm rebuild esbuild sharp better-sqlite3 --no-audit --no-fund

COPY . .
RUN npm run build:web && npm run build:server

# Bundle the server entrypoints while keeping runtime packages (including
# better-sqlite3) external so their native ABI remains target-specific.
RUN node_modules/.bin/esbuild dist/server/index.js \
  --bundle --platform=node --format=esm --target=node26 --packages=external \
  --outfile=dist/server/index.js.tmp \
  && mv dist/server/index.js.tmp dist/server/index.js \
  && node_modules/.bin/esbuild dist/server/db/migrate.js \
  --bundle --platform=node --format=esm --target=node26 --packages=external \
  --outfile=dist/server/db/migrate.js.tmp \
  && mv dist/server/db/migrate.js.tmp dist/server/db/migrate.js

# Keep an immutable bootstrap bundle in the image.  All user-triggered
# versions are written to the persistent runtime volume instead.
# A checkout under umask 077 can leave the bundled code unreadable by uid 1000.
# Normalize only the staged app files, before copying dependencies or mounting volumes.
RUN mkdir -p /tmp/metapi-bootstrap \
  && cp -a dist drizzle package.json /tmp/metapi-bootstrap/ \
  && mkdir -p /tmp/metapi-bootstrap/scripts/runtime \
  && cp scripts/runtime/*.mjs /tmp/metapi-bootstrap/scripts/runtime/ \
  && chmod -R u=rwX,go=rX /tmp/metapi-bootstrap \
  && npm prune --omit=dev --no-audit --no-fund \
  && npm rebuild better-sqlite3 --no-audit --no-fund \
  && rm -rf node_modules/@resvg/resvg-js-linux-*-musl \
  && find node_modules -type f -name 'test_extension.node' -delete \
  && cp -a node_modules /tmp/metapi-bootstrap/node_modules \
  && find /tmp/metapi-bootstrap -type l -delete \
  && case "$TARGETARCH" in amd64|arm64) ;; *) echo "Unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; esac \
  && TARGETARCH="${TARGETARCH}" node scripts/release/release-metadata.mjs /tmp/metapi-bootstrap/release.json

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
COPY --from=builder /tmp/metapi-bootstrap ./bootstrap
COPY --from=builder /tmp/metapi-bootstrap/scripts/runtime/ ./
COPY --chmod=0644 docker/volume-access.mjs ./

RUN install -d -o 1000 -g 1000 /app/data /app/runtime \
  && command -v setpriv \
  && mv /usr/local/bin/docker-entrypoint.sh /usr/local/bin/node-entrypoint.sh

# Keep the entrypoint name inherited by containers created from 1.3.x.
COPY --chmod=755 docker/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

VOLUME ["/app/data", "/app/runtime"]

EXPOSE 4000

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["node", "/app/docker-runner.mjs"]
