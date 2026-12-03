FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/digitalbank/backend
COPY functions/package.json functions/package-lock.json ./functions/
RUN cd functions && npm ci --omit=dev --ignore-scripts=false && npm cache clean --force
COPY face-runtime/requirements.txt ./face-runtime/requirements.txt
RUN python3 -m venv .runtime/face-python \
    && .runtime/face-python/bin/pip install --no-cache-dir -r face-runtime/requirements.txt
COPY face-runtime/ ./face-runtime/
RUN .runtime/face-python/bin/python face-runtime/install_models.py \
    && .runtime/face-python/bin/python face-runtime/verify.py --check
COPY functions/*.cjs ./functions/
COPY hosted/*.cjs ./hosted/
ENV NODE_ENV=production NODE_OPTIONS=--max-old-space-size=192 PORT=10000
USER node
EXPOSE 10000
CMD ["node", "hosted/server.cjs"]
