FROM node:22-slim
WORKDIR /app
# poppler lets the server turn PDF plan pages into images (if this step fails, image plans still work)
RUN (apt-get update && apt-get install -y --no-install-recommends poppler-utils && rm -rf /var/lib/apt/lists/*) || echo "poppler not installed"
# Python + packages for the landscape takeoff engine (if this step fails, the rest of the app still works and the Takeoff tab says it isn't installed)
RUN (apt-get update && apt-get install -y --no-install-recommends python3 python3-venv && rm -rf /var/lib/apt/lists/* \
  && python3 -m venv /opt/venv \
  && /opt/venv/bin/pip install --no-cache-dir pikepdf pdfplumber numpy opencv-python-headless scipy pillow) || echo "takeoff engine not installed"
ENV PATH="/opt/venv/bin:$PATH"
COPY . .
ENV DATA_DIR=/var/data
EXPOSE 4242
CMD ["node", "gateway.js"]
