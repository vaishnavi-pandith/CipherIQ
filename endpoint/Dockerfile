FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LD_LIBRARY_PATH=/usr/local/lib

WORKDIR /app

RUN apt-get update && apt-get install -y -o Acquire::Retries=5 --no-install-recommends \
    build-essential \
    cmake \
    git \
    libssl-dev \
    ninja-build \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Build pinned liboqs 0.12.0 C shared library for lab-only PQC primitives
RUN git clone --depth 1 --branch 0.12.0 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs \
    && cmake -S /tmp/liboqs -B /tmp/liboqs/build -GNinja -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON \
    && cmake --build /tmp/liboqs/build \
    && cmake --install /tmp/liboqs/build \
    && ldconfig \
    && rm -rf /tmp/liboqs

RUN pip install --no-cache-dir git+https://github.com/open-quantum-safe/liboqs-python.git@0.12.0

COPY pyproject.toml ./
RUN pip install --no-cache-dir -e ".[dev]"

COPY . .

RUN python selftest.py

EXPOSE 8101 8102 1025 1026

CMD ["sh", "-c", "uvicorn bridge.api:app --host 0.0.0.0 --port ${ENDPOINT_BRIDGE_PORT:-8101}"]
