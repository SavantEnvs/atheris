# syntax=docker/dockerfile:1.7
# Commit image for atheris: org base + python build deps; build.sh compiles the checked-out atheris.
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG MAYHEM_JOBS=

# Build dependencies of atheris (setup.py needs pybind11 + setuptools, clang + libFuzzer from the base),
# installed into the image's site-packages so build.sh re-runs offline.
USER root
RUN [ -z "$SOURCE_DATE_EPOCH" ] || repro-sources-list.sh; \
    apt-get update && apt-get install -yq --no-install-recommends python3-dev \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir --break-system-packages pybind11==3.0.1 setuptools==80.9.0

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN bash mayhem/build.sh

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh — repo ships no functional tests"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
