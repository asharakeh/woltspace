FROM python:3.11.14-slim-bookworm@sha256:65a93d69fa75478d554f4ad27c85c1e69fa184956261b4301ebaf6dbb0a3543d
RUN apt-get update \
    && apt-get install -y --no-install-recommends age=1.1.1-1+b3 \
    && test "$(dpkg-query -W -f='${Version}' age)" = "1.1.1-1+b3" \
    && command -v useradd && command -v groupadd \
    && rm -rf /var/lib/apt/lists/*
COPY . /build/source
RUN python3 -m pip install --no-cache-dir /build/source \
    && cp /build/source/test/native-role-archive-fixture/proof.py /proof.py \
    && rm -rf /build
RUN python3 -I -c 'import sys, tarfile; from woltspace import protected_backup; assert sys.version_info[:3] == (3, 11, 14) and hasattr(tarfile, "data_filter")'
