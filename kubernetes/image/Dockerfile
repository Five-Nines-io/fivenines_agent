# The image of the Kubernetes agent: `python -m fivenines_agent.cluster` and
# what that program loads, nothing else. ci/kubernetes-image.sh builds it, from
# the repository's root, and ci/kubernetes_image.py checks it.
#
# Python 3.11 and not a later one: from 3.13 on, Python refuses the certificate
# of a cluster whose authority was made without the extensions of RFC 5280
# (VERIFY_X509_STRICT), as many are, and 3.11 is what the tests run on.
#
# Both images are pinned by digest; Dependabot proposes the next ones
# (.github/dependabot.yml). The two are Debian 13: Python was linked to the
# very OpenSSL and libc that the second one brings.
FROM python:3.11.18-slim-trixie@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d AS build

WORKDIR /build
COPY pyproject.toml poetry.lock kubernetes/image/prepare.py ./
RUN python prepare.py requirements poetry.lock > requirements.txt \
    && pip install --no-cache-dir --no-compile --require-hashes --no-deps \
        --only-binary :all: --target /app -r requirements.txt

# What is shared with the host agent, by name: tests/test_kubernetes_image.py
# compares what is copied with what the program imports, so a collector of the
# host agent never gets in.
COPY fivenines_agent/agent_update.py \
     fivenines_agent/bounded.py \
     fivenines_agent/cli.py \
     fivenines_agent/debug.py \
     fivenines_agent/env.py \
     fivenines_agent/http_body.py \
     fivenines_agent/journal_policy.py \
     fivenines_agent/journalctl.py \
     fivenines_agent/logs.py \
     fivenines_agent/machine_identity.py \
     fivenines_agent/scrub.py \
     fivenines_agent/server_address.py \
     fivenines_agent/shutdown.py \
     fivenines_agent/state_file.py \
     fivenines_agent/subprocess_utils.py \
     /app/fivenines_agent/
COPY fivenines_agent/cluster/*.py /app/fivenines_agent/cluster/
RUN python prepare.py app pyproject.toml /app \
    && python prepare.py python /usr/local /python

# libc, OpenSSL, zlib and the authorities: no shell, no package manager.
FROM gcr.io/distroless/base-debian13:nonroot@sha256:90ec1ffea069bc956aefca8e868eaf22db7126950e25fc63913c07a5c518ec75

COPY --from=build /python /usr/local
COPY --from=build /app /usr/local/lib/python3.11/site-packages
# What others wrote in Python, whose notices its own image leaves out. Read in
# the source of that very version: Doc/license.rst, Modules/expat/COPYING,
# Modules/_sha3/LICENSE, and the first comment of Modules/_blake2/blake2module.c,
# Modules/_blake2/impl/blake2.h, Modules/_localemodule.c, Modules/_sre/sre.c,
# Modules/binascii.c, Modules/syslogmodule.c, Objects/unicodeobject.c and
# Python/getopt.c. Another Python: read them again.
COPY kubernetes/image/PYTHON_NOTICES /usr/share/doc/python3.11/copyright

# A number: Kubernetes cannot tell that a name is not root (runAsNonRoot).
USER 65532:65532
WORKDIR /

ARG VERSION
LABEL org.opencontainers.image.title="Fivenines Kubernetes agent" \
      org.opencontainers.image.source="https://github.com/Five-Nines-io/fivenines_agent" \
      org.opencontainers.image.version="$VERSION"

ENTRYPOINT ["/usr/local/bin/python3.11", "-m", "fivenines_agent.cluster"]
