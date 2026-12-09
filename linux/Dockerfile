# syntax=docker/dockerfile:1@sha256:87999aa3d42bdc6bea60565083ee17e86d1f3339802f543c0d03998580f9cb89


# One Debian 12-built LLVM cohort serves Ubuntu and portable consumers. The
# bootstrap is build-only; every owned dependency uses the resulting Clang.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS llvm-toolchain
ARG TARGETARCH
ARG LLVM_BUILD_JOBS=2
ENV DEBIAN_FRONTEND=noninteractive
COPY llvm-bootstrap-packages.lock /tmp/llvm-bootstrap-packages.lock
RUN test "${TARGETARCH}" = amd64 \
    && test "$(dpkg --print-architecture)" = amd64 \
    && rm /etc/apt/sources.list.d/debian.sources \
    && printf '%s\n' \
        'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20260901T000000Z bookworm main' \
        'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20260901T000000Z bookworm-updates main' \
        'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20260901T000000Z bookworm-security main' \
        > /etc/apt/sources.list \
    && apt-get -o Acquire::Retries=5 -o APT::Update::Error-Mode=any update \
    && xargs apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        < /tmp/llvm-bootstrap-packages.lock \
    && while IFS='=' read -r package version; do \
        test "$(dpkg-query --show --showformat='${Version}' "${package}")" = "${version}"; \
       done < /tmp/llvm-bootstrap-packages.lock \
    && sed -i 's|http://snapshot.debian.org|https://snapshot.debian.org|g' /etc/apt/sources.list \
    && apt-get -o Acquire::Retries=5 -o APT::Update::Error-Mode=any update \
    && rm -rf /var/lib/apt/lists/*
COPY llvm-toolchain.json /tmp/llvm-toolchain.json
COPY tools/install_llvm_toolchain.py tools/validate_llvm_toolchain.py /tmp/
RUN python3 /tmp/install_llvm_toolchain.py --manifest /tmp/llvm-toolchain.json \
        --cache /tmp/llvm-downloads --prefix /opt/llvm-23.1.3 --jobs "${LLVM_BUILD_JOBS}" \
    && PATH="/opt/llvm-23.1.3/bin:${PATH}" python3 /tmp/validate_llvm_toolchain.py \
        --manifest /tmp/llvm-toolchain.json --prefix /opt/llvm-23.1.3 \
    && rm -rf /tmp/llvm-downloads


# The public Linux and Classic images share one checksum-pinned Mesa Dozen
# build. Only the resulting ICD and driver are copied into either runtime
# image; the source and build toolchain remain in this disposable stage.
FROM ubuntu:26.04@sha256:678c6550cc43645e08669028bc177f50be4e7c5b8cca677067b1914d4afc7a03 AS mesa-dozen

COPY --from=llvm-toolchain /opt/llvm-23.1.3 /opt/llvm-23.1.3
ENV PATH=/opt/llvm-23.1.3/bin:${PATH} \
    CC=clang CXX=clang++ \
    AR=llvm-ar RANLIB=llvm-ranlib NM=llvm-nm STRIP=llvm-strip \
    OBJCOPY=llvm-objcopy OBJDUMP=llvm-objdump READELF=llvm-readelf GCOV=llvm-gcov
COPY tools/validate_llvm_toolchain.py /usr/local/bin/atrinik-validate-llvm-toolchain
COPY llvm-toolchain.json /usr/local/share/atrinik/llvm-toolchain.json

ARG TARGETARCH
ENV DEBIAN_FRONTEND=noninteractive \
    UBUNTU_SNAPSHOT=20260810T000000Z

COPY classic-vulkan-packages.lock /tmp/classic-vulkan-packages.lock
# The minimal base has no CA bundle. Bootstrap the exact TLS closure over the
# signed snapshot, then repeat the update with normal HTTPS verification.
# Snapshot package downloads can still fail after per-request retries. Repeat
# the transaction so successfully fetched archives can be reused.
RUN test "${TARGETARCH}" = amd64 \
    && test "$(dpkg --print-architecture)" = amd64 \
    && retry_command() { \
        attempt=1; \
        while test "${attempt}" -le 2; do \
            if "$@"; then \
                return 0; \
            fi; \
            if test "${attempt}" -eq 2; then \
                return 1; \
            fi; \
            attempt=$((attempt + 1)); \
            sleep 5; \
        done; \
    } \
    && printf '%s\n' 'Acquire::Retries "5";' \
        > /etc/apt/apt.conf.d/80-snapshot-retries \
    && sed -i \
        -e "s|http://archive.ubuntu.com/ubuntu/|https://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/|" \
        -e "s|http://security.ubuntu.com/ubuntu/|https://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/|" \
        /etc/apt/sources.list.d/ubuntu.sources \
    && sed -i '/^Signed-By:/a Check-Valid-Until: no' \
        /etc/apt/sources.list.d/ubuntu.sources \
    && retry_command apt-get -o Acquire::https::Verify-Peer=false update \
    && awk -F= '$1 == "ca-certificates" \
            || $1 == "libssl3t64" \
            || $1 == "openssl" \
            || $1 == "openssl-provider-legacy" { print }' \
        /tmp/classic-vulkan-packages.lock \
        > /tmp/classic-vulkan-bootstrap.lock \
    && retry_command sh -c \
        'xargs -r apt-get -o Acquire::https::Verify-Peer=false \
            install -y --no-install-recommends \
            < /tmp/classic-vulkan-bootstrap.lock' \
    && rm -f /tmp/classic-vulkan-bootstrap.lock \
    && rm -rf /var/lib/apt/lists/* \
    && retry_command apt-get update \
    && retry_command sh -c \
        'xargs -r apt-get install -y --no-install-recommends \
            < /tmp/classic-vulkan-packages.lock' \
    && while IFS='=' read -r package version; do \
        test "$(dpkg-query --show --showformat='${Version}' "${package}")" = "${version}"; \
       done < /tmp/classic-vulkan-packages.lock \
    && rm -f /etc/apt/apt.conf.d/80-snapshot-retries \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

COPY classic-vulkan-toolchain.json /tmp/classic-vulkan-toolchain.json
COPY tools/install_classic_vulkan_toolchain.py \
    /tmp/install_classic_vulkan_toolchain.py
RUN python3 /tmp/install_classic_vulkan_toolchain.py \
        --manifest /tmp/classic-vulkan-toolchain.json \
        --cache /tmp/classic-vulkan-downloads \
        --prefix /usr \
        --jobs "$(nproc)" \
    && ldconfig \
    && test -f /usr/lib/x86_64-linux-gnu/libvulkan_dzn.so \
    && test -f /usr/share/vulkan/icd.d/dzn_icd.x86_64.json \
    && rm -rf /tmp/classic-vulkan-downloads \
        /tmp/classic-vulkan-toolchain.json \
        /tmp/install_classic_vulkan_toolchain.py

FROM ubuntu:26.04@sha256:678c6550cc43645e08669028bc177f50be4e7c5b8cca677067b1914d4afc7a03 AS toolchain

COPY --from=llvm-toolchain /opt/llvm-23.1.3 /opt/llvm-23.1.3
ENV PATH=/opt/llvm-23.1.3/bin:${PATH} \
    CC=clang CXX=clang++ LD=ld.lld \
    AR=llvm-ar RANLIB=llvm-ranlib NM=llvm-nm STRIP=llvm-strip \
    OBJCOPY=llvm-objcopy OBJDUMP=llvm-objdump READELF=llvm-readelf GCOV=llvm-gcov
COPY tools/validate_llvm_toolchain.py /usr/local/bin/atrinik-validate-llvm-toolchain
COPY llvm-toolchain.json /usr/local/share/atrinik/llvm-toolchain.json

ENV DEBIAN_FRONTEND=noninteractive \
    UBUNTU_SNAPSHOT=20260810T000000Z

RUN rm -f /etc/apt/apt.conf.d/docker-clean

# Keep the public Linux image's exact Vulkan runtime closure on the same signed
# Ubuntu snapshot as the Classic image. The minimal base needs the same
# temporary TLS bootstrap before normal HTTPS verification can resume.
RUN sed -i \
        -e "s|http://archive.ubuntu.com/ubuntu/|https://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/|" \
        -e "s|http://security.ubuntu.com/ubuntu/|https://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/|" \
        /etc/apt/sources.list.d/ubuntu.sources \
    && sed -i '/^Signed-By:/a Check-Valid-Until: no' \
        /etc/apt/sources.list.d/ubuntu.sources

# Snapshot package downloads can still fail after per-request retries. Repeat
# the transaction so successfully fetched archives can be reused.
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    retry_command() { \
        attempt=1; \
        while test "${attempt}" -le 2; do \
            if "$@"; then \
                return 0; \
            fi; \
            if test "${attempt}" -eq 2; then \
                return 1; \
            fi; \
            attempt=$((attempt + 1)); \
            sleep 5; \
        done; \
    } \
    && \
    printf '%s\n' 'Acquire::Retries "5";' \
        > /etc/apt/apt.conf.d/80-snapshot-retries \
    && \
    retry_command apt-get -o Acquire::https::Verify-Peer=false update \
    && retry_command apt-get -o Acquire::https::Verify-Peer=false install -y --no-install-recommends \
        ca-certificates \
        libssl3t64 \
        openssl \
        openssl-provider-legacy \
    && retry_command apt-get update \
    && retry_command apt-get install -y --no-install-recommends \
        alsa-utils \
        build-essential \
        ca-certificates \
        ccache \
        check \
        cmake \
        cppcheck \
        cproto \
        curl \
        fd-find \
        file \
        flex \
        fzf \
        gdb \
        git \
        git-lfs \
        iproute2 \
        jq \
        libasound2-plugins \
        libatomic1 \
        libcurl4-openssl-dev \
        libdrm2=2.4.131-1 \
        libgd-dev \
        libidn2-dev \
        libminiupnpc-dev \
        libpsl-dev=0.21.2-1.1build2 \
        libreadline-dev \
        libsdl3-dev \
        libsdl3-image-dev \
        libsdl3-ttf-dev \
        libssl-dev \
        libsubunit-dev \
        libudev1=259.5-0ubuntu3.3 \
        libvulkan-dev=1.4.341.0-1 \
        libvulkan1=1.4.341.0-1 \
        libwayland-client0=1.24.0-2 \
        libxml2-dev \
        libxml2-utils \
        mesa-vulkan-drivers=26.0.3-1ubuntu1 \
        ninja-build \
        openssh-client \
        patch \
        pkgconf \
        pulseaudio-utils \
        python3-dev \
        python3-pip \
        python3-venv \
        ripgrep \
        shellcheck \
        shfmt \
        sudo \
        timidity \
        tree \
        unzip \
        valgrind \
        vulkan-tools=1.4.341.0+dfsg1-1 \
        xauth \
        xvfb \
        xz-utils \
        zip \
        zlib1g=1:1.3.dfsg+really1.3.1-1ubuntu3 \
        zlib1g-dev=1:1.3.dfsg+really1.3.1-1ubuntu3 \
    && rm -f /etc/apt/apt.conf.d/80-snapshot-retries

COPY --from=mesa-dozen \
    /usr/lib/x86_64-linux-gnu/libvulkan_dzn.so \
    /usr/lib/x86_64-linux-gnu/libvulkan_dzn.so
COPY --from=mesa-dozen \
    /usr/share/vulkan/icd.d/dzn_icd.x86_64.json \
    /usr/share/vulkan/icd.d/dzn_icd.x86_64.json
RUN ldconfig

# Declare independently updatable downloaded tools after the distribution
# layer so a language/security tool bump can reuse the expensive native SDK.
ARG ACTIONLINT_VERSION=1.7.12
ARG ACTIONLINT_SHA256=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
ARG BUF_VERSION=1.72.0
ARG BUF_SHA256=8720830e26a733da55bb89bcd3cb44849c0965fc0c44fb5d691cccdc64dca5af
ARG DEVCONTAINER_CLI_VERSION=0.88.0
ARG GH_VERSION=2.97.0
ARG GH_SHA256=a2c9b8497e1f85b1ad0dfcb78b5a622e098801b8e461e459e88e1ee12f018112
ARG GH_STACK_VERSION=0.1.0
ARG GH_STACK_SHA256_AMD64=358552dd7dce0a46ce153fe196270cec482b84f080947890aad4061a8d44bc0b
ARG GH_STACK_SOURCE_COMMIT=a1b4a3d4d0bcde9ec3a78ab99b2d63af121857a9
ARG GH_STACK_LICENSE_SHA256=2510b446bc1f0cf9702453075d20cd88631e20e5642658edb7325d9c1eb534f7
ARG GIT_VERSION=2.53.0
ARG GIT_LFS_VERSION=3.7.1
# The system OpenSSL 3.5.5 remains the TLS provider. Install the same curl
# release with the c-ares resolver and explicitly exclude the threaded backend.
COPY classic-curl-toolchain.json /tmp/classic-curl-toolchain.json
COPY tools/build-classic-curl.sh /tmp/build-classic-curl.sh
COPY tools/verify-classic-curl.sh /usr/local/bin/atrinik-verify-classic-curl
RUN /tmp/build-classic-curl.sh /tmp/classic-curl-toolchain.json /usr/local 2 \
    && /usr/local/bin/atrinik-verify-classic-curl /usr/local \
    && rm /tmp/build-classic-curl.sh /tmp/classic-curl-toolchain.json

ARG GO_VERSION=1.26.5
ARG GO_SHA256=5c2c3b16caefa1d968a94c1daca04a7ca301a496d9b086e17ad77bb81393f053
ARG NODE_VERSION=26.15.0
ARG NODE_SHA256=8cca2e7a67e8e7d21ba7929638b18c5ad1c77a3229c1105b687dd1522b7c3fc6
ARG PNPM_VERSION=11.20.0
ARG PROTOC_VERSION=35.0
ARG PROTOC_SHA256=a45cda0989c17dd950db55f6fbe1e5814c50fda08e87aa422980ac1f89dddbbc
ARG PROTOC_GEN_GO_VERSION=1.36.11
ARG PROTOC_GEN_PROST_VERSION=0.5.0
ARG RUST_VERSION=1.97.1
ARG RUSTUP_VERSION=1.29.0
ARG RUSTUP_SHA256=4acc9acc76d5079515b46346a485974457b5a79893cfb01112423c89aeb5aa10
ARG SYFT_VERSION=1.50.0
ARG SYFT_SHA256=bf7b29ff57f06da30918266a0e1c2885a8f99784798d1bdb1628886aa015d788
ARG TRIVY_VERSION=0.73.0
ARG TRIVY_SHA256=2edd39da482bb4e9831962487b68f68e3928ec3137794757f54d00383d79547b

ENV CARGO_HOME=/opt/cargo \
    GOROOT=/usr/local/go \
    RUSTUP_HOME=/opt/rustup \
    PATH=/opt/node/bin:/usr/local/go/bin:/opt/cargo/bin:${PATH}

# Replacement-stack tools use immutable, checksum-pinned upstream archives.
# This image is intentionally amd64-only until publishing gains a reviewed
# multi-architecture contract. Node.js archives carry their build host's UID
# (1000 through 26.14.0, 1001 in 26.15.0), so give /opt/node to the ubuntu
# user explicitly: it keeps installing new global npm packages without sudo.
RUN curl --fail --location --silent --show-error \
        "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" \
        --output /tmp/go.tar.gz \
    && echo "${GO_SHA256}  /tmp/go.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/go.tar.gz -C /usr/local \
    && curl --fail --location --silent --show-error \
        "https://nodejs.org/download/release/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" \
        --output /tmp/node.tar.xz \
    && echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c - \
    && mkdir -p /opt/node \
    && tar -xJf /tmp/node.tar.xz -C /opt/node --strip-components=1 \
    && chown -R ubuntu:ubuntu /opt/node \
    && curl --fail --location --silent --show-error \
        "https://github.com/protocolbuffers/protobuf/releases/download/v${PROTOC_VERSION}/protoc-${PROTOC_VERSION}-linux-x86_64.zip" \
        --output /tmp/protoc.zip \
    && echo "${PROTOC_SHA256}  /tmp/protoc.zip" | sha256sum -c - \
    && unzip -q /tmp/protoc.zip -d /usr/local bin/protoc 'include/*' \
    && curl --fail --location --silent --show-error \
        "https://github.com/bufbuild/buf/releases/download/v${BUF_VERSION}/buf-Linux-x86_64" \
        --output /usr/local/bin/buf \
    && echo "${BUF_SHA256}  /usr/local/bin/buf" | sha256sum -c - \
    && chmod 0755 /usr/local/bin/buf \
    && curl --fail --location --silent --show-error \
        "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init" \
        --output /tmp/rustup-init \
    && echo "${RUSTUP_SHA256}  /tmp/rustup-init" | sha256sum -c - \
    && chmod 0755 /tmp/rustup-init \
    && /tmp/rustup-init -y --no-modify-path --profile minimal \
        --default-toolchain "${RUST_VERSION}" \
        --component clippy,rustfmt \
    && rustup target add x86_64-pc-windows-gnu \
    && GOBIN=/usr/local/bin go install \
        "google.golang.org/protobuf/cmd/protoc-gen-go@v${PROTOC_GEN_GO_VERSION}" \
    && cargo install --locked --version "${PROTOC_GEN_PROST_VERSION}" \
        protoc-gen-prost \
    && npm install --global "pnpm@${PNPM_VERSION}" \
    && npm cache clean --force \
    && rm -rf /root/go /opt/cargo/registry /opt/cargo/git \
    && rm -f /tmp/go.tar.gz /tmp/node.tar.xz /tmp/protoc.zip /tmp/rustup-init

RUN curl --fail --location --silent --show-error \
        "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" \
        --output /tmp/syft.tar.gz \
    && echo "${SYFT_SHA256}  /tmp/syft.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/syft.tar.gz -C /usr/local/bin syft \
    && curl --fail --location --silent --show-error \
        "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
        --output /tmp/trivy.tar.gz \
    && echo "${TRIVY_SHA256}  /tmp/trivy.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy \
    && rm -f /tmp/syft.tar.gz /tmp/trivy.tar.gz

# Install one checksum-pinned GitHub CLI from its immutable v2.97.0 release.
# The archive carries cli/cli's MIT license; Ubuntu's distro package is omitted
# above so SBOM and executable ownership remain unambiguous.
RUN curl --fail --location --silent --show-error \
        "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_amd64.tar.gz" \
        --output /tmp/gh.tar.gz \
    && echo "${GH_SHA256}  /tmp/gh.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/gh.tar.gz -C /tmp \
    && install -m 0755 \
        "/tmp/gh_${GH_VERSION}_linux_amd64/bin/gh" /usr/local/bin/gh \
    && install -D -m 0644 \
        "/tmp/gh_${GH_VERSION}_linux_amd64/LICENSE" \
        /usr/local/share/licenses/gh/LICENSE \
    && rm -rf /tmp/gh.tar.gz "/tmp/gh_${GH_VERSION}_linux_amd64" \
    && test "$(command -v gh)" = /usr/local/bin/gh \
    && test ! -e /usr/bin/gh \
    && test "$(gh version | sed -n '1s/^gh version \([^ ]*\) .*/\1/p')" \
        = "${GH_VERSION}"

# Ubuntu does not currently package SDL3_mixer. Build the checksum-pinned
# release with static libogg, libopus, and libopusfile inputs so OPUS, WAV,
# and built-in Vorbis remain available without host codec libraries.
COPY audio-toolchain.json /tmp/audio-toolchain.json
COPY tools/build-sdl3-mixer.sh /tmp/build-sdl3-mixer.sh
RUN /tmp/build-sdl3-mixer.sh \
        /tmp/audio-toolchain.json cmake /usr/local "$(nproc)" \
    && ldconfig \
    && test "$(pkg-config --modversion sdl3-mixer)" \
        = "$(jq -r '.sdl_mixer.version' /tmp/audio-toolchain.json)"

COPY tools/audio/opus-probe.opus /usr/local/share/atrinik/audio/opus-probe.opus
COPY tools/audio/sdl3-mixer-probe.c /tmp/sdl3-mixer-probe.c
RUN test "$(sha256sum /usr/local/share/atrinik/audio/opus-probe.opus \
        | cut -d' ' -f1)" \
        = "$(jq -r '.fixture.sha256' /tmp/audio-toolchain.json)" \
    && clang -std=c17 -Wall -Wextra -Werror \
        /tmp/sdl3-mixer-probe.c \
        -o /usr/local/bin/atrinik-sdl3-mixer-probe \
        $(pkg-config --cflags --libs sdl3-mixer) \
    && atrinik-sdl3-mixer-probe \
        /usr/local/share/atrinik/audio/opus-probe.opus \
    && rm /tmp/sdl3-mixer-probe.c

RUN curl --fail --location --silent --show-error \
        "https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz" \
        --output /tmp/actionlint.tar.gz \
    && echo "${ACTIONLINT_SHA256}  /tmp/actionlint.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/actionlint.tar.gz -C /usr/local/bin actionlint \
    && rm /tmp/actionlint.tar.gz \
    && actionlint --version | grep -Fx "${ACTIONLINT_VERSION}"

RUN npm install --global \
        "@devcontainers/cli@${DEVCONTAINER_CLI_VERSION}" \
    && npm cache clean --force \
    && test "$(devcontainer --version)" = "${DEVCONTAINER_CLI_VERSION}"

# The restricted agent sandbox exposes /tmp as writable even when the normal
# user cache directory is read-only. CI may override this with a persistent
# workspace cache.
ENV CCACHE_DIR=/tmp/atrinik-ccache
RUN install -d -m 1777 "${CCACHE_DIR}"

# Ubuntu packages fd as "fdfind" to avoid a naming conflict. Provide the
# conventional command name expected by editor integrations and CLI tooling.
RUN ln -s /usr/bin/fdfind /usr/local/bin/fd

COPY linux/asound.conf /etc/asound.conf

# Ubuntu 26.04 already provides this non-root account. Dev Containers updates
# its UID/GID to match the owner of the bind-mounted repository.
ARG USERNAME=ubuntu
RUN install -d -o "${USERNAME}" -g "${USERNAME}" "/home/${USERNAME}/.codex" \
    && printf '%s ALL=(ALL) NOPASSWD:ALL\n' "${USERNAME}" \
        > "/etc/sudoers.d/${USERNAME}" \
    && chmod 0440 "/etc/sudoers.d/${USERNAME}"

# Fetch the pinned asset directly: gh extension install still discovers the
# latest release through the API even with --pin, which can hit anonymous limits.
# gh-stack v0.1.0 is a non-immutable release tag, so independently enforce its
# attested linux-amd64 asset digest before installation. The
# source commit is the verified release-workflow signer/source digest for
# github/gh-stack/.github/workflows/release.yml at refs/tags/v0.1.0.
RUN curl --fail --location --silent --show-error \
        "https://github.com/github/gh-stack/releases/download/v${GH_STACK_VERSION}/linux-amd64" \
        --output /tmp/gh-stack-linux-amd64 \
    && echo "${GH_STACK_SHA256_AMD64}  /tmp/gh-stack-linux-amd64" | sha256sum -c - \
    && install -d -m 0755 -o "${USERNAME}" -g "${USERNAME}" \
        "/home/${USERNAME}/.local" "/home/${USERNAME}/.local/share" \
        "/home/${USERNAME}/.local/share/gh" \
        "/home/${USERNAME}/.local/share/gh/extensions" \
        "/home/${USERNAME}/.local/share/gh/extensions/gh-stack" \
    && install -m 0755 -o "${USERNAME}" -g "${USERNAME}" /tmp/gh-stack-linux-amd64 \
        "/home/${USERNAME}/.local/share/gh/extensions/gh-stack/gh-stack" \
    && printf '%s\n' 'owner: github' 'name: gh-stack' 'host: github.com' \
        "tag: v${GH_STACK_VERSION}" 'ispinned: true' \
        "path: /home/${USERNAME}/.local/share/gh/extensions/gh-stack/gh-stack" \
        > "/home/${USERNAME}/.local/share/gh/extensions/gh-stack/manifest.yml" \
    && chown "${USERNAME}:${USERNAME}" \
        "/home/${USERNAME}/.local/share/gh/extensions/gh-stack/manifest.yml" \
    && chmod 0644 "/home/${USERNAME}/.local/share/gh/extensions/gh-stack/manifest.yml" \
    && rm /tmp/gh-stack-linux-amd64 \
    && echo "${GH_STACK_SHA256_AMD64}  /home/${USERNAME}/.local/share/gh/extensions/gh-stack/gh-stack" \
        | sha256sum -c - \
    && runuser -u "${USERNAME}" -- grep -Fx 'owner: github' \
        "/home/${USERNAME}/.local/share/gh/extensions/gh-stack/manifest.yml" \
    && runuser -u "${USERNAME}" -- grep -Fx 'name: gh-stack' \
        "/home/${USERNAME}/.local/share/gh/extensions/gh-stack/manifest.yml" \
    && runuser -u "${USERNAME}" -- grep -Fx "tag: v${GH_STACK_VERSION}" \
        "/home/${USERNAME}/.local/share/gh/extensions/gh-stack/manifest.yml" \
    && runuser -u "${USERNAME}" -- grep -Fx 'ispinned: true' \
        "/home/${USERNAME}/.local/share/gh/extensions/gh-stack/manifest.yml" \
    && curl --fail --location --silent --show-error \
        "https://raw.githubusercontent.com/github/gh-stack/${GH_STACK_SOURCE_COMMIT}/LICENSE" \
        --output /usr/local/share/licenses/gh-stack.LICENSE \
    && echo "${GH_STACK_LICENSE_SHA256}  /usr/local/share/licenses/gh-stack.LICENSE" \
        | sha256sum -c - \
    && rm -rf "/home/${USERNAME}/.cache/gh" \
        "/home/${USERNAME}/.local/state/gh"

COPY tools/smoke-git-lfs.sh /usr/local/bin/atrinik-git-lfs-smoke
RUN chmod 0755 /usr/local/bin/atrinik-git-lfs-smoke \
    && python3 /usr/local/bin/atrinik-validate-llvm-toolchain \
        --manifest /usr/local/share/atrinik/llvm-toolchain.json --prefix /opt/llvm-23.1.3 \
    && test "$(go env GOVERSION)" = "go${GO_VERSION}" \
    && test "$(rustc --version | cut -d' ' -f2)" = "${RUST_VERSION}" \
    && test "$(node --version)" = "v${NODE_VERSION}" \
    && runuser -u "${USERNAME}" -- test -w /opt/node/lib/node_modules \
    && test "$(pnpm --version)" = "${PNPM_VERSION}" \
    && test "$(protoc --version)" = "libprotoc ${PROTOC_VERSION}" \
    && test "$(buf --version)" = "${BUF_VERSION}" \
    && test "$(protoc-gen-go --version)" \
        = "protoc-gen-go v${PROTOC_GEN_GO_VERSION}" \
    && test "$(protoc-gen-prost --version)" = "${PROTOC_GEN_PROST_VERSION}" \
    && test "$(runuser -u "${USERNAME}" -- env HOME="/home/${USERNAME}" \
        gh version | sed -n '1s/^gh version \([^ ]*\) .*/\1/p')" \
        = "${GH_VERSION}" \
    && test "$(runuser -u "${USERNAME}" -- env HOME="/home/${USERNAME}" \
        git version)" = "git version ${GIT_VERSION}" \
    && test "$(runuser -u "${USERNAME}" -- env HOME="/home/${USERNAME}" \
        git lfs version | sed -n '1s|^git-lfs/\([^ ]*\).*$|\1|p')" \
        = "${GIT_LFS_VERSION}" \
    && test "$(runuser -u "${USERNAME}" -- env HOME="/home/${USERNAME}" \
        gh stack --version)" = "gh stack version ${GH_STACK_VERSION}" \
    && runuser -u "${USERNAME}" -- env HOME="/home/${USERNAME}" \
        gh stack --help >/dev/null \
    && echo "${GH_STACK_SHA256_AMD64}  /home/${USERNAME}/.local/share/gh/extensions/gh-stack/gh-stack" \
        | runuser -u "${USERNAME}" -- sha256sum -c - \
    && llvm-config --version \
    && syft version \
    && trivy --version \
    && pkg-config --exists libidn2 \
    && pkg-config --exists vulkan \
    && command -v vulkaninfo \
    && command -v Xvfb \
    && command -v xvfb-run \
    && ssh -V \
    && zip -v >/dev/null \
    && unzip -v >/dev/null \
    && runuser -u "${USERNAME}" -- env HOME="/home/${USERNAME}" \
        bash /usr/local/bin/atrinik-git-lfs-smoke

COPY toolchains.json /usr/local/share/atrinik/toolchains.json
COPY audio-toolchain.json /usr/local/share/atrinik/audio-toolchain.json
COPY audio-toolchain.spdx.json /usr/local/share/atrinik/audio-toolchain.spdx.json
COPY classic-vulkan-toolchain.json \
    /usr/local/share/atrinik/classic-vulkan-toolchain.json
COPY classic-vulkan-toolchain.spdx.json \
    /usr/local/share/atrinik/classic-vulkan-toolchain.spdx.json
COPY classic-vulkan-packages.lock \
    /usr/local/share/atrinik/classic-vulkan-packages.lock

FROM toolchain AS validation

COPY .github/actionlint.yaml /workspace/.github/actionlint.yaml
COPY .github/workflows /workspace/.github/workflows
COPY toolchains.json /workspace/toolchains.json
COPY audio-toolchain.json /workspace/audio-toolchain.json
COPY audio-toolchain.spdx.json /workspace/audio-toolchain.spdx.json
COPY classic-vulkan-toolchain.json /workspace/classic-vulkan-toolchain.json
COPY classic-vulkan-toolchain.spdx.json /workspace/classic-vulkan-toolchain.spdx.json
COPY tools/validate-toolchains.sh /workspace/tools/validate-toolchains.sh
COPY tools/smoke-git-lfs.sh /workspace/tools/smoke-git-lfs.sh
COPY tools/validate-vulkan-toolchain.sh \
    /workspace/tools/validate-vulkan-toolchain.sh

RUN actionlint \
    -config-file /workspace/.github/actionlint.yaml \
    /workspace/.github/workflows/*.yml \
    && /workspace/tools/validate-toolchains.sh \
        /workspace/toolchains.json /usr/local/share/atrinik/toolchains.json \
        /workspace/audio-toolchain.json \
        /usr/local/share/atrinik/audio-toolchain.json \
        /workspace/audio-toolchain.spdx.json \
        /usr/local/share/atrinik/audio-toolchain.spdx.json \
    && /workspace/tools/validate-vulkan-toolchain.sh \
        /workspace/classic-vulkan-toolchain.json \
        /usr/local/share/atrinik/classic-vulkan-toolchain.json \
        /workspace/classic-vulkan-toolchain.spdx.json \
        /usr/local/share/atrinik/classic-vulkan-toolchain.spdx.json \
    && syft dir:/ --override-default-catalogers sbom-cataloger -o json \
        | jq -e \
            --slurpfile inventory /workspace/audio-toolchain.json \
            --slurpfile vulkan /workspace/classic-vulkan-toolchain.json \
            '([.artifacts[] | [.name, .version]] | sort) == \
             (($inventory[0].dependencies + [$inventory[0].sdl_mixer]) \
              | map([.name, .version]) \
              | . + [["Mesa", $vulkan[0].source.version], ["LLVM", "23.1.3"]] \
              | sort)' \
    && syft dir:/ --select-catalogers +sbom-cataloger -o spdx-json \
        | jq -e --slurpfile inventory /workspace/audio-toolchain.json ' \
            .spdxVersion == "SPDX-2.3" \
            and any( \
              .packages[]; \
              .name == "github.com/cli/cli/v2" \
              and .versionInfo == "v2.97.0" \
            ) \
            and any( \
              .packages[]; \
              .name == "github.com/github/gh-stack" \
              and (.versionInfo | startswith("v0.1.0")) \
            ) \
            and any( \
              .packages[]; \
              .name == "Mesa" \
              and .versionInfo == "26.0.8" \
            ) \
            and ( \
              [.packages[] | [.name, .versionInfo]] \
              | contains(( \
                  $inventory[0].dependencies \
                  + [$inventory[0].sdl_mixer] \
                  | map([.name, .version]) \
                )) \
            ) \
          '

# Classic Check uses a separate task-focused target. It intentionally starts
# from the pinned Ubuntu base instead of inheriting the replacement toolchain,
# and resolves packages from a fixed Ubuntu archive snapshot. Its exact CA and
# TLS runtime packages are bootstrapped first because the minimal base cannot
# validate the HTTPS snapshot service.
FROM ubuntu:26.04@sha256:678c6550cc43645e08669028bc177f50be4e7c5b8cca677067b1914d4afc7a03 AS classic-ci

COPY --from=llvm-toolchain /opt/llvm-23.1.3 /opt/llvm-23.1.3
ENV PATH=/opt/llvm-23.1.3/bin:${PATH} \
    CC=clang CXX=clang++ LD=ld.lld \
    AR=llvm-ar RANLIB=llvm-ranlib NM=llvm-nm STRIP=llvm-strip \
    OBJCOPY=llvm-objcopy OBJDUMP=llvm-objdump READELF=llvm-readelf GCOV=llvm-gcov
COPY tools/validate_llvm_toolchain.py /usr/local/bin/atrinik-validate-llvm-toolchain
COPY llvm-toolchain.json /usr/local/share/atrinik/llvm-toolchain.json

ARG TARGETARCH
ENV DEBIAN_FRONTEND=noninteractive \
    UBUNTU_SNAPSHOT=20260810T000000Z

COPY classic-packages.lock /tmp/classic-packages.lock
# APT still verifies the signed Release metadata and package hashes. Only TLS
# peer verification is temporarily unavailable in the minimal base.
# Snapshot package downloads can still fail after per-request retries. Repeat
# the transaction so successfully fetched archives can be reused.
RUN test "${TARGETARCH}" = amd64 \
    && test "$(dpkg --print-architecture)" = amd64 \
    && retry_command() { \
        attempt=1; \
        while test "${attempt}" -le 2; do \
            if "$@"; then \
                return 0; \
            fi; \
            if test "${attempt}" -eq 2; then \
                return 1; \
            fi; \
            attempt=$((attempt + 1)); \
            sleep 5; \
        done; \
    } \
    && printf '%s\n' 'Acquire::Retries "5";' \
        > /etc/apt/apt.conf.d/80-snapshot-retries \
    && sed -i \
        -e "s|http://archive.ubuntu.com/ubuntu/|https://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/|" \
        -e "s|http://security.ubuntu.com/ubuntu/|https://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/|" \
        /etc/apt/sources.list.d/ubuntu.sources \
    && sed -i '/^Signed-By:/a Check-Valid-Until: no' \
        /etc/apt/sources.list.d/ubuntu.sources \
    && retry_command apt-get -o Acquire::https::Verify-Peer=false update \
    && awk -F= '$1 == "ca-certificates" \
            || $1 == "libssl3t64" \
            || $1 == "openssl" \
            || $1 == "openssl-provider-legacy" { print }' \
        /tmp/classic-packages.lock \
        > /tmp/classic-bootstrap.lock \
    && retry_command sh -c \
        'xargs -r apt-get -o Acquire::https::Verify-Peer=false \
            install -y --no-install-recommends \
            < /tmp/classic-bootstrap.lock' \
    && rm -f /tmp/classic-bootstrap.lock \
    && rm -rf /var/lib/apt/lists/* \
    && retry_command apt-get update \
    && retry_command sh -c \
        'xargs -r apt-get install -y --no-install-recommends \
            < /tmp/classic-packages.lock' \
    && rm -f /etc/apt/apt.conf.d/80-snapshot-retries \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

# The system OpenSSL 3.5.5 remains the TLS provider. Install the same curl
# release with the c-ares resolver and explicitly exclude the threaded backend.
COPY classic-curl-toolchain.json /tmp/classic-curl-toolchain.json
COPY tools/build-classic-curl.sh /tmp/build-classic-curl.sh
COPY tools/verify-classic-curl.sh /usr/local/bin/atrinik-verify-classic-curl
RUN /tmp/build-classic-curl.sh /tmp/classic-curl-toolchain.json /usr/local 2 \
    && /usr/local/bin/atrinik-verify-classic-curl /usr/local \
    && rm /tmp/build-classic-curl.sh /tmp/classic-curl-toolchain.json

COPY tools/smoke-git-lfs.sh /usr/local/bin/atrinik-git-lfs-smoke
RUN chmod 0755 /usr/local/bin/atrinik-git-lfs-smoke \
    && runuser -u ubuntu -- env HOME=/home/ubuntu \
        bash /usr/local/bin/atrinik-git-lfs-smoke

COPY --from=mesa-dozen \
    /usr/lib/x86_64-linux-gnu/libvulkan_dzn.so \
    /usr/lib/x86_64-linux-gnu/libvulkan_dzn.so
COPY --from=mesa-dozen \
    /usr/share/vulkan/icd.d/dzn_icd.x86_64.json \
    /usr/share/vulkan/icd.d/dzn_icd.x86_64.json
RUN ldconfig

# Classic requires the same checksum-pinned SDL3_mixer contract as the broad
# Linux image. Its codec dependencies are statically linked into the shared
# library, while SDL3 and the remaining native libraries come from the frozen
# Ubuntu package snapshot above.
COPY audio-toolchain.json /tmp/audio-toolchain.json
COPY tools/build-sdl3-mixer.sh /tmp/build-sdl3-mixer.sh
RUN /tmp/build-sdl3-mixer.sh \
        /tmp/audio-toolchain.json cmake /usr/local "$(nproc)" \
    && ldconfig \
    && test "$(pkg-config --modversion sdl3-mixer)" \
        = "$(jq -r '.sdl_mixer.version' /tmp/audio-toolchain.json)"

COPY tools/audio/opus-probe.opus /usr/local/share/atrinik/audio/opus-probe.opus
COPY tools/audio/sdl3-mixer-probe.c /tmp/sdl3-mixer-probe.c
RUN test "$(sha256sum /usr/local/share/atrinik/audio/opus-probe.opus \
        | cut -d' ' -f1)" \
        = "$(jq -r '.fixture.sha256' /tmp/audio-toolchain.json)" \
    && clang -std=c17 -Wall -Wextra -Werror \
        /tmp/sdl3-mixer-probe.c \
        -o /usr/local/bin/atrinik-sdl3-mixer-probe \
        $(pkg-config --cflags --libs sdl3-mixer) \
    && atrinik-sdl3-mixer-probe \
        /usr/local/share/atrinik/audio/opus-probe.opus \
    && rm /tmp/sdl3-mixer-probe.c

# Classic's GPU shader pipeline uses a qualified DXC release and a source
# snapshot of SPIRV-Cross. Build the latter from its locked archive and retain
# every upstream license beside the installed tools. The same final image also
# carries the pinned Lavapipe/Xvfb runtime below for fork-safe GPU coverage.
COPY classic-shader-toolchain.json /tmp/classic-shader-toolchain.json
COPY tools/install_classic_shader_toolchain.py \
    /tmp/install_classic_shader_toolchain.py
RUN python3 /tmp/install_classic_shader_toolchain.py \
        --manifest /tmp/classic-shader-toolchain.json \
        --cache /tmp/classic-shader-downloads \
        --prefix /usr/local \
        --jobs "$(nproc)" \
    && ldconfig \
    && test -x /usr/local/bin/dxc \
    && test -x /usr/local/bin/spirv-cross \
    && dxc --version >/dev/null \
    && spirv-cross --help >/dev/null 2>&1 \
    && rm -rf /tmp/classic-shader-downloads \
        /tmp/classic-shader-toolchain.json \
        /tmp/install_classic_shader_toolchain.py

ENV CCACHE_DIR=/cache/ccache
RUN install -d -m 1777 "${CCACHE_DIR}"

COPY classic-toolchain.json /usr/local/share/atrinik/classic-toolchain.json
COPY classic-packages.lock /usr/local/share/atrinik/classic-packages.lock
COPY classic-shader-toolchain.json \
    /usr/local/share/atrinik/classic-shader-toolchain.json
COPY classic-shader-toolchain.spdx.json \
    /usr/local/share/atrinik/classic-shader-toolchain.spdx.json
COPY classic-vulkan-toolchain.json \
    /usr/local/share/atrinik/classic-vulkan-toolchain.json
COPY classic-vulkan-toolchain.spdx.json \
    /usr/local/share/atrinik/classic-vulkan-toolchain.spdx.json
COPY classic-vulkan-packages.lock \
    /usr/local/share/atrinik/classic-vulkan-packages.lock
COPY audio-toolchain.json /usr/local/share/atrinik/audio-toolchain.json
COPY audio-toolchain.spdx.json /usr/local/share/atrinik/audio-toolchain.spdx.json

USER ubuntu
WORKDIR /workspace

FROM classic-ci AS classic-validation

USER root
ARG SYFT_VERSION=1.50.0
ARG SYFT_SHA256=bf7b29ff57f06da30918266a0e1c2885a8f99784798d1bdb1628886aa015d788
RUN curl --fail --location --silent --show-error \
        "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" \
        --output /tmp/syft.tar.gz \
    && echo "${SYFT_SHA256}  /tmp/syft.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/syft.tar.gz -C /usr/local/bin syft \
    && rm /tmp/syft.tar.gz

COPY classic-packages.lock /workspace/classic-packages.lock
COPY classic-toolchain.json /workspace/classic-toolchain.json
COPY classic-shader-toolchain.json /workspace/classic-shader-toolchain.json
COPY classic-shader-toolchain.spdx.json /workspace/classic-shader-toolchain.spdx.json
COPY classic-vulkan-toolchain.json /workspace/classic-vulkan-toolchain.json
COPY classic-vulkan-toolchain.spdx.json /workspace/classic-vulkan-toolchain.spdx.json
COPY audio-toolchain.json /workspace/audio-toolchain.json
COPY linux/Dockerfile /workspace/linux/Dockerfile
COPY tools/validate-classic-image.sh /workspace/tools/validate-classic-image.sh
COPY tools/smoke-git-lfs.sh /workspace/tools/smoke-git-lfs.sh
COPY tools/validate-vulkan-toolchain.sh \
    /workspace/tools/validate-vulkan-toolchain.sh

USER ubuntu
RUN python3 /usr/local/bin/atrinik-validate-llvm-toolchain \
        --manifest /usr/local/share/atrinik/llvm-toolchain.json --prefix /opt/llvm-23.1.3 \
    && /workspace/tools/validate-classic-image.sh \
        /workspace/classic-packages.lock \
        /workspace/classic-toolchain.json \
        /usr/local/share/atrinik/classic-toolchain.json \
        /workspace/audio-toolchain.json \
        /workspace/linux/Dockerfile \
        /workspace/classic-shader-toolchain.json \
        /usr/local/share/atrinik/classic-shader-toolchain.json \
        /workspace/classic-shader-toolchain.spdx.json \
        /usr/local/share/atrinik/classic-shader-toolchain.spdx.json \
    && /workspace/tools/validate-vulkan-toolchain.sh \
        /workspace/classic-vulkan-toolchain.json \
        /usr/local/share/atrinik/classic-vulkan-toolchain.json \
        /workspace/classic-vulkan-toolchain.spdx.json \
        /usr/local/share/atrinik/classic-vulkan-toolchain.spdx.json \
        /workspace/classic-packages.lock

USER root
RUN syft dir:/ --select-catalogers +sbom-cataloger -o spdx-json \
        | jq -e '.spdxVersion == "SPDX-2.3" \
            and ([.packages[].name] | index("ccache") != null) \
            and ([.packages[].name] | index("cmake") != null) \
            and any(.packages[]; .name == "LLVM" and .versionInfo == "23.1.3") \
            and ([.packages[].name] | index("SDL3_mixer") != null) \
            and ([.packages[].name] | index("libogg") != null) \
            and ([.packages[].name] | index("libopus") != null) \
            and ([.packages[].name] | index("libopusfile") != null) \
            and ([.packages[].name] | index("Mesa") != null)'

FROM classic-ci AS classic-final

FROM toolchain AS final
