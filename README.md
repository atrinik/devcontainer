# Atrinik devcontainer images

[![Validate build images](https://github.com/atrinik/devcontainer/actions/workflows/validate.yml/badge.svg)](https://github.com/atrinik/devcontainer/actions/workflows/validate.yml)
[![Publish Linux build image](https://github.com/atrinik/devcontainer/actions/workflows/publish-linux.yml/badge.svg)](https://github.com/atrinik/devcontainer/actions/workflows/publish-linux.yml)
[![Publish Windows build image](https://github.com/atrinik/devcontainer/actions/workflows/publish-windows.yml/badge.svg)](https://github.com/atrinik/devcontainer/actions/workflows/publish-windows.yml)

This repository owns the reusable Linux and Windows build environments for
Atrinik. Keeping these images separate from the game repository means changes
to game code do not rebuild the toolchains.

Published images:

- `ghcr.io/atrinik/linux-build:ubuntu-26.04`
- `ghcr.io/atrinik/classic-build:ubuntu-26.04`
- `ghcr.io/atrinik/classic-portable-build:debian-12`
- `ghcr.io/atrinik/windows-build:llvm`
- `ghcr.io/atrinik/windows-build:classic-check-llvm`

Every non-candidate Linux publication updates `latest`, `ubuntu-26.04`, and a
`sha-<commit>` tag for both Linux packages. A Windows publication first creates
immutable `sha-<commit>` and `classic-check-sha-<commit>` candidates in the
existing private `windows-build` package, preserving its governed Classic
Actions read access. It smokes the exact published Classic digest and executes
its complete staged tests on Windows before promoting `latest`, `llvm`,
`classic-check`, and `classic-check-llvm`. Publishing from an image-repository
tag matching `vX.Y.Z` also promotes the corresponding `X.Y.Z` and
`classic-check-X.Y.Z` aliases.
Release automation publishes the broad Linux, slim Linux Classic, portable Linux
Classic, general Windows, and task-focused Windows Classic variants for every version so
consumers can pin a matched, verified toolchain release.

GHCR cannot atomically move aliases for two different manifests. The Windows
promotion job therefore moves the Classic aliases first and the general aliases
last, after both immutable candidates and native tests pass. If the final
registry operation fails, rerun the failed promotion job in that same workflow
run. The job idempotently reapplies both alias sets from the preserved,
verified digest outputs; do not create a replacement release tag.

## Publishing

After a validated squash merge, semantic-release interprets its Conventional
Commits title. Fixes and performance changes advance the patch version,
features advance the minor version, and breaking changes advance the major
version. Every other conventional type advances at least the patch version, so
every squash merge creates a tag. Each new tag dispatches both image
publishers.

Either publisher workflow can also be started manually from the Actions page
for a reviewed rebuild or recovery of an existing ref. Manual dispatch does not
create a Git tag or semantic release. Semantic-release alone creates new
`vX.Y.Z` tags; do not create or push a release tag manually. The Linux
publisher produces `linux-build`, `classic-build`, and
`classic-portable-build`. Its `candidate_only` input qualifies all three targets
and publishes each only as `candidate-sha-<commit>`. The Windows publisher's
`candidate_only` input publishes `candidate-sha-<commit>` and
`classic-check-candidate-sha-<commit>` in `windows-build`, retaining the full
cross-build and native Windows test gates. Candidate dispatches never move
rolling, platform, or semantic-version aliases. When
recovering a versioned release, leave that input disabled and dispatch the
Linux and Windows publishers against the same existing tag so all four image
packages and all five variants remain matched.

## Compiler contract

[`llvm-toolchain.json`](llvm-toolchain.json) pins LLVM 23.1.3 source, checksum,
license, compiler/runtime selection, and target support for every image. The
shared installer builds Clang, LLD, clangd, clang-tidy, compiler-rt, and static
LLVM libunwind on the Debian 12 baseline; the Ubuntu images consume that same
installed toolchain. GCC remains a build-only bootstrap dependency. Application
builds select Clang and LLD with compiler-rt, and portable application builds use
`-O2 -march=x86-64 -mtune=generic`.

Windows builds use the same Clang version with the LLVM MinGW UCRT sysroot and
LLVM inspection tools. Native Windows execution validates the resulting runtime
closure separately from the Linux-hosted cross-build. Compiler source, license,
installed-version, and SPDX evidence travel with the images.

Producer CI gives cold source builds up to the supported six-hour hosted-job
limit. It keeps LLVM and Windows build concurrency at two jobs each on hosted
runners. A shared stage cache compiles the source once before parallel PR image
validation; each target also retains its own LLVM-versioned cache scope.
Trusted `main` pushes affecting the LLVM stage seed its shared Actions cache,
which later PRs and measurements can restore. GitHub isolates caches created
on PR merge refs and release tags, so those caches alone cannot seed a new PR.
The first build, changed inputs, or cache eviction may still require a cold
build; required image and native checks run independently of the cache seed.
Increase build parallelism only for runners with corresponding CPU and memory
capacity; model-worker concurrency does not set compiler concurrency.

## Local validation

The isolated `gh extension list` smoke needs a non-empty `GH_TOKEN` environment
value to suppress GitHub CLI's login prerequisite, but it does not contact the
API to list the installed extension. A non-secret placeholder is sufficient and
no credential is supplied to the image build or runtime container.

```sh
docker build --check --file linux/Dockerfile .
docker build --check --file windows/Dockerfile .

docker build --file linux/Dockerfile --tag atrinik-linux-build .
docker build --file linux/Dockerfile \
  --platform linux/amd64 \
  --target classic-validation \
  --tag atrinik-classic-validation .
docker build --file linux/Dockerfile \
  --platform linux/amd64 \
  --target classic-final \
  --tag atrinik-classic-build .
docker build --file windows/Dockerfile \
  --build-arg LLVM_BUILD_JOBS=2 \
  --build-arg WINDOWS_BUILD_JOBS=2 \
  --tag atrinik-windows-build .
docker build --file windows/Dockerfile \
  --target classic-check \
  --build-arg LLVM_BUILD_JOBS=2 \
  --build-arg WINDOWS_BUILD_JOBS=2 \
  --tag atrinik-windows-check .

docker run --rm atrinik-linux-build clang --version
docker run --rm --user ubuntu --env HOME=/home/ubuntu \
  atrinik-linux-build git lfs version
docker run --rm --user ubuntu --env HOME=/home/ubuntu \
  atrinik-linux-build atrinik-git-lfs-smoke
docker run --rm --user ubuntu --env HOME=/home/ubuntu \
  atrinik-linux-build gh version
docker run --rm --user ubuntu --env HOME=/home/ubuntu \
  --env GH_TOKEN=unused atrinik-linux-build gh extension list
docker run --rm --user ubuntu --env HOME=/home/ubuntu \
  atrinik-linux-build gh stack --version
docker run --rm --user ubuntu --env HOME=/home/ubuntu \
  atrinik-linux-build gh stack --help
docker run --rm --user ubuntu --env HOME=/home/ubuntu \
  atrinik-linux-build sha256sum \
  /home/ubuntu/.local/share/gh/extensions/gh-stack/gh-stack
docker run --rm atrinik-linux-build actionlint --version
docker run --rm atrinik-linux-build devcontainer --version
docker run --rm atrinik-linux-build go version
docker run --rm atrinik-linux-build rustc --version
docker run --rm atrinik-linux-build buf --version
docker run --rm atrinik-linux-build protoc --version
docker run --rm atrinik-linux-build protoc-gen-go --version
docker run --rm atrinik-linux-build protoc-gen-prost --version
docker run --rm atrinik-linux-build node --version
docker run --rm atrinik-linux-build pnpm --version
docker run --rm atrinik-classic-build clang --version
docker run --rm atrinik-classic-build cmake --version
docker run --rm --user ubuntu --env HOME=/home/ubuntu \
  atrinik-classic-build git lfs version
docker run --rm --user ubuntu --env HOME=/home/ubuntu \
  atrinik-classic-build atrinik-git-lfs-smoke
docker run --rm atrinik-classic-build ccache --version
docker run --rm atrinik-classic-build dxc --version
docker run --rm atrinik-classic-build spirv-cross --help
docker run --rm atrinik-classic-build \
  sh -c 'test -f /usr/share/vulkan/icd.d/lvp_icd.json && \
    test -f /usr/share/vulkan/icd.d/dzn_icd.x86_64.json && \
    VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.json \
      xvfb-run -a vulkaninfo --summary'
docker run --rm atrinik-linux-build \
  atrinik-sdl3-mixer-probe \
  /usr/local/share/atrinik/audio/opus-probe.opus
docker run --rm atrinik-linux-build \
  syft dir:/ --override-default-catalogers sbom-cataloger -o table
docker run --rm atrinik-windows-build \
  x86_64-w64-mingw32-clang --version
docker run --rm --user vscode atrinik-windows-build ssh -V
docker run --rm --user vscode atrinik-windows-check \
  x86_64-w64-mingw32-clang --version
```

Run the pinned full Classic contract from this repository root, substituting
isolated absolute paths for the source checkout and cache:

```sh
classic_source=/absolute/path/to/atrinik-classic
classic_cache=/absolute/path/to/empty-classic-ccache
install -d -m 1777 "${classic_cache}"
docker run --rm \
  --user "$(id -u):$(id -g)" \
  --env CCACHE_DIR=/cache/ccache \
  --env HOME=/tmp/classic-home \
  --volume "$(pwd):/image-source:ro" \
  --volume "${classic_source}:/workspace" \
  --volume "${classic_cache}:/cache/ccache" \
  --workdir /workspace \
  atrinik-classic-build \
  /image-source/tools/validate-classic-check.sh /workspace
```

Before building or publishing a Classic Check image, verify the immutable
consumer coordinates and every release asset declared by its client and server
locks. The command uses the authenticated GitHub CLI for read-only release
metadata and fails before any candidate image is published when a tag, commit,
asset URL, or SHA-256 digest is missing or mismatched:

```sh
GH_TOKEN="${GH_TOKEN:?Set a read-only GitHub token}" \
  python3 tools/verify_classic_check_dependencies.py \
    /absolute/path/to/atrinik-classic windows/classic-check-toolchain.json
```

The `classic-final` target is a separate, amd64-only CI contract rather than a
trimmed development image. It starts from the same digest-pinned Ubuntu 26.04
base, bootstraps exact locked CA and TLS runtime packages, and resolves all
packages from the timestamp in
[`classic-toolchain.json`](classic-toolchain.json). Direct
package versions are locked in
[`classic-packages.lock`](classic-packages.lock). The image contains GCC,
CMake/Ninja, Python/gcovr, Check, ccache, and the union of native dependencies
needed by the Classic client and server. SDL3_mixer and its codec closure retain
the checksum-pinned source and nested SPDX inventory used by the development
image.

The same public `classic-build` image now carries the qualified DXC release and
SPIRV-Cross source snapshot described by
[`classic-shader-toolchain.json`](classic-shader-toolchain.json). Their
checksum-verified executables are available as `dxc` and `spirv-cross`, with
the upstream license files under `/usr/local/share/licenses`. The direct
Lavapipe, Vulkan, and Xvfb runtime packages are locked in
[`classic-packages.lock`](classic-packages.lock), so a released immutable
Classic digest can serve both the shader-producing build and fork-safe GPU
coverage jobs. The Classic consumer must update its separate workflow to pin
that released digest; this image change does not rewrite consumer source.

The public Linux and Classic images also carry the Mesa Dozen Vulkan runtime
described by [`classic-vulkan-toolchain.json`](classic-vulkan-toolchain.json).
Mesa 26.0.8 is built once from its checksum-pinned source archive with only
the Wayland/D3D12 Vulkan path enabled; the build-only package closure is
recorded in [`classic-vulkan-packages.lock`](classic-vulkan-packages.lock) and
the source provenance in
[`classic-vulkan-toolchain.spdx.json`](classic-vulkan-toolchain.spdx.json).
Only those two custom-built artifacts—`/usr/lib/x86_64-linux-gnu/libvulkan_dzn.so`
and `/usr/share/vulkan/icd.d/dzn_icd.x86_64.json`—enter the runtime images
from the Mesa build stage. CI continues to select Lavapipe explicitly through
Xvfb. A WSLg consumer can
select Dozen after providing `/dev/dxg`, `/usr/lib/wsl`, and the WSLg runtime
mounts plus its adapter name:

```sh
docker run --rm --gpus=all \
  --device=/dev/dxg \
  --volume /usr/lib/wsl:/usr/lib/wsl:ro \
  --volume /mnt/wslg:/mnt/wslg:ro \
  --env DISPLAY= \
  --env WAYLAND_DISPLAY=wayland-0 \
  --env XDG_RUNTIME_DIR=/mnt/wslg/runtime-dir \
  --env LD_LIBRARY_PATH=/usr/lib/wsl/lib \
  --env GALLIUM_DRIVER=d3d12 \
  --env MESA_D3D12_DEFAULT_ADAPTER_NAME=NVIDIA \
  --env VK_DRIVER_FILES=/usr/share/vulkan/icd.d/dzn_icd.x86_64.json \
  atrinik-classic-build vulkaninfo --summary
```

The adapter name is deliberately consumer-supplied; non-WSLg CI never selects
an NVIDIA device. The image validator runs the existing Lavapipe/Xvfb probe
and runs the Dozen probe only when all WSLg mounts/libraries and the consumer
adapter variable are present.

Classic runs as the unprivileged `ubuntu` user by default. `/cache/ccache` is a
mode-1777 mount contract so CI can run with its own numeric UID and persist the
directory without granting root. Consumers must still select ccache explicitly
with `-DCMAKE_C_COMPILER_LAUNCHER=ccache`; `CCACHE_DIR` alone does not activate
compiler caching. Persistent reuse must keep that numeric UID stable because
ccache's nested directories are owner-writable; if the runner UID changes,
discard or reinitialize the cache instead of sharing it across UIDs. The image
smoke target proves a repeated compilation hits the cache, validates every
locked direct package and tool version, checks the native
`pkg-config` surface, decodes the bundled Opus fixture, and inspects the image
plus nested dependency inventory in one SPDX 2.3 scan. The attached BuildKit
SBOM inventories discoverable image packages; the bundled
`/usr/local/share/atrinik/audio-toolchain.spdx.json` is the authoritative source
inventory for statically linked SDL3_mixer and codecs. Pull-request validation
then runs representative client and server configure-build-test-coverage
commands against the exact Classic revision recorded in the inventory as a
non-root runner UID.

Every non-candidate Classic publication updates `latest`, `ubuntu-26.04`, and
`sha-<commit>`. A semantic-release tag also publishes the matching `X.Y.Z` tag,
with BuildKit provenance and an attached SBOM. Consuming workflows should pin
the digest, never a rolling tag. To update that pin:

1. Update the matching Ubuntu base digest and snapshot value in both
   `linux/Dockerfile` and `classic-toolchain.json`, refresh the exact direct
   versions in `classic-packages.lock`, and update the tool versions, shader
   coordinates in `classic-shader-toolchain.json`, Mesa Dozen source
   coordinates in `classic-vulkan-toolchain.json`, the Vulkan build lock, and
   pinned Classic validation commit in `classic-toolchain.json`.
2. Build `classic-validation` and `classic-final`, run the repository checks,
   and compare compressed image size plus local client/server timings with the
   prior digest.
3. Before merge, dispatch `Publish Linux build image` on the reviewed head with
   `candidate_only` enabled. Resolve the immutable digest from
   `ghcr.io/atrinik/classic-build:candidate-sha-<commit>` and put that digest in
   the consuming review branch, including it in the ccache invalidation key.
4. On clean equivalent runners with the digest absent, time the first digest
   pull plus container startup. Without removing it, pull and start the same
   digest again to measure the warm local layer cache. Run the apt-based and
   image-based client/server jobs, record total and setup/build/test timings
   plus ccache statistics in
   [`classic-benchmark.md`](classic-benchmark.md), and attach the comparison to
   both reviews.
5. After the evidence passes review, merge through semantic-release and wait
   for both publisher workflows. Record the new versioned digest, rerun the
   image smoke against it, and compare its embedded tool inventories, package
   lock, and source checksums with the candidate before updating the consumer.
   The manifest digests themselves will differ because revision labels and
   provenance describe different builds. Only then remove superseded apt or
   prefix-cache setup.

The package snapshot is deliberately fail-closed: changing the snapshot or a
locked version requires a reviewed inventory update. The initial CA/TLS
bootstrap already uses the signed snapshot metadata and package hashes; only
TLS peer verification is temporarily disabled because the minimal base has no
CA bundle. After installing the exact locked TLS closure, a verified HTTPS
snapshot update must pass before any remaining package is installed. Snapshot
sources disable metadata expiry so the fixed timestamp remains rebuildable;
APT still verifies its signed metadata and package hashes.

The broad Linux image installs the official GitHub CLI 2.97.0 archive, pinned
by its published SHA-256, as the sole `gh` executable. It also installs the
official `github/gh-stack` extension v0.1.0 for the non-root `ubuntu` user with
`gh extension install github/gh-stack --pin v0.1.0`. The image validates the
extension's pinned manifest, ordinary `gh stack` dispatch, help output, and
the attested `linux-amd64` binary SHA-256
`358552dd7dce0a46ce153fe196270cec482b84f080947890aad4061a8d44bc0b`.
Both projects are MIT licensed; their pinned license texts are installed under
`/usr/local/share/licenses/`.

The upstream release attestation ties `github/gh-stack`'s
`.github/workflows/release.yml`, `refs/tags/v0.1.0`, and source commit
`a1b4a3d4d0bcde9ec3a78ab99b2d63af121857a9` to that asset digest. Pull-request
validation verifies those coordinates with the trusted runner's
`gh attestation verify` after the image build. The repository token is never
passed into the review-built container. No GitHub credential enters the
Dockerfile, build arguments, image layers, or published image. Upgrades require
reviewed version, checksum, source, license, and attestation changes; do not run
`gh extension upgrade stack --force` as a runtime substitute.

The Linux image includes the pinned replacement toolchains recorded in
[`toolchains.json`](toolchains.json): Go, Rust/rustup, Protobuf/protoc, Buf,
Node.js, pnpm, Syft, and Trivy. pnpm is installed globally with npm.
`/opt/node` belongs to the `ubuntu` user, so while it keeps UID 1000 it can
install new global npm packages without sudo; the preinstalled pnpm and Dev
Containers CLI stay root-owned. Node.js 26 no longer bundles Corepack, so the
image has no `corepack` command; use the preinstalled pnpm. The image also
includes Clang 23.1.3 with compiler-rt, LLD, LLVM, clangd, clang-tidy,
actionlint, the GitHub CLI, the OpenSSH client, and the standalone Dev
Containers CLI. Standard `zip`/`unzip` archive tooling is
present for deterministic cross-platform release assembly. SDL3, SDL3_image,
SDL3_ttf, Vulkan diagnostics, and a pinned source build of SDL3_mixer support
Rust client, editor, and renderer development. SDL3_mixer provides built-in
WAV, stb_vorbis, and dr_mp3 decoders plus Opus through statically linked,
checksum-pinned libogg, libopus, and libopusfile. MIDI and module decoders are
intentionally unavailable. Mesa's software Vulkan implementation and Xvfb
provide repeatable offscreen and SDL window validation without a physical GPU
or display. Interactive windows still require display forwarding. Native
Windows D3D12 validation runs on Windows runners rather than pretending the cross-build
image is a Windows runtime. The image's ccache directory
defaults to writable container-local storage under `/tmp`; CI can override
`CCACHE_DIR` with a persistent cache. The Windows image provides the same SDL3
family and decoder contract through the LLVM MinGW UCRT sysroot and the same SDL3_mixer source build.
The codec libraries are linked into `SDL3_mixer.dll`, so packaged clients need
no `libogg`, `libopus`, or `libopusfile` DLLs. The LLVM compiler-rt and UCRT runtime contract replaces the former GCC/libssp
closure. Cross-object inspection enforces the declared import lists. The image also
includes the OpenSSH client and exports LLVM's compiler-driver directory in
`PATH` for both interactive and non-interactive commands, including Debian
login shells for both `root` and `vscode`.

[`audio-toolchain.json`](audio-toolchain.json) is the machine-readable codec
inventory. It records every version, immutable source revision or release URL,
SHA-256 checksum, license, linkage choice, decoder, fixture checksum, and the
exact Windows import contract. The matching
[`audio-toolchain.spdx.json`](audio-toolchain.spdx.json) records SDL3_mixer and
all three statically linked codec packages in SPDX 2.3 form, because a scanner
cannot infer static source dependencies from the resulting shared library.
All five image variants carry the inventory and SBOM under
`/usr/local/share/atrinik/`; Syft's nested-SBOM cataloger incorporates those
packages in whole-image SBOM output.

Both Dockerfiles compile the same no-device decoder probe for their image
variants. Linux validation runs it during the image build, enumerates the
required `WAV`, `STBVORBIS`, `DRMP3`, and `OPUS` decoders, rejects MIDI and
module decoders, fully decodes the bundled Opus fixture, and rejects empty PCM.
The Windows image puts `atrinik-sdl3-mixer-probe.exe` and the fixture under the
LLVM MinGW prefix so a clean native Windows package test can copy and run the identical
contract without installing codecs separately. The cross-build cannot execute a
Windows binary, so its image validation instead compiles the probe and verifies
the exact imports of the self-contained `SDL3_mixer.dll`; native execution
belongs on a Windows runner.

VS Code's Dev Containers extension automatically forwards a running host SSH
agent into either container. Add private keys to the host agent with `ssh-add`,
then use `ssh-add -l` in the opened container to confirm that its identities are
available. The images intentionally do not copy or mount the host's private key
files. SSH host configuration and `known_hosts` remain container-local.

The general Windows image builds the pinned LLVM 23.1.3 compiler, UCRT sysroot,
and dependency stack. Its `classic-check` target starts again
from the pinned base and copies only the completed LLVM compiler/sysroot,
ccache, client DLL closure, and host-side tools used by
Classic Check. It intentionally excludes LLVM source/build caches, the embedded
Windows Python SDK/runtime, and native Linux worldmaker dependencies required
only by server packaging. The exact included and excluded contract is recorded
in [`windows/classic-check-toolchain.json`](windows/classic-check-toolchain.json),
while the audio inventory and SPDX document are present unchanged in both
images.

Pull-request validation is deliberately private-package-free so fork-controlled
code never receives a GHCR read token or the private baseline image. It uses
image-specific GitHub Actions caches, exports the general image cache-only, and
loads the Classic Check target for its full smoke, cross-build, and native
Windows execution. A separate same-repository branch-push/dispatch workflow
authenticates to GHCR, restores the published inline cache, repeats the exact
candidate smoke and native tests, and publishes the size/pull measurements.
Release builds first publish immutable general and Classic SHA candidates with
inline cache metadata, smoke the exact Classic repository digest, and execute
its staged bundle on `windows-2025`. Only then does a separate promotion job
move the rolling and version aliases, with the general aliases promoted last.
Max-mode Actions caches are also retained for both targets; Actions-cache export
failures are non-fatal because publishing usable images is more important than
preserving an optimization.

The performance check compares the currently pinned Classic image with the
immutable candidate digest on a GitHub-hosted Ubuntu runner. Compressed sizes
come from a local OCI registry. Four counterbalanced cold/warm pull trials per
image alternate order evenly and each use a fresh Docker-in-Docker daemon
against that registry to remove GHCR network variance and daemon-layer reuse;
every trial averages five container starts. The artifact records raw samples,
checkout/head/base source coordinates, manifest digests, runner metadata, and
medians. The pinned image's first and warm GHCR pulls are also recorded, and
the JSON plus Markdown evidence is retained as the
`classic-check-image-measurements` workflow artifact for 30 days.

Pull requests build each image whose inputs changed. Linux validation also
runs actionlint over the repository workflows in a dedicated validation stage.
Windows validation checks that ccache, the Clang compiler, and the CMake wrapper
are directly discoverable through the image's default `PATH`, cross-builds and
stages every native test in the pinned Classic Check contract without network
access, and executes the complete bundle on `windows-2025`. Linux Classic
validation builds its smoke/SBOM target, loads the slim final target, and runs
the pinned Classic client and server checks as a non-root user.

## License

The repository's original build configuration and automation are MIT licensed;
see [LICENSE](LICENSE). Software installed into the published images retains
its own upstream license.

## Portable Linux Classic baseline

`portable/Dockerfile` provides `portable-final` for Linux/amd64. It builds the
modern SDL3 family and OpenSSL 3.5 against a digest-pinned Debian 12/glibc 2.36
base and signed package snapshot. Its schema-2 contract records Clang/LLD,
compiler-rt, static LLVM libunwind, and LLVM ELF inspection evidence. The separate contract is
[`portable/contract.json`](portable/contract.json). This target does not change
the canonical Ubuntu coordinator, existing Classic Check, or Windows images.

The canonical DXC payload needs newer glibc than Debian 12. A build-only Ubuntu
stage uses the unchanged shader-toolchain lock to generate the pinned Classic
cohort, compares it with the source's canonical manifest, and records input,
tool, installer and output hashes. Only shader data and notices cross into
Debian. Consumers must verify the exact source commit and every shader input,
then pass `/opt/atrinik-portable/shaders` as `ATRINIK_GPU_SHADER_DIRECTORY`.
Changed source inputs require a reviewed image update; the consumer check fails
rather than silently regenerating with a different compiler.

The image exposes its contract, actual tool/package versions, Debian source
coordinates, source archives, notices, `compiler-evidence.json`, and
shader-generation record under
`/opt/atrinik-portable`. Schema 2 compiler evidence requires canonical paths,
versions and hashes for every selected LLVM utility, including independent
`compiler` (`clang`) and `cxx_compiler` (`clang++`) records plus `llvm-ar` and
`llvm-ranlib`; incomplete earlier evidence is rejected. Consumers rehash these
identities before building and publication.

`installed.json.build_tools` separately seals CMake, Ninja and pkgconf with schema 1,
fixed `/usr/bin/cmake`, `/usr/bin/ninja` and `/usr/bin/pkgconf` paths,
canonical executable paths, SHA-256 hashes, byte sizes,
executable status and complete version stdout. Its first lines agree with the
existing installed tool version strings. The consumer verifies all three protected
root-owned executables through open descriptors before any version probe and
fences their resolution, bytes and file identity around configure and build.
The mandatory `pkg_config` role also supplies the installed tool version string,
inventory module-version queries, and consumer/smoke/curl package probes through
the same admission and execution fences. Module versions and feature selections
retain their existing contract.
Every directory component must be protected, and these fixed Debian executable
and metadata paths must not contain symlinks.
SDKs without all three producer identities require a rebuild. This check trusts the
producer OS, dynamic libraries and CMake modules; it does not attest the full
transitive execution environment.
It binds the installed executables used by the later consumer; earlier library
builds remain part of trusted SDK production and are not historical execution
attestations.

Released SDK inventory adoption also requires the separate hosted filesystem
qualification in [`tools/RELEASED_SDK_INVENTORY.md`](tools/RELEASED_SDK_INVENTORY.md).
Its schema-2 receipt reconciles lost Docker start responses during fenced cleanup:
execution is `true` when proven, `false` before an attempt, and `null` when the
attempt remains unresolved. Successful qualification still requires the accepted
start response, complete filesystem equality and owned cleanup. The separate
schema-1 acquisition container remains unstarted.

Shared application libraries live under `/usr/local`; Debian packages provide
the baseline transitive libraries. Compiler flags use
`-march=x86-64 -mtune=generic`. Verification checks actual ELF dependency
providers, versioned symbols, loader relocations and CPU notes, plus device-free
image/font decoding, audio decoding and OpenSSL provider loading. The
Vulkan, X11-XCB and D-Bus loaders receive the same recursive ABI and source
checks as linked dependencies. FDO dlopen notes are parsed independently of GNU
CPU properties for compatibility with Debian 12 binutils. X11 is the supported
display backend; host graphics drivers stay external. Native Wayland is not
enabled. A Wayland desktop requires an XWayland display route, which remains
subject to parent integration qualification. SDL Steam user storage is
unsupported by this Classic target; its exact SDL feature/provider declaration
is recorded as excluded in the contract.
Unused OpenGL/OpenGL ES backends are disabled so Debian Mesa driver packages are
not pulled into this Classic SDL_GPU build target.

Automatic PR CI explicitly selects `Portable Classic image`, builds/checks the
Dockerfile without registry credentials, runs non-root smoke, and compiles and
tests the exact Classic consumer offline in the baseline image. `Required
checks` fails for any selected missing, skipped, cancelled or failed portable
job. The consumer artifact retains source, compiler, test and ELF evidence.
These container checks do not qualify hardware gameplay, audible playback or
relocation across the final Ubuntu/Debian distribution matrix.

After an authorized maintainer merge and semantic release, the Linux publisher
validates this target and consumer before release aliases move. It publishes
`classic-portable-build:sha-COMMIT` with SBOM/provenance, then promotes that exact
digest to `latest`, `debian-12` and the semantic version. Recover a partial
promotion by rerunning the failed job from the same workflow run. The `candidate_only` dispatch qualifies and publishes the same portable target
under `candidate-sha-COMMIT`, preserving every consumer gate and skipping aliases. A dispatch,
registry push, merge or release is a separate publication action; PR CI performs
none of them. Consumers select only the actual published immutable manifest
digest and retain producer-run/source coordinates.

Redistributors must retain the pinned source archives, notices, build recipes,
and Debian source coordinates and satisfy the corresponding-source and LGPL
replacement/relinking obligations in the contract. Authored game media remain
`content@main`, resources and sound inputs owned by their respective repositories.

### Classic curl resolver

The broad and slim Linux images install curl 8.18.0 and c-ares 1.34.6 in
`/usr/local`; the existing system OpenSSL 3.5.5 remains the TLS provider.
CMake and pkg-config use the installed headers and libraries there, and
`ldconfig` registers `libcurl.so.4` and `libcares.so.2`. System curl packages
remain recorded in the package lock for reproducibility; they are not the
Classic application's selected resolver provider.

The portable Debian image rebuilds security-patched Debian curl
`7.88.1-10+deb12u15` with LLVM and c-ares 1.34.6, preserving its existing
features including LDAP/LDAPS, RTMP, SCP and SFTP. Its source/build policy is
`portable/curl-toolchain.json`, with `portable/build-curl.py`,
`portable/curl_evidence.py` and `portable/curl-runtime-probe.c` retaining
configuration and provider evidence.
The c-ares source pins come from `classic-curl-toolchain.json`, so changes to
that file select portable validation alongside the other affected images.
The broad and slim images retain curl 8.18.0 with their existing LDAP/LDAPS
and RTMP exclusions.
Portable validation and publication require the loaded candidate's own
`curl_evidence.py` public-CA probe before the offline consumer and publication.
It verifies the pinned Classic CA bundle against `https://curl.se/` with normal
peer and hostname checks, rejects an unrelated CA, and records JSON evidence.

Both LLVM Windows images retain curl 8.21.0 in the standard shared target
prefix, add `libcares-2.dll` to that runtime directory, and explicitly pin
OpenSSL 3.5.5. The source pins are in `classic-curl-toolchain.json`. LDAP/LDAPS and RTMP are
excluded explicitly; HTTP/TLS, HTTP2, compression, PSL and IDN remain supported.
The generated curl configuration is retained in `share/atrinik/curl` and
`atrinik-verify-classic-curl` rejects threaded resolver macros: ASYNCHDNS and
a non-null c-ares version alone are insufficient for a pure c-ares backend.

Producer build checks establish the selected source and resolver configuration.
Activation additionally requires actual stalled-DNS cancellation through easy,
multi and global cleanup, HTTP/TLS including the public CA bundle, Classic
QUIC, and Linux ELF / Windows DLL closure checks against the immutable image.
Linux cross-build success does not establish native Windows execution.

Classic producer qualification runs the real library cancellation helper with
witnessed stalled DNS and HTTP, then verifies the pinned Classic public CA bundle
against `https://curl.se/`. Both Linux variants run these checks before candidate
or release publication. Windows candidates stage the portable helper probe and
native QUIC test with their resolved DLL closure; validation, measurement and
release pipelines execute all eight native tests with process deadlines and
verify actual public TLS before alias promotion. `tools/curl-probe` is explicitly
GPL-2.0-or-later, matching the linked Classic library; its sources and Classic
license/source coordinates accompany the native qualification bundle.

The Windows producer and native qualification bundle retain the exact c-ares
1.34.6 MIT notice, including its named copyright holders. The Windows inventory
pins its upstream source, installed path and checksum.

Windows smoke prepares and validates the GPU shader cohort through the pinned
Classic `tools/ci/prepare_gpu_shaders.sh` workflow before its offline LLVM cross-build.
The container consumes generated artifacts, so host shader-tool binaries do not
become container ABI dependencies.
