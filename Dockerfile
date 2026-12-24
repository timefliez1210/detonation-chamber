# syntax=docker/dockerfile:1
FROM rust:1-slim-bookworm AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml ./
COPY src/ src/
COPY daas/ daas/
COPY tests/ tests/
RUN cargo build --release --bin detonate && strip target/release/detonate

FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        bubblewrap ca-certificates curl git python3 \
    && rm -rf /var/lib/apt/lists/*
# Pi coding agent (the detonation agent)
RUN npm install -g @earendil-works/pi-coding-agent && npm cache clean --force
# Optional Google Antigravity CLI (`agy`) for `--agent antigravity`:
#   docker build --build-arg INSTALL_AGY=1 -t detonate .
# Pinned so eval results are comparable. To upgrade, copy `url` and `sha512` from
# https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/linux_amd64.json
# (and linux_arm64.json).
ARG INSTALL_AGY=0
ARG AGY_RELEASE=1.6.4-4620199824064512
ARG AGY_SHA512_AMD64=ec5844c3130cd78b9ccdb10ec9bf6f6ec960933b4cc3efe7c23c6a80b4635591d2a4b3cc9d8e25c5afe0b60adddca3452cbea67112bade42f09240ad5e1d3272
ARG AGY_SHA512_ARM64=4ccca64dd7eb8aafcc0513350f4d7f3b46c71c2a71751eca329a0c492b4c59fe627d9e741786dcba0fb02c70143747392eb1380573ce0629690868afee409265
RUN if [ "$INSTALL_AGY" = "1" ]; then \
        case "$(dpkg --print-architecture)" in \
            amd64) file=linux-x64/cli_linux_x64.tar.gz; sha="$AGY_SHA512_AMD64" ;; \
            arm64) file=linux-arm/cli_linux_arm64.tar.gz; sha="$AGY_SHA512_ARM64" ;; \
            *) echo "agy: unsupported architecture" >&2; exit 1 ;; \
        esac \
        && curl -fsSL -o /tmp/agy.tar.gz "https://storage.googleapis.com/antigravity-public/antigravity-cli/$AGY_RELEASE/$file" \
        && echo "$sha  /tmp/agy.tar.gz" | sha512sum -c - \
        && tar -xzf /tmp/agy.tar.gz -C /tmp antigravity \
        && install -m 0755 /tmp/antigravity /usr/local/bin/agy \
        && rm /tmp/agy.tar.gz /tmp/antigravity \
        && agy --version; \
    fi
COPY --from=builder /app/target/release/detonate /usr/local/bin/detonate
COPY SKILL.md /opt/detonate/SKILL.md
COPY pi-extension/ /opt/detonate/pi-extension/
WORKDIR /work
# bubblewrap needs unprivileged user namespaces inside the container, e.g.:
#   docker run --rm --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
#     --env-file .env -i detonate --output human < payload.txt
# Hosts that restrict user namespaces through AppArmor (Ubuntu 23.10+, sysctl
# kernel.apparmor_restrict_unprivileged_userns=1) also need: --cap-add SYS_ADMIN
ENTRYPOINT ["detonate"]
