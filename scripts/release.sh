#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# The shell steps of the release workflow (decisions #305, #310), one subcommand per step: `scripts/release.sh <step>`, run from the repository root.
# The release workflow and its pull-request dry run (release-dry-run.yml) both call these, so the dry run runs the very lines the release runs.
# Inputs come from the environment: IMAGE (repository, no tag), TAG (v + version), VERSION, REVISION (commit SHA), DIGEST (index digest).
# Outputs go to $GITHUB_ENV and $GITHUB_OUTPUT.
# A release tag is never deleted or moved, also not when the release is withdrawn: a backup loads only with the release that made it (docs/operators.md).
set -euo pipefail

PLATFORMS="amd64 arm64"
# The staging registry on the runner that the image is pushed to before the registry (see push). Both workflows start it.
STAGE=localhost:5000/witan-stage

die() {
  echo "$*" >&2
  exit 1
}

# Node's name for a Docker architecture: the native modules' packages and process.arch use it.
node_arch() { case "$1" in amd64) echo x64 ;; *) echo "$1" ;; esac; }

# The labels every platform of the image carries (decision #306). Reads the label map as JSON on stdin; $1 names the image for the message.
check_labels() {
  jq -e --arg v "$VERSION" --arg r "$REVISION" '
      .["org.opencontainers.image.version"] == $v
      and .["org.opencontainers.image.revision"] == $r
      and .["org.opencontainers.image.source"] == "https://github.com/witanprotocol/witan"
      and .["org.opencontainers.image.licenses"] == "Apache-2.0"
      and (.["org.opencontainers.image.title"] | length > 0)
      and (.["org.opencontainers.image.description"] | length > 0)' >/dev/null \
    || die "The labels of $1 are wrong (want version $VERSION, revision $REVISION, source, licenses, title, description)."
}

# An annotated tag of this server's version on a commit that is on main. The tagged workflow file runs this check, so it stops honest mistakes;
# the owner's `v*` tag ruleset is the control against anyone else.
check_tag() {
  local pkg_version
  pkg_version="$(node -p "require('./packages/server/package.json').version")"
  [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
    || die "The tag '$TAG' is not a version tag (vMAJOR.MINOR.PATCH, optionally with a pre-release part)."
  [ "$TAG" = "v$pkg_version" ] \
    || die "The tag '$TAG' does not match the server package version '$pkg_version' (packages/server/package.json). Nothing was built."
  [ "$(git cat-file -t "refs/tags/$TAG" 2>/dev/null)" = tag ] \
    || die "The tag '$TAG' is a lightweight tag. A release tag is annotated (git tag -a)."
  git merge-base --is-ancestor HEAD origin/main || die "The tagged commit is not on main. A release is only ever built from main."
  echo "VERSION=$pkg_version" >>"$GITHUB_ENV"
}

# A published tag is never overwritten. Only the registry saying the tag does not exist, or refusing access to it, lets the release go on; any other
# error (5xx, 429, a timeout) stops it. GHCR answers a package that does not exist yet (the first push) with a refused pull token ("denied",
# "403 Forbidden"), never "not found", and does not tell missing from out of reach. Counting a refusal as absent cannot overwrite a tag: a token
# that cannot pull the package cannot push to it either, so the push then fails before anything is published.
# Anything under the tag stops the release. A complete index (amd64 and arm64) is a published release; anything else, such as the single platform
# manifest a failed push leaves, is said to be partial, so the owner deletes it in the registry rather than bumping the version.
refuse_published() {
  local out platforms
  if out="$(docker buildx imagetools inspect "$IMAGE:$TAG" --format '{{ json .Manifest }}' 2>&1)"; then
    platforms="$(jq -r 'if (.manifests | type) == "array"
        then [.manifests[].platform | select(.os == "linux") | .architecture] | sort | join(",")
        else "none, a single image manifest, not an index" end' <<<"$out" 2>/dev/null)" || platforms=unreadable
    if [ "$platforms" = "amd64,arm64" ]; then
      die "$IMAGE:$TAG already exists. A published tag is never overwritten."
    fi
    die "$IMAGE:$TAG exists but is not a complete release image (linux platforms: ${platforms:-none}), as a failed push leaves it. A published tag is never overwritten, so nothing was built: delete that version in the registry, then re-run."
  fi
  if grep -qiE 'not found|manifest unknown|name unknown|denied|403 Forbidden' <<<"$out"; then
    echo "$IMAGE:$TAG is not published yet."
  else
    echo "$out" >&2
    die "Could not tell whether $IMAGE:$TAG is already published (the registry answered as above). Nothing was built; re-run the job."
  fi
}

# The containerd image store lets one local image hold both platforms, so the image that is checked is the image that is pushed.
containerd_store() {
  echo '{"features":{"containerd-snapshotter":true}}' | sudo tee /etc/docker/daemon.json >/dev/null
  sudo systemctl restart docker
  docker info --format '{{ .DriverStatus }}' | tee /dev/stderr | grep -q 'io.containerd.snapshotter'
}

build() {
  docker buildx build --platform linux/amd64,linux/arm64 --load \
    -f packages/server/Dockerfile \
    --build-arg WITAN_VERSION="$VERSION" --build-arg WITAN_REVISION="$REVISION" \
    -t "$IMAGE:$TAG" .
}

# Before the push, on each platform of the local image: its labels (read from a created container, which carries the image's labels, because this
# Docker's `image inspect` has no --platform), and the native modules load under that platform (arm64 runs under QEMU).
check_local() {
  local p cid labels arch
  for p in $PLATFORMS; do
    cid="$(docker create --platform "linux/$p" "$IMAGE:$TAG")"
    labels="$(docker inspect --format '{{ json .Config.Labels }}' "$cid")"
    docker rm "$cid" >/dev/null
    check_labels "the local linux/$p image" <<<"$labels"
    arch="$(docker run --rm --platform "linux/$p" --entrypoint node "$IMAGE:$TAG" \
      -e "require('@node-rs/argon2'); require('onnxruntime-node'); process.stdout.write(process.arch)")"
    [ "$arch" = "$(node_arch "$p")" ] || die "The linux/$p image ran as $arch, not $(node_arch "$p")."
    echo "linux/$p: labels ok, native modules load ($arch)."
  done
}

# Publish the checked image under the tag in one tag write, then prove the registry holds it: its index digest is the local image's id (the containerd
# store's id is the index digest) and it holds exactly amd64 and arm64. Outputs the index digest and each platform's manifest digest.
# This Docker (28.0) pushes each manifest of an index to the tag, the platform manifests before the index. GHCR refuses the second write to the
# tag of a package that the same push created (403), which left a single platform manifest under the tag. So `docker push` only goes to the
# staging registry on the runner (STAGE, started by the workflow), which takes those writes; `imagetools create` then copies the checked index
# from there: blobs, platform and attestation manifests by digest, and the index, unchanged, to the tag in one write.
# The tag is published once `imagetools create` returns, and a re-run refuses a published tag, so the read-back is retried on a transient registry
# error. Only reading is retried: a wrong digest or platform list still fails at once.
push() {
  local manifest index platforms local_id staged p d outputs i
  local_id="$(docker image inspect "$IMAGE:$TAG" --format '{{ .Id }}')"
  [[ "$local_id" =~ ^sha256:[0-9a-f]{64}$ ]] || die "Unexpected local image id '$local_id'."
  docker tag "$IMAGE:$TAG" "$STAGE:$TAG"
  docker push "$STAGE:$TAG"
  staged="$(docker buildx imagetools inspect "$STAGE:$TAG" --format '{{ json .Manifest }}' | jq -r .digest)"
  [ "$staged" = "$local_id" ] || die "The staged image $staged is not the image that was checked ($local_id). Nothing was published."
  docker buildx imagetools create --tag "$IMAGE:$TAG" "$STAGE@$local_id"
  for i in 1 2 3 4 5; do
    manifest="$(docker buildx imagetools inspect "$IMAGE:$TAG" --format '{{ json .Manifest }}')" && break
    [ "$i" -lt 5 ] || die "Could not read back $IMAGE:$TAG from the registry after the push (the registry answered as above). The tag is probably published: check it in the registry before re-running, because a re-run refuses a published tag."
    sleep 5
  done
  index="$(jq -r .digest <<<"$manifest")"
  [[ "$index" =~ ^sha256:[0-9a-f]{64}$ ]] || die "Unexpected digest '$index'."
  platforms="$(jq -r '[.manifests[].platform | select(.os == "linux") | .architecture] | sort | join(",")' <<<"$manifest")"
  [ "$platforms" = "amd64,arm64" ] || die "The pushed image holds '$platforms', not amd64 and arm64."
  [ "$local_id" = "$index" ] || die "The pushed image $index is not the image that was checked ($local_id)."
  outputs="digest=$index"$'\n'
  for p in $PLATFORMS; do
    d="$(jq -r --arg a "$p" '.manifests[] | select(.platform.os == "linux" and .platform.architecture == $a) | .digest' <<<"$manifest")"
    [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]] || die "Unexpected linux/$p manifest digest '$d'."
    outputs+="digest-$p=$d"$'\n'
  done
  printf '%s' "$outputs" >>"$GITHUB_OUTPUT"
  printf '%s' "$outputs"
}

# After the push, from the registry: the labels of both platforms of the pushed index.
check_pushed() {
  local images p
  images="$(docker buildx imagetools inspect "$IMAGE@$DIGEST" --format '{{ json .Image }}')"
  for p in $PLATFORMS; do
    jq --arg p "linux/$p" '.[$p].config.Labels' <<<"$images" | check_labels "the pushed linux/$p image"
  done
  echo "The pushed image's labels are right on both platforms."
}

# Each SBOM describes its own platform: it lists that platform's argon2 binary package and not the other's.
check_sboms() {
  local p q file has
  for p in $PLATFORMS; do
    file="sbom-$p.spdx.json"
    for q in $PLATFORMS; do
      has="$(jq --arg n "@node-rs/argon2-linux-$(node_arch "$q")-gnu" 'any(.packages[]; .name == $n)' "$file")"
      [ "$has" = "$([ "$p" = "$q" ] && echo true || echo false)" ] || die "$file does not describe linux/$p (its argon2 binary packages are wrong)."
    done
  done
  echo "Each SBOM lists its own platform's native packages."
}

case "${1:-}" in
  check-tag) check_tag ;;
  refuse-published) refuse_published ;;
  containerd-store) containerd_store ;;
  build) build ;;
  check-local) check_local ;;
  push) push ;;
  check-pushed) check_pushed ;;
  check-sboms) check_sboms ;;
  *) die "usage: scripts/release.sh check-tag|refuse-published|containerd-store|build|check-local|push|check-pushed|check-sboms" ;;
esac
