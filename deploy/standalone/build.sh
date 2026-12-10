# Build one architecture at a time from the repository root.
# Usage: ./deploy/standalone/build.sh [image-tag] [linux/amd64|linux/arm64|linux/arm/v7]
set -euo pipefail
cd "$(dirname "$0")/../.."
TAG="${1:-hotspot-auth:standalone-amd64}"
PLATFORM="${2:-linux/amd64}"
VERSION="${VERSION:-standalone-1.0.0}"
docker build \
  --platform "$PLATFORM" \
  -f deploy/standalone/Dockerfile \
  --build-arg "VERSION=${VERSION}" \
  -t "$TAG" .
echo "built $TAG ($PLATFORM)"
