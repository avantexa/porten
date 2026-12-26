# Sourced by image.sh and last-release.sh: crane, which talks to registries
# without a Docker daemon, installed and logged in with REGISTRY_TOKEN to the
# registry of the forge that the job runs for, as the owner of the
# repository. The image is named as the repository is.

REGISTRY=${GITHUB_SERVER_URL#*://}
REGISTRY=${REGISTRY%/}
IMAGE=$REGISTRY/$GITHUB_REPOSITORY
CRANE_VERSION=v0.22.1
CRANE_SHA256=0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0

echo "== install crane"
file=go-containerregistry_Linux_x86_64.tar.gz
# Tried again when it fails: a job's container announces larger segments
# than the way into its runner's pod carries (a bridge of 1500 bytes in a pod
# of 1450), so a download from the Internet stalls, and about one in twenty
# of this one is reset. The checksum below is what makes a retry safe.
curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 --connect-timeout 30 --max-time 300 \
    -o "/tmp/$file" "https://github.com/google/go-containerregistry/releases/download/$CRANE_VERSION/$file"
echo "$CRANE_SHA256  /tmp/$file" | sha256sum -c -
tar -xzf "/tmp/$file" -C /usr/local/bin crane
crane version

echo "== log in to the registry"
echo "$REGISTRY_TOKEN" | crane auth login "$REGISTRY" -u "$GITHUB_REPOSITORY_OWNER" --password-stdin
