#!/bin/bash

function usage() {
	cat <<EOF
Usage: $0
    [--version] [--local]

required arguments:
    --version      Specify the version for image
optional arguments:
    --local        Build and tag locally; do not log in or push
EOF
	exit 1
}


function handle_parameters() {
    version=""
    local_build=false
    while [ "$#" -gt 0 ]; do
        case $1 in
        --version )
            if [ -z "${2:-}" ] || [[ "$2" == --* ]]; then
                echo "version is missing"
                usage
            fi
            version="$2"
            shift
            ;;
        --local )
            local_build=true
            ;;
        * )
            echo "unknown option: $1"
            usage
            ;;
        esac
        shift
    done

    if [ "$version" == "" ]; then
        echo "version is missing"
        usage
    fi
}


# ========== Start main script ============

handle_parameters "$@"

image="akeyless/akeyless-csi-provider"
docker_repo="docker.io"
arc='amd64'
os='linux'
versionVar="akeyless.io/akeyless-csi-provider/internal/version.Version=$version"
buildDateVar="akeyless.io/akeyless-csi-provider/go/src/internal/version.BuildDate=$(date -u +%Y%m%d.%H%M%S)"
goVer="github.com/akeylesslabs/akeyless-csi-provider/internal/version.GoVersion=$(go version)"

GOOS=$os GOARCH=$arc CGO_ENABLED=0 go build \
		-ldflags "-w -s -X $versionVar -X $buildDateVar" \
		-o dist/ \
		. || exit $?

echo "Building $image:$version and $image:latest docker images"
docker build --load --build-arg PRODUCT_VERSION="$version" --no-cache \
	-t "$docker_repo/$image:$version" \
	-t "$docker_repo/$image:latest" \
	. || exit $?

if [ "$local_build" = true ]; then
	echo "Local build only; skipping docker login and push"
else
	docker login || exit $?
	echo "Docker login Succeeded"

	# Push both the version tag and latest
	echo "Pushing $docker_repo/$image:$version"
	docker push "$docker_repo/$image:$version" || exit $?
	echo "Pushing $docker_repo/$image:latest"
	docker push "$docker_repo/$image:latest" || exit $?
fi

rm -rf dist/