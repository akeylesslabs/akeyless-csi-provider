#!/bin/bash

function usage() {
	cat <<EOF
Usage: $0
    [--version]

required arguments:
    --version      Specify the version for image    
EOF
	exit 1
}


function handle_parameters() {
    version=""
    until [ -z $1 ]; do
        case $1 in
        --version )
            version="$2"
            shift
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

handle_parameters $*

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
		.

echo "Building $image:$version and $image:latest docker images"
docker build --load --build-arg PRODUCT_VERSION="$version" --no-cache \
	-t "$docker_repo/$image:$version" \
	-t "$docker_repo/$image:latest" \
	.

docker login
echo "Docker login Succeeded"

# Push both the version tag and latest
echo "Pushing $docker_repo/$image:$version"
docker push "$docker_repo/$image:$version" || exit $?
echo "Pushing $docker_repo/$image:latest"
docker push "$docker_repo/$image:latest" || exit $?

rm -rf dist/