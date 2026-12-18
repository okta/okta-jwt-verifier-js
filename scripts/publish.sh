#!/bin/bash -xe

source $OKTA_HOME/$REPO/scripts/setup.sh

# Install required dependencies
yarn global add @okta/ci-append-sha

export PATH="${PATH}:$(yarn global bin)"
export TEST_SUITE_TYPE="build"

REGISTRY="${ARTIFACTORY_URL}/api/npm/npm-topic"
npm config set @okta:registry ${REGISTRY}

if ! yarn build; then
  echo "build failed! Exiting..."
  exit ${TEST_FAILURE}
fi

pushd ./dist

if ! ci-append-sha; then
  echo "ci-append-sha failed! Exiting..."
  exit ${FAILED_SETUP}
fi

### looks like ci-append-sha is not compatible with `yarn publish`
### which expects new-version is passed via command line parameter.
### keep using npm for now
npm config set @okta:registry ${REGISTRY}
if ! npm publish --registry ${REGISTRY}; then
  echo "npm publish failed for $PACKAGE! Exiting..."
  exit ${PUBLISH_ARTIFACTORY_FAILURE}
fi

popd

exit ${SUCCESS}
