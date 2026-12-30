#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
case "$1" in
 ios)
  SDKROOT=$(xcrun --sdk iphonesimulator --show-sdk-path)
  export SDKROOT IPHONEOS_DEPLOYMENT_TARGET=17.0
  cargo build --locked -p menterelay-simulator --target aarch64-apple-ios-sim --release
  ;;
 android)
  bin="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/28.2.13676358}/toolchains/llvm/prebuilt/darwin-x86_64/bin"
  export CC_aarch64_linux_android="$bin/aarch64-linux-android24-clang"
  export AR_aarch64_linux_android="$bin/llvm-ar"
  export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
  cargo build --locked -p menterelay-simulator --target aarch64-linux-android --release
  ;;
 *) exit 2 ;;
esac
