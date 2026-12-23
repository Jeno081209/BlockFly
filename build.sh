#!/usr/bin/env bash
# BlockFly 1.7.16：preload-native 幽灵方块飞行（Up/Default/Down + 自动跳 + HUD + 日志/崩溃记录）
# 构建：需要工作区 .tools（clang 21 + NDK r28c sysroot + preloader 1.6.1 头文件与链接桩）。
#       只需一条命令：bash build.sh  → dist/libblockfly.so
set -euo pipefail
VERSION="1.7.16"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WS="$(cd "$ROOT/../.." && pwd)"
OUT="$ROOT/build"; DIST="$ROOT/dist"
SO_NAME="libblockfly.so"
source "$WS/.tools/env.sh" >/dev/null
API="${ANDROID_API:-26}"
SYSROOT_INC="$NDK_SYSROOT/usr/include"
SYSROOT_LIB="$NDK_SYSROOT/usr/lib/aarch64-linux-android/$API"
SYSROOT_LIB_TOP="$NDK_SYSROOT/usr/lib/aarch64-linux-android"
LIBCXX_INC="$SYSROOT_INC/c++/v1"
ARCH_INC="$SYSROOT_INC/aarch64-linux-android"
RT_LIB="$NDK_SYSROOT/libclang_rt.builtins-aarch64-android.a"
UNWIND_LIB="$NDK_SYSROOT/libunwind.a"
PRELOADER_STUB="$WS/.tools/preloader/lib/libpreloader-1.5.16.so"
TARGET="aarch64-linux-android${API}"
CXXFLAGS=(
  --target="$TARGET" --sysroot="$NDK_SYSROOT" -I"$WS/.tools/inc"
  -std=c++20 -fPIC -Os -fvisibility=hidden -fvisibility-inlines-hidden
  -fno-rtti -fno-unwind-tables -fno-asynchronous-unwind-tables
  -fno-stack-protector -fno-exceptions -fmerge-all-constants
  -ffunction-sections -fdata-sections -Wall -Wextra -Wno-unused-parameter
  -isystem"$LIBCXX_INC" -isystem"$ARCH_INC" -isystem"$SYSROOT_INC"
  -I"$WS/.tools/preloader/include"
  -I"$WS/.tools/preloader/third_party/fmt" -I"$WS/.tools/preloader/third_party"
  -DFMT_HEADER_ONLY -I"$ROOT/src"
)
LDFLAGS=(
  --target="$TARGET" -shared -nostdlib -Wl,-z,max-page-size=16384
  -Wl,--hash-style=gnu -Wl,--gc-sections -Wl,--icf=all -Wl,--exclude-libs,ALL
  -L"$SYSROOT_LIB" -L"$SYSROOT_LIB_TOP"
  -Wl,--no-as-needed "$PRELOADER_STUB" -Wl,--as-needed "$UNWIND_LIB"
)
mkdir -p "$OUT" "$DIST"; rm -f "$OUT"/*.o
echo "==> 编译"
for src in "$ROOT"/src/*.cpp; do
  echo "    $src"
  "$CXX" "${CXXFLAGS[@]}" -c "$src" -o "$OUT/$(basename "${src%.cpp}").o"
done
echo "==> 链接"
"$CXX" "${LDFLAGS[@]}" "$SYSROOT_LIB/crtbegin_so.o" "$OUT"/*.o \
  -lc++_static -lc++abi -ldl -llog -lm -lc "${RT_LIB}" "$SYSROOT_LIB/crtend_so.o" \
  -o "$OUT/$SO_NAME"
"$STRIP" --strip-all "$OUT/$SO_NAME"
cp -f "$OUT/$SO_NAME" "$DIST/$SO_NAME"
cp -f "$ROOT/icon.png" "$DIST/icon.png" 2>/dev/null || true
cp -f "$ROOT/manifest.json" "$DIST/manifest.json"
echo "==> 产物 $DIST/$SO_NAME $(stat -c%s "$DIST/$SO_NAME") B sha256 $(sha256sum "$DIST/$SO_NAME" | cut -d' ' -f1)"
