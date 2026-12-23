// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Jeno081209

// BlockFly（preload-native，Minecraft Bedrock 1.26.60 / 1.26.62 / 1.26.66，arm64-v8a）
//
// 功能：Up / Default / Down 三档"自动垫方块" + 自动跳，HUD 悬浮按钮与模组菜单（中/英）。
//
// 版本支持：地址来自 kProfiles 档案表，安装时按函数体内的深锚点逐字节核对；
//           整套对不上就什么都不挂（fail closed）。新增版本 = 加一行 + 跑 tools/verify_profiles.py。
//
// 结构（与下方分段标题一致）：
//   1 常量与偏移  2 运行时状态  3 内存可读性  4 日志与后台 I/O  5 模块定位与方块判定
//   6 放置与回收  7 材料（按名取块）  8 主 tick  9 自动跳  10 钩子安装  11 HUD/菜单/配置
//
// 改代码前的三条硬性约束（都踩过坑）：
//  1. **Block* 属于某一个世界**，切存档/换世界后立即失效：材料与空气块一律按名从
//     BlockRegistry 取，换世界时作废重取，用前判活。绝不缓存世界里的方块当材料。
//  2. **指针不可信**：解引用前必须过 readable()（映射表带 seqlock，竞态时判不可读）
//     且 Block* 必须 8 字节对齐（blockPtr() 把未对齐值归零）。
//  3. **放置节奏就是安全边界**：tick 里不做阻塞操作（日志/配置交给后台线程）；
//     不把方块垫到玩家头顶；清方块只清"自己那种"，地形归服务端权威。

#include "Language.hpp"

#include <pl/Mod.hpp>
#include <pl/Logger.hpp>
#include <pl/ModMenu.hpp>
#include <pl/memory/Hook.hpp>
#include <pl/Input.hpp>

#include <jni.h>
#include <android/log.h>
#include <signal.h>
#include <ucontext.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

extern "C" { int g_interact = 0; int g_gmCalls = 0; }   // 交互窗口（GameMode 置 1，tick 清零），asm 直接寻址

namespace i18n = blockfly::i18n;

namespace {
using u64 = uint64_t;
using u8 = uint8_t;
using u32 = uint32_t;

// ============================================================ 1. 常量与偏移 ====
// 版本档案：每个受支持的游戏版本一行（RVA 均相对 libminecraftpe.so 基址）。
// 安装时按"锚点函数头字节"逐一核对，**只有整套锚点都对上**的档案才会启用；
// 对不上就什么都不挂（fail closed）并打印实测字节，方便下一版加档案。
//
// 取值来源（全部离线从 lib/<ver>/libminecraftpe.so 取得，签名唯一命中）：
//  · tick / input / getBlock / setBlock / lookup：5 条字节签名在 26.60/26.62/26.66 各唯一命中
//  · tick 另与 RTTI 反查交叉核对（11LocalPlayer 虚表槽 25）
//  · registry = getBlock 越界分支里 `bl` 的目标（BlockRegistry::get，adrp+add+ret）
//  · gm1/2/3 = 8GameMode 虚表槽 2/4/5（仅诊断用，0 = 该版本不装）
// 一套锚点（头 40 字节 + 深 32 字节）。26.70 的函数体改了偏移/立即数，
// 不能再用 26.60-26.66 的深锚点；没给专属锚点的档案沿用旧的一套。
struct Anchors {
    const unsigned char *tickHead, *inputHead, *getBlockHead, *setBlockHead, *lookupHead;
    const unsigned char *tickDeep, *inputDeep, *getBlockDeep, *setBlockDeep, *lookupDeep;
};
struct BuildProfile {
    const char *name;
    u64 tick;       // LocalPlayer vtbl 槽 25
    u64 input;      // 输入构建（自动跳写 bit4）
    u64 getBlock;   // BlockSource::getBlock(BlockPos const&)
    u64 setBlock;   // BlockSource::setBlock(BlockPos const&, Block const&, int)
    u64 lookup;     // BlockRegistry 按名查 BlockType
    u64 registry;   // BlockRegistry::get()
    u64 gm1, gm2, gm3;
    const Anchors *anchors;   // nullptr = 旧版（26.60/26.62/26.66）那一套
};

// ---- 26.70 专属锚点（本机 lib/26.70 逐字节实测；来源：TERMINUS_source 的 26.70 表 + 本机复核） ----
// 26.70 的 RTTI 已剥离，tick 不能再靠 11LocalPlayer vtable 反查；这 5 个函数改用
// 本机库上的逐字节锚点（头 40 + 深 32）整套核对，全部对上才启用。
constexpr unsigned char kTickHead2670[40] = {
    0xE8,0x0F,0x19,0xFC, 0xFD,0x7B,0x01,0xA9, 0xFC,0x6F,0x02,0xA9, 0xFA,0x67,0x03,0xA9,
    0xF8,0x5F,0x04,0xA9, 0xF6,0x57,0x05,0xA9, 0xF4,0x4F,0x06,0xA9, 0xFD,0x43,0x00,0x91,
    0xFF,0xC3,0x09,0xD1, 0x54,0xD0,0x3B,0xD5 };
constexpr unsigned char kInputHead2670[40] = {
    0xFF,0x03,0x04,0xD1, 0xE8,0x4B,0x00,0xFD, 0xFD,0x7B,0x0A,0xA9, 0xFC,0x6F,0x0B,0xA9,
    0xFA,0x67,0x0C,0xA9, 0xF8,0x5F,0x0D,0xA9, 0xF6,0x57,0x0E,0xA9, 0xF4,0x4F,0x0F,0xA9,
    0xFD,0x83,0x02,0x91, 0xA8,0x57,0x40,0xF9 };
constexpr unsigned char kGetBlockHead2670[40] = {
    0xFF,0x03,0x01,0xD1, 0xFD,0x7B,0x01,0xA9, 0xF6,0x57,0x02,0xA9, 0xF4,0x4F,0x03,0xA9,
    0xFD,0x43,0x00,0x91, 0x56,0xD0,0x3B,0xD5, 0xC8,0x16,0x40,0xF9, 0xE8,0x07,0x00,0xF9,
    0x28,0x04,0x40,0xB9, 0x09,0x84,0xC0,0x79 };
constexpr unsigned char kSetBlockHead2670[40] = {
    0xFF,0x43,0x01,0xD1, 0xFD,0x7B,0x01,0xA9, 0xF7,0x13,0x00,0xF9, 0xF6,0x57,0x03,0xA9,
    0xF4,0x4F,0x04,0xA9, 0xFD,0x43,0x00,0x91, 0x57,0xD0,0x3B,0xD5, 0xF3,0x03,0x00,0xAA,
    0xE8,0x16,0x40,0xF9, 0xE8,0x07,0x00,0xF9 };
constexpr unsigned char kLookupHead2670[40] = {
    0xFF,0x83,0x06,0xD1, 0xFD,0x7B,0x14,0xA9, 0xFC,0x6F,0x15,0xA9, 0xFA,0x67,0x16,0xA9,
    0xF8,0x5F,0x17,0xA9, 0xF6,0x57,0x18,0xA9, 0xF4,0x4F,0x19,0xA9, 0xFD,0x03,0x05,0x91,
    0x58,0xD0,0x3B,0xD5, 0xF5,0x03,0x00,0xAA };
constexpr unsigned char kTickDeep2670[32] = {
    0x1F,0x01,0x00,0x71, 0x6C,0x02,0x00,0x54, 0x60,0x62,0x46,0xF9, 0xF5,0x03,0x14,0xAA,
    0x08,0x00,0x40,0xF9, 0x08,0x19,0x43,0xF9, 0x00,0x01,0x3F,0xD6, 0x40,0x01,0x00,0xB4 };
constexpr unsigned char kInputDeep2670[32] = {
    0x0B,0x06,0x80,0x52, 0x4A,0x01,0x08,0x8A, 0x29,0x0D,0x0A,0x8B, 0xEA,0x22,0x40,0xF9,
    0x29,0x01,0x40,0xF9, 0x3F,0x05,0x00,0xB1, 0xE0,0x01,0x00,0x54, 0x29,0x29,0x0B,0x9B };
constexpr unsigned char kGetBlockDeep2670[32] = {
    0xE0,0x03,0x00,0x91, 0xF4,0x03,0x01,0xAA, 0x90,0xC2,0x7B,0x94, 0x68,0x02,0x40,0xF9,
    0xE1,0x03,0x00,0x91, 0xE0,0x03,0x13,0xAA, 0x08,0xA9,0x40,0xF9, 0x00,0x01,0x3F,0xD6 };
constexpr unsigned char kSetBlockDeep2670[32] = {
    0x1F,0x01,0x09,0x6B, 0xEA,0x01,0x00,0x54, 0xE0,0x03,0x00,0x91, 0xF4,0x03,0x02,0xAA,
    0xF5,0x03,0x01,0xAA, 0x0E,0xBE,0x7B,0x94, 0x68,0x02,0x40,0xF9, 0xE1,0x03,0x00,0x91 };
constexpr unsigned char kLookupDeep2670[32] = {
    0x66,0x5E,0xC0,0x94, 0x00,0x02,0x00,0x36, 0xF5,0x03,0x1F,0xAA, 0xE1,0x03,0x1F,0xAA,
    0x08,0x17,0x40,0xF9, 0xA9,0x03,0x5F,0xF8, 0x1F,0x01,0x09,0xEB, 0x81,0x50,0x00,0x54 };
constexpr Anchors kAnchors2670{
    kTickHead2670, kInputHead2670, kGetBlockHead2670, kSetBlockHead2670, kLookupHead2670,
    kTickDeep2670, kInputDeep2670, kGetBlockDeep2670, kSetBlockDeep2670, kLookupDeep2670 };

constexpr BuildProfile kProfiles[] = {
    // 1.26.60.4
    {"26.60", 0xAF5E460, 0x9C54098, 0x10371248, 0x10372410, 0x10CD94D0, 0x10CC9884,
     0x1009CF3C, 0x1009D860, 0x1009E250, nullptr},
    // 1.26.62
    {"26.62", 0xAF5E7A0, 0x9C54158, 0x10371934, 0x10372AFC, 0x10CD9BDC, 0x10CC9F90,
     0x1009D628, 0x1009DF4C, 0x1009E93C, nullptr},
    // 1.26.66
    {"26.66", 0xAF5EB10, 0x9C54238, 0x10371E7C, 0x10373044, 0x10CDA124, 0x10CCA4D8,
     0x1009DB70, 0x1009E494, 0x1009EE84, nullptr},
    // 1.26.70.03（build C49CFA）：本机 lib/26.70 逐字节核验。
    // 与 26.60-26.66 比：tick/input/getBlock/setBlock 函数头没变，但函数体（深锚点）
    // 改了 ldr 偏移；lookup 连函数头都变了（0x150 帧 -> 0x1a0 帧）。所以 26.70 必须
    // 带自己的一套锚点，不能沿用旧深锚点。
    // gm1/2/3 = 8GameMode 虚表槽 2/4/5（26.70 反汇编核对：0xf99c8ec / 0xf99d210 / 0xf99db04）。
    {"26.70", 0xA4D327C, 0x8F360F4, 0xFC9F8C4, 0xFCA0AC0, 0x1060FCFC, 0x105FD418,
     0xF99C8EC, 0xF99D210, 0xF99DB04, &kAnchors2670},
};

// 锚点：每个函数 40 字节，均在 26.60/26.62/26.66 三份库上验证过"唯一命中"
// （tools/verify_profiles.py 会在发布前再跑一遍矩阵）。
constexpr unsigned char kTickHead[40] = {
    0xE8,0x0F,0x19,0xFC, 0xFD,0x7B,0x01,0xA9, 0xFC,0x6F,0x02,0xA9, 0xFA,0x67,0x03,0xA9,
    0xF8,0x5F,0x04,0xA9, 0xF6,0x57,0x05,0xA9, 0xF4,0x4F,0x06,0xA9, 0xFD,0x43,0x00,0x91,
    0xFF,0xC3,0x09,0xD1, 0x54,0xD0,0x3B,0xD5 };
constexpr unsigned char kInputHead[40] = {
    0xFF,0x03,0x04,0xD1, 0xE8,0x4B,0x00,0xFD, 0xFD,0x7B,0x0A,0xA9, 0xFC,0x6F,0x0B,0xA9,
    0xFA,0x67,0x0C,0xA9, 0xF8,0x5F,0x0D,0xA9, 0xF6,0x57,0x0E,0xA9, 0xF4,0x4F,0x0F,0xA9,
    0xFD,0x83,0x02,0x91, 0xA8,0x57,0x40,0xF9 };
constexpr unsigned char kGetBlockHead[40] = {
    0xFF,0x03,0x01,0xD1, 0xFD,0x7B,0x01,0xA9, 0xF6,0x57,0x02,0xA9, 0xF4,0x4F,0x03,0xA9,
    0xFD,0x43,0x00,0x91, 0x56,0xD0,0x3B,0xD5, 0xC8,0x16,0x40,0xF9, 0xE8,0x07,0x00,0xF9,
    0x28,0x04,0x40,0xB9, 0x09,0x84,0xC0,0x79 };
constexpr unsigned char kSetBlockHead[40] = {
    0xFF,0x43,0x01,0xD1, 0xFD,0x7B,0x01,0xA9, 0xF7,0x13,0x00,0xF9, 0xF6,0x57,0x03,0xA9,
    0xF4,0x4F,0x04,0xA9, 0xFD,0x43,0x00,0x91, 0x57,0xD0,0x3B,0xD5, 0xF3,0x03,0x00,0xAA,
    0xE8,0x16,0x40,0xF9, 0xE8,0x07,0x00,0xF9 };
constexpr unsigned char kLookupHead[40] = {
    0xFF,0x43,0x05,0xD1, 0xFD,0x7B,0x0F,0xA9, 0xFC,0x6F,0x10,0xA9, 0xFA,0x67,0x11,0xA9,
    0xF8,0x5F,0x12,0xA9, 0xF6,0x57,0x13,0xA9, 0xF4,0x4F,0x14,0xA9, 0xFD,0xC3,0x03,0x91,
    0x58,0xD0,0x3B,0xD5, 0xF5,0x03,0x00,0xAA };

// 深锚点：函数体内 40/0x90 字节处的字节。**其它 mod 的内联钩会改写函数头**（trampoline），
// 头字节对不上是常态；这里改在函数体里核对，既认得出函数、又不受别人的钩子影响。
// 取值：在 26.60/26.62/26.66 三份库里逐字节相同（验证见 tools/verify_profiles.py）。
constexpr u64 kDeepOff       = 0x40;   // tick / getBlock / setBlock / lookup 用的深锚点偏移
constexpr u64 kInputDeepOff  = 0x90;   // input 的 +0x40 处有 adrp，换成 +0x90
constexpr unsigned char kTickDeep[32] = {
    0x1F,0x01,0x00,0x71, 0x6C,0x02,0x00,0x54, 0x60,0x56,0x46,0xF9, 0xF5,0x03,0x14,0xAA,
    0x08,0x00,0x40,0xF9, 0x08,0x81,0x43,0xF9, 0x00,0x01,0x3F,0xD6, 0x40,0x01,0x00,0xB4 };
constexpr unsigned char kInputDeep[32] = {
    0x0B,0x06,0x80,0x52, 0x4A,0x01,0x08,0x8A, 0x29,0x0D,0x0A,0x8B, 0xEA,0x22,0x40,0xF9,
    0x29,0x01,0x40,0xF9, 0x3F,0x05,0x00,0xB1, 0xE0,0x01,0x00,0x54, 0x29,0x29,0x0B,0x9B };
constexpr unsigned char kGetBlockDeep[32] = {
    0xE0,0x03,0x00,0x91, 0xF4,0x03,0x01,0xAA, 0x69,0x73,0x6E,0x94, 0x68,0x02,0x40,0xF9,
    0xE1,0x03,0x00,0x91, 0xE0,0x03,0x13,0xAA, 0x08,0xA5,0x40,0xF9, 0x00,0x01,0x3F,0xD6 };
constexpr unsigned char kSetBlockDeep[32] = {
    0x1F,0x01,0x09,0x6B, 0xEA,0x01,0x00,0x54, 0xE0,0x03,0x00,0x91, 0xF4,0x03,0x02,0xAA,
    0xF5,0x03,0x01,0xAA, 0xF4,0x6E,0x6E,0x94, 0x68,0x02,0x40,0xF9, 0xE1,0x03,0x00,0x91 };
constexpr unsigned char kLookupDeep[32] = {
    0x3C,0x55,0xA0,0x94, 0xE0,0x01,0x00,0x36, 0xE0,0x03,0x1F,0xAA, 0xE1,0x03,0x1F,0xAA,
    0x08,0x17,0x40,0xF9, 0xA9,0x03,0x5F,0xF8, 0x1F,0x01,0x09,0xEB, 0x21,0x51,0x00,0x54 };


// —— 结构偏移（26.60 = 26.62 = 26.66，均有实测证据，见 README）——
// Player/Actor 的组件偏移：26.60-26.66 是 0x228（position）；26.70 整体 +8 → 0x230。
// 依据：26.70 FetchNearby 读 self 位置用 [x20,#0x230]、AABB 用 [x0,#0x238]；
// 26.70 的位置 getter 0xf563b64 = ldr x0,[x0,#0x230]（26.66 对应 0xfd875cc = 0x228）。
u64 g_playerPosOffset = 0x228;
// 26.70（C49CFA）的 BlockSource 判据更严：虚表槽 2 必须就是 getBlock。
// 依据：TERMINUS 26.70 适配（本机 lib/26.70 复核：BlockSource vtable 槽 2 = 0xfc9f8c4 = getBlock）。
// 26.60-26.66 仍用原来的 sage/strict 可读性启发式（行为不变）。
bool g_strictBlockSource = false;
constexpr u64 kPlayerDimOffset = 0x1E0;   // Dimension*（首个候选，失败时自动校准）
constexpr u64 kDimSourceOffset = 0xD0;    // Dimension → BlockSource*（同上）
constexpr u64 kBlockLegacyOff  = 0x68;    // Block → BlockLegacy*
constexpr float kEyeHeight = 1.62f;
constexpr long long kDownJitter = 12;     // Down 下探允许提前触发的毫秒数（抗 tick 抖动）

// ============================================================== 2. 运行时状态 ====
struct BlockPos { int x, y, z; };
struct Vec3 { float x, y, z; };

// —— 开关与模式 ——
std::atomic<bool> g_enabled{false};
std::atomic<int>  g_mode{0};               // 0=Up 1=Default 2=Down
std::atomic<bool> g_downJump{false};       // Down 是否也写跳跃位（默认关，忠于原版）
std::atomic<int>  g_downMs{50};            // Down 每次下探的最小间隔（ms）
std::atomic<int>  g_guardTicks{0};         // 启用后先空转几 tick，避免起步把自己垫住
std::atomic<bool> g_modeDirty{false};      // 模式刚被切过 → 由 tick 线程在下一 tick 开头复位状态
std::atomic<bool> g_pendingClear{false};   // 刚被关掉：下一次 tick 先把最后放的那块收回来
std::atomic<long long> g_bootUntilMs{0};   // 启动器在注册后会补发一次 onToggle(true)，这之前不信它
std::atomic<bool> g_hazardHover{false};    // Down：停在危险方块上方（此时要持续写跳跃位，否则被拉回）
std::atomic<bool> g_hazardUnder{false};    // 每拍探测：脚下那一格（或脚格本身）是危险方块（无论是否滞空）
std::atomic<bool> g_upBlocked{false};      // Up：头顶没有跳跃空间 → 这一拍不垫也不跳
std::atomic<int>  g_userMode{0};           // 用户自己选的档（自动切 Down 时不动它）
std::atomic<bool> g_autoDown{false};       // 跳跃空间不足 → 自动下降中
std::atomic<bool> g_hoverJump{false};      // 悬停跳跃（保持支撑 + 保持跳跃位，但不推进上升）
std::atomic<int>  g_autoUpTicks{0};        // 自动 Down 后头顶连续多少拍有空间（够了就切回去）
bool g_downGrounded = false;               // Down：下探被地面挡住（已落地），不再垫块
long long g_lastDownMs = 0;                // Down 上一次下探（切模式清零 → 进 Down 首拍就下探）

// —— 材料：Block* 全部来自注册表（世界无关），换世界时作废并按名重取 ——
std::atomic<u64>  g_blockToPlace{0};       // 放置用 Block*
std::atomic<u64>  g_airReg{0};             // 清格用空气 Block*（注册表）
std::atomic<u64>  g_airBlock{0};           // 世界空气块兜底（注册表空气块取不到时才用）
int g_calFails = 0;                        // 连续校准失败次数（失败多了就放慢重试）
long long g_lastCalMs = 0;                 // 校准节流（上次尝试时间）
long long g_calDueMs = 0;                  // 最早允许校准的时间（现在恒为 0：不延迟）

// —— 世界/玩家观测（切存档、换维度检测）——
std::atomic<u64> g_curWorld{0};            // 上一次 tick 看到的 BlockSource
std::atomic<u64> g_curPlayer{0};           // 上一次 tick 看到的 LocalPlayer

// —— 放置状态（g_mu 保护）——
bool  g_yInit = false;                     // Down/Default 的 savedY 是否已初始化
float g_savedY = 0.f;                      // Down/Default 锁定的 Y
// Down：上一次"基准被重建"的时间。玩家爬高/掉低脱离基准超过一格时重锚，
// 并靠这个时间戳限流（250ms 内不重复重锚），避免抖动导致每 tick 重建。
long long g_downRebaseMs = 0;
BlockPos g_lastPos{};                      // 上一次放下的位置
bool  g_hasLast = false;                   // g_lastPos 是否有效

// —— 残块登记表（g_mu 保护）——
// 放过但可能不在 g_lastPos 上的幽灵块：重锚/身体清理/切档/关闭时只丢 g_lastPos，
// 块本身还留在世界里。靠这张小表逐拍回收（开关关着时也收，等玩家离开后）。
constexpr int kGhostMax = 16;
BlockPos g_ghost[kGhostMax];
int  g_ghostCount = 0;
u64  g_ghostWorld = 0;                     // 表里的坐标属于哪个 BlockSource（换世界整表作废）
float g_prevFx = 0.f, g_prevFz = 0.f;      // 上一拍玩家水平位置（Down 判断"近乎静止"）
bool  g_prevPosValid = false;

std::mutex g_mu;

// —— 地址（install 时填）——
std::atomic<bool> g_installed{false};
std::atomic<bool> g_installing{false};     // 安装线程已在跑：enable() 可能被连续调用
u64 g_base = 0;
u64 g_getBlock = 0, g_setBlock = 0;
u64 g_tickAddr = 0, g_inputAddr = 0;

std::atomic<long long> g_lastPlacedMs{0};   // 上一次成功放置的时间（停滞诊断用）
std::atomic<long long> g_placeCount{0};
std::atomic<long long> g_tickCount{0};

void logLine(char lvl, const char *fmt, ...);   // 定义见「4. 日志与后台 I/O」

// 停滞说明：开关开着却 2 秒没放过块时，打一行"卡在哪"，2 秒节流。
// 这是发布版唯一会周期性出现的日志——它专门回答"为什么没反应"，不是调试噪声。
void idleNote(const char *why) {
    static std::atomic<long long> last{0};
    const long long now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    const long long lp = g_lastPlacedMs.load(std::memory_order_relaxed);
    if (lp && now - lp < 2000) return;               // 最近还在放块 → 不算停滞
    if (now - last.load(std::memory_order_relaxed) < 2000) return;
    last.store(now, std::memory_order_relaxed);
    logLine('W', "stall: %s (placed=%lld)", why, (long long)g_placeCount.load());
}
inline long long nowMsSteady() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

// —— 诊断（详见 README「诊断与日志」）——
// kDiag：打开后额外打"异常"（tick 被饿住 / 单次 tick 变慢）与滚动细节，发布版保持 false。
constexpr bool kDiag = false;   // 发布版静默；排查时改 true
#define LOGD(...) do { if (kDiag) logLine(__VA_ARGS__); } while (0)

long long g_tickGapMax = 0;
long long g_slowTickCount = 0;

// tick 计时：超阈值就打一行，并把材料/清格/放置各阶段耗时分开记，
// 这样"停顿"能立刻分清是 tick 被饿住还是我们自己慢。
struct TickProbe {
    long long t0 = nowMsSteady();
    long long mat = 0, unstick = 0, place = 0;
    ~TickProbe() {
        if (!kDiag) return;
        const long long dur = nowMsSteady() - t0;
        if (dur >= 20) {
            ++g_slowTickCount;
            logLine('W', "SLOW tick %lldms (mat=%lld unstick=%lld place=%lld total_slow=%lld)",
                    dur, mat, unstick, place, g_slowTickCount);
        }
    }
};

// ============================================================ 3. 内存可读性 ====
struct Range { u64 lo, hi; };
Range g_ranges[8192];
int   g_rangeCount = 0;

std::mutex g_mapsMu;             // 表可能被 tick 线程/HUD 线程同时重读，写时要串行
std::atomic<u32> g_mapsSeq{0};   // seqlock：奇数 = 正在重写，读侧据此判断表是否稳定

void loadMaps() {
    std::lock_guard<std::mutex> lock(g_mapsMu);
    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd < 0) return;
    g_mapsSeq.fetch_add(1, std::memory_order_release);   // 进入写状态
    char buf[4096]; ssize_t n; std::string all;
    while ((n = read(fd, buf, sizeof(buf))) > 0) all.append(buf, (size_t)n);
    close(fd);
    size_t pos = 0; g_rangeCount = 0;
    while (pos < all.size() && g_rangeCount < 8192) {
        size_t eol = all.find('\n', pos);
        if (eol == std::string::npos) eol = all.size();
        const std::string line = all.substr(pos, eol - pos);
        pos = eol + 1;
        unsigned long long lo = 0, hi = 0;
        if (std::sscanf(line.c_str(), "%llx-%llx", &lo, &hi) == 2 && line.find('r') != std::string::npos) {
            g_ranges[g_rangeCount].lo = lo; g_ranges[g_rangeCount].hi = hi; g_rangeCount++;
        }
    }
    std::sort(g_ranges, g_ranges + g_rangeCount,
              [](const Range &a, const Range &b) { return a.lo < b.lo; });
    // maps 里可能重叠/相邻，合并成互斥区间，二分才正确
    int w = 0;
    for (int i = 0; i < g_rangeCount; ++i) {
        if (w > 0 && g_ranges[i].lo <= g_ranges[w - 1].hi) {
            if (g_ranges[i].hi > g_ranges[w - 1].hi) g_ranges[w - 1].hi = g_ranges[i].hi;
            continue;
        }
        g_ranges[w++] = g_ranges[i];
    }
    g_rangeCount = w;
    g_mapsSeq.fetch_add(1, std::memory_order_release);   // 退出写状态（回到偶数）
    LOGD('I', "maps: %d readable ranges", g_rangeCount);
}

long long g_lastMapsMs = 0;
void loadMapsThrottled() {                 // 解析 /proc/self/maps 很贵：3 秒内只重读一次
    const long long now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    if (now - g_lastMapsMs < 3000) return;
    g_lastMapsMs = now;
    loadMaps();
}

bool readableUnlocked(u64 p, u64 len) {
    int lo = 0, hi = g_rangeCount - 1;      // 表按 lo 升序且互斥，二分
    while (lo <= hi) {
        const int mid = (lo + hi) >> 1;
        if (p < g_ranges[mid].lo) hi = mid - 1;
        else if (p >= g_ranges[mid].hi) lo = mid + 1;
        else return p + len <= g_ranges[mid].hi;
    }
    return false;
}

// 映射表是快照，**对象可能在快照之后才 mmap**（玩家对象、新区块就是这样）。
// 未命中就节流重读一次表再判，否则整条链路都会把活指针当野指针。
// 读完再确认 seq 没变，才相信结论；表正在重写时本次一律判"不可读"（保守）。
bool readableStable(u64 p, u64 len) {
    for (int i = 0; i < 3; ++i) {
        const u32 s1 = g_mapsSeq.load(std::memory_order_acquire);
        if (s1 & 1) continue;                     // 正在重写
        const bool r = readableUnlocked(p, len);
        const u32 s2 = g_mapsSeq.load(std::memory_order_acquire);
        if (s1 == s2) return r;
    }
    return false;
}

bool readable(u64 p, u64 len) {
    p &= 0x00FFFFFFFFFFFFFFull;   // Android 堆指针带 tag，范围表是无 tag 的
    if (p < 0x1000) return false;
    if (readableStable(p, len)) return true;
    static long long lastReload = 0;
    const long long now = nowMsSteady();
    if (now - lastReload >= 200) {
        lastReload = now;
        loadMaps();
        return readableStable(p, len);
    }
    return false;
}

// ============================================================ 4. 日志与后台 I/O ====
// 2026-12-19：按用户要求恢复日志功能。使用 1.7.8 加固后的版本：
//  - 只写模组私有目录（modRootPath），不再探测/写入 /sdcard/Download（FUSE 阻塞会拖慢 tick）；
//  - 调用方只格式化 + 入队（短临界区、零文件 I/O），落盘（日志/配置/心跳）交给后台线程；
//  - 崩溃记录器用 load() 里预打开的 fd，信号上下文里只 write，不 open/malloc；
//  - 写入原处理器后 re-raise，避免"处理后返回、原 fault 指令再次触发"的递归。
std::mutex g_pathMu;                  // 路径串在 load()/后台线程/崩溃处理器之间共享
std::string g_logPath;                // 所有落盘路径都固定在模组私有目录（modRootPath）
std::string g_cfgPath;
std::string g_crashPath;
std::string g_alivePath;
long long g_t0Ms = nowMsSteady();     // 进程内单调起点（日志时间戳用）
constexpr long long kLogRotateBytes = 512 * 1024;   // 主日志超过 512KB 轮转成 .1

struct AsyncIO {
    std::mutex mu;
    std::condition_variable cv;
    std::deque<std::string> lines;
    std::string cfg;
    std::string alive;
    bool cfgPending = false;
    bool alivePending = false;
    bool stop = false;
    bool started = false;
};
AsyncIO g_io;
thread_local bool t_inIoThread = false;

void ioThread() {
    t_inIoThread = true;
    std::string path;
    FILE *f = nullptr;
    long long bytes = 0;
    auto closeLog = [&]() {
        if (f) { std::fclose(f); f = nullptr; }
        bytes = 0;
    };
    auto openLog = [&](const std::string &p) {
        closeLog();
        path = p;
        if (path.empty()) return;
        f = std::fopen(path.c_str(), "a");
        if (f) {
            std::fseek(f, 0, SEEK_END);
            const long b = std::ftell(f);
            bytes = b > 0 ? b : 0;
        }
    };
    auto rotateLog = [&]() {
        const std::string p = path;
        closeLog();
        if (p.empty()) return;
        const std::string old = p + ".1";
        std::rename(p.c_str(), old.c_str());
        openLog(p);
    };
    for (;;) {
        std::deque<std::string> batch;
        std::string cfg, alive;
        bool hasCfg = false, hasAlive = false;
        {
            std::unique_lock<std::mutex> lock(g_io.mu);
            g_io.cv.wait_for(lock, std::chrono::milliseconds(200),
                             [] { return !g_io.lines.empty() || g_io.cfgPending ||
                                          g_io.alivePending || g_io.stop; });
            batch.swap(g_io.lines);
            if (g_io.cfgPending) { cfg.swap(g_io.cfg); g_io.cfgPending = false; hasCfg = true; }
            if (g_io.alivePending) { alive.swap(g_io.alive); g_io.alivePending = false; hasAlive = true; }
            if (g_io.stop && batch.empty() && !hasCfg && !hasAlive) break;
        }
        std::string curLog, curCfg, curAlive;
        {
            std::lock_guard<std::mutex> pl(g_pathMu);
            curLog = g_logPath;
            curCfg = g_cfgPath;
            curAlive = g_alivePath;
        }
        if (curLog != path) openLog(curLog);
        if (hasCfg && !curCfg.empty()) {          // 配置整份覆盖写：tmp + rename 留在后台线程
            const std::string tmp = curCfg + ".tmp";
            if (FILE *c = std::fopen(tmp.c_str(), "w")) {
                std::fwrite(cfg.data(), 1, cfg.size(), c);
                std::fclose(c);
                std::rename(tmp.c_str(), curCfg.c_str());
            }
        }
        if (hasAlive && !curAlive.empty()) {      // 存活心跳：覆盖写一次（仍在后台线程）
            if (FILE *a = std::fopen(curAlive.c_str(), "w")) {
                std::fwrite(alive.data(), 1, alive.size(), a);
                std::fclose(a);
            }
        }
        if (!batch.empty()) {
            if (!f && !path.empty()) openLog(path);
            if (f) {
                for (const std::string &l : batch) {
                    std::fwrite(l.data(), 1, l.size(), f);
                    bytes += static_cast<long long>(l.size());
                }
                std::fflush(f);
                if (bytes > kLogRotateBytes) rotateLog();
            }
        }
    }
    if (f) std::fclose(f);
}

void ioEnsure() {
    std::lock_guard<std::mutex> lock(g_io.mu);
    if (g_io.started) return;
    g_io.started = true;
    std::thread(ioThread).detach();
}

void logLine(char lvl, const char *fmt, ...) {
    char buf[480];
    va_list ap; va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    __android_log_print(lvl == 'E' ? ANDROID_LOG_ERROR : ANDROID_LOG_INFO, "BlockFly", "%s", buf);
    if (t_inIoThread) return;                    // 后台线程自己不再入队
    ioEnsure();
    std::string line;
    line.reserve(512);
    {
        char ts[24];
        std::snprintf(ts, sizeof(ts), "[+%lldms]", nowMsSteady() - g_t0Ms);
        line += ts;
    }
    line += '['; line += lvl; line += "] "; line += buf; line += '\n';
    {
        std::lock_guard<std::mutex> lock(g_io.mu);
        if (g_io.lines.size() >= 4096) g_io.lines.pop_front();   // 堆满就丢最旧，绝不阻塞调用方
        g_io.lines.push_back(std::move(line));
    }
    g_io.cv.notify_one();
}

// ------------------------------------------- 崩溃现场 / 存活心跳（自备）----
// 宿主（xCrash/breakpad）有时根本不产出 tombstone，于是"崩了"没有现场。
// 崩溃记录器：**预打开**私有目录下的 crash 文件 fd，信号处理器里只做 write(fd)，
// 不 open / 不 malloc / 不碰 FUSE；写完恢复原处理器并 re-raise。
std::atomic<int> g_crashFd{-1};
volatile sig_atomic_t g_inCrash = 0;
struct sigaction g_oldSegv {}, g_oldAbrt {}, g_oldBus {}, g_oldIll {};
std::atomic<long long> g_lastAliveMs{0};

bool inMapsRaw(u64 a, u64 len) {          // 崩溃处理器专用：线性扫，不碰锁、不分配
    a &= 0x00FFFFFFFFFFFFFFull;
    for (int i = 0; i < g_rangeCount; ++i)
        if (a >= g_ranges[i].lo && a + len <= g_ranges[i].hi) return true;
    return false;
}

void openCrashFd() {
    if (g_crashFd.load(std::memory_order_relaxed) >= 0) return;
    std::string cp;
    {
        std::lock_guard<std::mutex> pl(g_pathMu);
        cp = g_crashPath;
    }
    if (cp.empty()) return;
    const int fd = open(cp.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) return;
    int expect = -1;
    if (!g_crashFd.compare_exchange_strong(expect, fd)) close(fd);
}

void crashRecorder(int sig, siginfo_t *si, void *uctx) {
    if (g_inCrash) {                       // 二次崩溃：直接交回原行为，别递归
        signal(sig, SIG_DFL);
        raise(sig);
        return;
    }
    g_inCrash = 1;
    char buf[768];
    int n = 0;
    ucontext_t *uc = (ucontext_t*)uctx;
    const u64 pc = uc->uc_mcontext.pc, sp = uc->uc_mcontext.sp;
    const u64 lr = uc->uc_mcontext.regs[30], fp = uc->uc_mcontext.regs[29];
    n += std::snprintf(buf + n, sizeof(buf) - n,
            "sig=%d code=%d fault=%llx pc=%llx lr=%llx sp=%llx fp=%llx "
            "mc=%llx ticks=%lld place=%lld mode=%d en=%d\n",
            sig, si ? si->si_code : -1, (unsigned long long)(si ? (u64)si->si_addr : 0),
            (unsigned long long)pc, (unsigned long long)lr, (unsigned long long)sp,
            (unsigned long long)fp, (unsigned long long)g_base,
            (long long)g_tickCount.load(std::memory_order_relaxed),
            (long long)g_placeCount.load(std::memory_order_relaxed),
            g_mode.load(), g_enabled.load() ? 1 : 0);
    n += std::snprintf(buf + n, sizeof(buf) - n, "frames:");
    u64 p = fp;
    for (int i = 0; i < 10; ++i) {
        if (!inMapsRaw(p, 16)) break;
        const u64 nfp = *(const u64*)p, ret = *(const u64*)(p + 8);
        n += std::snprintf(buf + n, sizeof(buf) - n, " %llx", (unsigned long long)ret);
        if (nfp <= p) break;
        p = nfp;
    }
    n += std::snprintf(buf + n, sizeof(buf) - n, "\n");
    const int fd = g_crashFd.load(std::memory_order_relaxed);   // 预开 fd，信号上下文里只 write
    if (fd >= 0) { ssize_t w = write(fd, buf, (size_t)n); (void)w; }
    // 转发给原处理器；默认/忽略则恢复 SIG_DFL 再 re-raise，保证进程按原信号结束。
    const struct sigaction *old = nullptr;
    switch (sig) {
        case SIGSEGV: old = &g_oldSegv; break;
        case SIGABRT: old = &g_oldAbrt; break;
        case SIGBUS:  old = &g_oldBus;  break;
        case SIGILL:  old = &g_oldIll;  break;
        default: break;
    }
    if (old && (old->sa_flags & SA_SIGINFO) && old->sa_sigaction &&
        old->sa_sigaction != crashRecorder) {
        sigaction(sig, old, nullptr);
    } else if (old && !(old->sa_flags & SA_SIGINFO) && old->sa_handler != SIG_DFL &&
               old->sa_handler != SIG_IGN) {
        signal(sig, old->sa_handler);
    } else {
        signal(sig, SIG_DFL);
    }
    raise(sig);
    g_inCrash = 0;
}

void installCrashRecorder() {
    openCrashFd();                        // 路径已就绪后在 load() 里预开一次
    static std::atomic<bool> installed{false};
    if (installed.exchange(true)) return; // 重复 load 不重装（避免把旧处理器链成自己）
    static char altStack[64 * 1024];      // 独立信号栈：栈溢出也能记一笔
    stack_t ss{};
    ss.ss_sp = altStack; ss.ss_size = sizeof(altStack);
    sigaltstack(&ss, nullptr);
    struct sigaction sa{};
    sa.sa_sigaction = crashRecorder;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, &g_oldSegv);
    sigaction(SIGABRT, &sa, &g_oldAbrt);
    sigaction(SIGBUS,  &sa, &g_oldBus);
    sigaction(SIGILL,  &sa, &g_oldIll);
}

void aliveBeat() {                        // 开关打开时每 5 秒由后台线程覆盖写一次
    if (t_inIoThread) return;
    const long long now = nowMsSteady();
    long long last = g_lastAliveMs.load(std::memory_order_relaxed);
    if (now - last < 5000) return;
    if (!g_lastAliveMs.compare_exchange_strong(last, now, std::memory_order_relaxed))
        return;
    char buf[192];
    const int n = std::snprintf(buf, sizeof(buf),
            "alive t=%lld ticks=%lld place=%lld mode=%d mat=%llx\n",
            now, (long long)g_tickCount.load(std::memory_order_relaxed),
            (long long)g_placeCount.load(std::memory_order_relaxed),
            g_mode.load(std::memory_order_relaxed),
            (unsigned long long)g_blockToPlace.load(std::memory_order_relaxed));
    if (n <= 0) return;
    ioEnsure();
    {
        std::lock_guard<std::mutex> lock(g_io.mu);
        g_io.alive.assign(buf, static_cast<std::size_t>(n));
        g_io.alivePending = true;
    }
    g_io.cv.notify_one();
}

// ======================================================= 5. 模块定位与方块判定 ====
int phdrCb(dl_phdr_info *info, size_t, void *) {
    if (info->dlpi_name && std::strstr(info->dlpi_name, "libminecraftpe.so")) {
        g_base = (u64)info->dlpi_addr;
        return 1;
    }
    return 0;
}

bool readPtr(u64 addr, u64 &out);   // 定义见「7. 材料」
inline u64 blockPtr(u64 p);         // 定义见「7. 材料」：未对齐的 Block* 归零

// BlockSource 的两级自检：
//  sane   = 对象与其虚表都可读（最低要求，1.0/0.2.x 一直是这么"盲用"的）；
//  strict = 再加 y 上/下界合理（getBlock 一进来就用 +0x40/+0x42 做范围判断）。
// 先用 strict 认路，strict 不过但 sane 成立就照用并留一条日志（不能因为自检写错就把功能弄停）。
bool bsSane(u64 p) {
    p &= 0x00FFFFFFFFFFFFFFull;
    if (!p || (p & 7)) return false;
    if (!readable(p, 0x60)) return false;
    u64 vt = 0;
    return readPtr(p, vt) && vt && readable(vt & 0x00FFFFFFFFFFFFFFull, 0x200);
}

bool bsStrict(u64 p) {
    if (!bsSane(p)) return false;
    const u64 q = p & 0x00FFFFFFFFFFFFFFull;
    const short a = *(const short*)((const char*)q + 0x40);
    const short b = *(const short*)((const char*)q + 0x42);
    return std::min(a, b) < std::max(a, b) && std::min(a, b) >= -128 && std::min(a, b) <= 64 &&
           std::max(a, b) >= 128 && std::max(a, b) <= 1024;
}

// 取 BlockSource：先走 player+0x1E0 → +0xD0；该版本把这两层挪了就在维度对象、再在玩家对象里重找。
// 全都找不到才返回 null（此时不拿野指针去调引擎）。
bool g_bsLooseLogged = false;

// 一次性把这条链的实测值打进日志（排查"level=null"用）
void logBsChain(u64 pl, u64 dim, u64 bs, const char *why) {
    auto rd = [](u64 a) { return (long long)readable(a, 1); };
    char buf[192];
    std::snprintf(buf, sizeof(buf),
                  "pl=%llx rd=%lld dim=%llx rd=%lld bs=%llx rd=%lld vt=%llx +40=%d +42=%d",
                  (unsigned long long)pl, rd(pl + kPlayerDimOffset),
                  (unsigned long long)dim, rd((dim & 0x00FFFFFFFFFFFFFFull) + kDimSourceOffset),
                  (unsigned long long)bs, rd(bs & 0x00FFFFFFFFFFFFFFull),
                  (unsigned long long)(bs ? *(const u64*)((const char*)(bs & 0x00FFFFFFFFFFFFFFull)) : 0),
                  bs ? (int)*(const short*)((const char*)(bs & 0x00FFFFFFFFFFFFFFull) + 0x40) : 0,
                  bs ? (int)*(const short*)((const char*)(bs & 0x00FFFFFFFFFFFFFFull) + 0x42) : 0);
    LOGD('W', "BlockSource 链 %s：%s", why, buf);
}
// 26.70 的强校验：source 虚表槽 2 必须是 getBlock（0x10 字节处）。
bool bsSlot2IsGetBlock(u64 bs) {
    if (!g_getBlock) return false;
    u64 vt = 0, fn = 0;
    if (!readPtr(bs & 0x00FFFFFFFFFFFFFFull, vt) || !vt) return false;
    if (!readPtr((vt & 0x00FFFFFFFFFFFFFFull) + 0x10, fn) || !fn) return false;
    return (fn & 0x00FFFFFFFFFFFFFFull) == (g_getBlock & 0x00FFFFFFFFFFFFFFull);
}
void *resolveBlockSource(void *player, bool *offsetChanged) {
    const u64 pl = (u64)player & 0x00FFFFFFFFFFFFFFull;
    if (offsetChanged) *offsetChanged = false;
    if (g_strictBlockSource) {
        // 26.70：只认 player+0x1E0 → dim+0xD0 这一条主路径，且必须过 bsStrict + 槽 2 校验；
        // 不扫描、不宽松回退（避免把可读的陌生对象当成 BlockSource）。
        u64 dim = 0, src = 0;
        if (!readPtr(pl + kPlayerDimOffset, dim) || !dim) return nullptr;
        if (!readPtr((dim & 0x00FFFFFFFFFFFFFFull) + kDimSourceOffset, src) || !src) return nullptr;
        if (!bsStrict(src) || !bsSlot2IsGetBlock(src)) return nullptr;
        return (void*)(src & 0x00FFFFFFFFFFFFFFull);
    }
    u64 dim = 0;
    if (readPtr(pl + kPlayerDimOffset, dim) && dim) {
        const u64 d = dim & 0x00FFFFFFFFFFFFFFull;
        u64 bs = 0;
        if (readPtr(d + kDimSourceOffset, bs) && bs) {
            if (bsStrict(bs)) return (void*)(bs & 0x00FFFFFFFFFFFFFFull);
            if (bsSane(bs)) {
                if (!g_bsLooseLogged) { g_bsLooseLogged = true; logBsChain(pl, dim, bs, "按可读性采用"); }
                return (void*)(bs & 0x00FFFFFFFFFFFFFFull);
            }
            if (!g_bsLooseLogged) { g_bsLooseLogged = true; logBsChain(pl, dim, bs, "不可读，转扫描"); }
        }
        for (int off = 0; off <= 0x400; off += 8) {
            u64 q = 0;
            if (!readPtr(d + (u64)off, q) || !q) continue;
            if (!bsSane(q)) continue;
            if (offsetChanged) *offsetChanged = true;
            LOGD('W', "BlockSource 自校准：dim+0x%x（档案写的是 0x%llx）", off,
                    (unsigned long long)kDimSourceOffset);
            return (void*)(q & 0x00FFFFFFFFFFFFFFull);
        }
    }
    if (!g_bsLooseLogged) { g_bsLooseLogged = true; logBsChain(pl, dim, 0, "未命中任何候选"); }
    for (int off = 0; off <= 0x1000; off += 8) {
        u64 q = 0;
        if (!readPtr(pl + (u64)off, q) || !q) continue;
        if (!bsSane(q)) continue;
        if (offsetChanged) *offsetChanged = true;
        LOGD('W', "BlockSource 自校准：player+0x%x（档案写的是 0x1E0 → 0xD0）", off);
        return (void*)(q & 0x00FFFFFFFFFFFFFFull);
    }
    return nullptr;
}

// libc++ std::string 与字面量比较（与客户端 0xafdac 同款）
bool stdNameEquals(const void *str, const char *lit) {
    const u8 *s = (const u8*)str;
    const u8 b0 = s[0];
    size_t len = (b0 & 1) ? *(const size_t*)(s + 8) : (size_t)(b0 >> 1);
    const char *data = (b0 & 1) ? *(const char* const*)(s + 0x10) : (const char*)(s + 1);
    const size_t n = std::strlen(lit);
    return len == n && std::memcmp(data, lit, n) == 0;
}

bool isAir(void *block) {
    if (!block) return false;
    const u64 bp = blockPtr((u64)block);
    if (!bp) return false;
    if (!readable(bp, kBlockLegacyOff + 8)) return false;
    u64 legacy = 0;
    std::memcpy(&legacy, (const void*)(bp + kBlockLegacyOff), 8);
    if (!legacy) return false;
    const u64 lp = legacy & 0x00FFFFFFFFFFFFFFull;
    if (!readable(lp + 8, 0x20)) return false;      // 名字是 std::string，先确认这块可读
    if (!stdNameEquals((char*)lp + 8, "tile.air")) return false;
    return true;
}

using FnGetBlock = void*(*)(void*, BlockPos*);
struct SetBlockCtx { unsigned char raw[0x40]; };
using FnSetBlock = bool(*)(void*, BlockPos*, const void*, int, void*, void*);

inline void *getBlockAt(void *level, int x, int y, int z) {
    BlockPos p{x, y, z};
    return ((FnGetBlock)g_getBlock)(level, &p);
}
inline void setBlockAt(void *level, const BlockPos &p, void *block, int) {
    static SetBlockCtx ctx{};
    ((FnSetBlock)g_setBlock)(level, (BlockPos*)&p, block, 2, nullptr, &ctx);   // flags=2 = 游戏自己放置用的标志
}

inline void *clearBlock(void *fallback);   // 定义在下面的"材料"段

inline bool samePos(const BlockPos &a, const BlockPos &b) {
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

// 残块表：登记（去重，满了丢最老；调用方持 g_mu）
void ghostAddLocked(const BlockPos &p) {
    for (int i = 0; i < g_ghostCount; ++i) if (samePos(g_ghost[i], p)) return;
    if (g_ghostCount >= kGhostMax) {
        std::memmove(&g_ghost[0], &g_ghost[1], (size_t)(kGhostMax - 1) * sizeof(BlockPos));
        g_ghostCount = kGhostMax - 1;
    }
    g_ghost[g_ghostCount++] = p;
}
void ghostDelLocked(const BlockPos &p) {
    for (int i = 0; i < g_ghostCount; ++i) {
        if (samePos(g_ghost[i], p)) {
            g_ghost[i] = g_ghost[--g_ghostCount];
            return;
        }
    }
}

// ============================================================ 6. 放置与回收 ====
// 所有写"材料块"的唯一入口：硬不变量 —— 方块顶面必须不高于玩家脚底。
// 违反时宁可不放（返回 false），也不把块写进玩家自己的身体格再被引擎挤出去。
bool placeGuarded(void *level, const BlockPos &p, void *mat, float fy) {
    if (p.y + 1 > fy + 1e-3f) return false;
    if (!isAir(getBlockAt(level, p.x, p.y, p.z))) return false;
    setBlockAt(level, p, mat, 3);
    g_lastPlacedMs.store(nowMsSteady(), std::memory_order_relaxed);
    g_placeCount.fetch_add(1, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lock(g_mu);
    g_lastPos = p; g_hasLast = true;
    ghostAddLocked(p);
    return true;
}

// 收掉所有"已离开身体"的残块（定义在下方方块判定段之后）
void sweepGhosts(void *level, void *airBlock, float fx, float fy, float fz);

bool doRemove(void *level, void *airBlock);

// 两个 Block 是不是同一种方块（比 BlockLegacy 指针，最便宜也最准）
inline bool sameBlockType(void *a, void *b) {
    if (!a || !b) return false;
    const u64 pa = blockPtr((u64)a), pb = blockPtr((u64)b);
    if (!pa || !pb) return false;                      // 未对齐 = 不可能是 Block*
    if (!readable(pa, kBlockLegacyOff + 8) || !readable(pb, kBlockLegacyOff + 8)) return false;
    return *(u64*)((char*)pa + kBlockLegacyOff) == *(u64*)((char*)pb + kBlockLegacyOff);
}

// 目标格变了就把上一块收回来（Up / Default 共用的判定）
inline void removeIfMoved(void *level, const BlockPos &p, void *airBlock) {
    bool moved = false;
    { std::lock_guard<std::mutex> lock(g_mu);
      moved = g_hasLast && std::memcmp(&g_lastPos, &p, sizeof(p)) != 0; }
    if (moved) doRemove(level, airBlock);
}

bool doRemove(void *level, void *airBlock) {
    void *air = clearBlock(airBlock);                 // 注册表空气块优先，退回世界空气块
    if (!air) return false;
    BlockPos old{};
    {
        std::lock_guard<std::mutex> lock(g_mu);
        if (!g_hasLast) return false;
        old = g_lastPos;
        g_hasLast = false;                            // 先清记录：引擎调用不占着锁
    }
    // 只回收"我们放的那种方块"：方块存在与否由服务端权威，
    // 那块位置如果已经是别的东西（服务端放的/玩家放的），客户端写空气没有意义还可能误删。
    const u64 mat = g_blockToPlace.load(std::memory_order_relaxed);
    void *cur = getBlockAt(level, old.x, old.y, old.z);
    if (!cur || isAir(cur)) {
        std::lock_guard<std::mutex> lock(g_mu);
        ghostDelLocked(old);
        return false;
    }
    if (!sameBlockType(cur, (void*)mat)) {
        std::lock_guard<std::mutex> lock(g_mu);
        ghostDelLocked(old);
        return false;
    }
    setBlockAt(level, old, air, 3);
    { std::lock_guard<std::mutex> lock(g_mu); ghostDelLocked(old); }
    return true;
}

// ======================================= 7. 材料：按名从 BlockRegistry 取块（世界无关）====
inline u64 norm(u64 p) { return p & 0x00FFFFFFFFFFFFFFull; }

// 取 Block* 指针：Block 一定 8 字节对齐，未对齐的（例如把 "tile.barrier" 的字节当指针）
// 一律归零；0 在 readable()/readPtr() 里必然判假，于是绝不会被解引用。
inline u64 blockPtr(u64 p) {
    const u64 q = norm(p);
    return (q & 7ull) ? 0ull : q;
}

bool readPtr(u64 addr, u64 &out) {
    if (!addr || !readable(addr, 8)) return false;
    std::memcpy(&out, (const void*)addr, 8);   // 保留 tag：带 tag 才是可解引用的地址
    return true;
}

// HashedString: +0 哈希, +8 std::string（由 0x10CD94D0 里按 HashedString 比较推出）
struct HashedString { u32 hash; u32 pad; std::string str; const void *lastMatch; };
using LookupFn = void*(*)(void*, HashedString*, int, int, int);

u64 g_registry = 0;
u64 g_lookup = 0;

// 做法移植自 输入/废弃项目/blockfly-v2：名字查表 → BlockType → BlockType 里的 Block。
// 26.60 上"BlockType 里找 Block"的回指偏移/包装层与 26.66 不同，所以这里不猜结构：
// 从名字查到的对象出发，按几层解引用扫它的字段/vector，用 **Block 自己的方块名** 校验，
// 名字对上才采用（"tile.barrier" / "tile.air"）。取不到就返回 null，绝不拿世界里的方块顶替。

void *walkFrom(u64 header, const char *name, int *visitedOut);
bool readStrSafe(u64 str, char *out, int n);   // 定义见「7. 材料」：校验过的 libc++ string 读

void *lookupByWalking(const char *name) {
    if (!g_registry) return nullptr;
    static bool dumped = false;
    if (!dumped) {
        dumped = true;
        LOGD('I', "reg qwords: %llx %llx %llx %llx %llx %llx %llx %llx",
                (unsigned long long)*(u64*)(g_registry+0x00), (unsigned long long)*(u64*)(g_registry+0x08),
                (unsigned long long)*(u64*)(g_registry+0x10), (unsigned long long)*(u64*)(g_registry+0x18),
                (unsigned long long)*(u64*)(g_registry+0x20), (unsigned long long)*(u64*)(g_registry+0x28),
                (unsigned long long)*(u64*)(g_registry+0x30), (unsigned long long)*(u64*)(g_registry+0x38));
    }
    u64 bases[2] = {g_registry, 0};
    readPtr(g_registry, bases[1]);          // 0x14208218 可能存的是"指向注册表对象的指针"
    for (u64 b : bases) {
        if (!b) continue;
        for (int off = 0x8; off <= 0x28; off += 8) {
            const u64 h = b + (u64)off;
            u64 root = 0; readPtr(h, root);
            int v = 0;
            if (void *r = walkFrom(h, name, &v)) return r;
            if (v > 0) LOGD('I', "walk cand base=%llx off=%#x visited=%d",
                               (unsigned long long)(b - g_registry), off, v);
        }
    }
    return nullptr;
}

void *walkFrom(u64 header, const char *name, int *visitedOut) {
    u64 root = 0;
    if (!readPtr(header, root) || !root) return nullptr;
    u64 stack[512]; int sp = 0; stack[sp++] = root;
    int visited = 0;
    while (sp > 0 && visited < 20000) {
        const u64 node = stack[--sp];
        // 节点必须是 8 字节对齐的指针，且两个字段都整块可读；否则不是我们能解释的对象
        if (!node || (node & 7) || !readable(node + 0x48, 8)) continue;
        ++visited;
        char nm[64]; nm[0] = 0;
        // 以前这里用不校验的 readStr：节点不是 BlockType 时会把垃圾长度/指针直接 memcpy
        // → 在世界构建期扫注册表时原生 SIGSEGV（无 tombstone 的那种闪退）。现在按
        // libc++ string 的真实布局校验长度/数据指针/可读性，不合法就当这个名字没命中。
        readStrSafe(node + 0x28, nm, sizeof(nm));
        if (std::strcmp(nm, name) == 0) {
            u64 v = 0;
            if (readPtr(node + 0x48, v)) {
                LOGD('I', "walk hit '%s' -> %llx", name, (unsigned long long)v);
                return (void*)v;
            }
        }
        u64 l = 0, r = 0;
        if (readPtr(node, l) && l && sp < 511) stack[sp++] = l;
        if (readPtr(node + 8, r) && r && sp < 511) stack[sp++] = r;
    }
    if (visitedOut) *visitedOut = visited;
    if (visited) LOGD('W', "walk miss '%s' (visited=%d)", name, visited);
    return nullptr;
}

void *lookupBlockType(const char *name) {
    if (!g_lookup || !g_registry) return nullptr;
    u64 h64 = 0xCBF29CE484222325ull;
    for (const char *p = name; *p; ++p) h64 = (h64 ^ (u8)*p) * 0x100000001B3ull;
    u32 h32 = 0x811C9DC5u;
    for (const char *p = name; *p; ++p) h32 = (h32 ^ (u8)*p) * 0x01000193u;
    const u64 cands[2] = {h64, (u64)h32};
    for (u64 h : cands) {
        HashedString hs{};
        hs.hash = (u32)h;
        hs.str = name;
        void *t = ((LookupFn)g_lookup)((void*)g_registry, &hs, 0, 0, 0);
        if (t && readable(norm((u64)t), 0x30)) return (void*)norm((u64)t);
    }
    return nullptr;
}

// libc++ std::string 安全读：先把长度/数据指针校验成可读再 memcpy（这里会摸到不确定的对象）
bool readStrSafe(u64 str, char *out, int n) {
    out[0] = 0;
    if (!str || !readable(str, 0x20)) return false;
    const u8 b0 = *(const u8*)str;
    size_t len = 0;
    u64 data = 0;
    if (b0 & 1) {
        u64 l = 0;
        if (!readPtr(str + 8, l) || l < 2 || l > 200) return false;
        if (!readPtr(str + 0x10, data) || !data) return false;
        len = (size_t)l;
    } else {
        len = (size_t)(b0 >> 1);
        data = str + 1;
    }
    if (len == 0 || len > (size_t)(n - 1)) return false;
    if (!readable(norm(data), (u64)len)) return false;
    std::memcpy(out, (const void*)norm(data), len);
    out[len] = 0;
    return true;
}

// 读一个 Block 的方块名（Block+0x68 = BlockLegacy，+8 = std::string 名）
bool readBlockName(u64 b, char *out, int n) {
    out[0] = 0;
    const u64 bp = blockPtr(b);
    if (!bp) return false;
    if (!readable(bp, 0x70)) return false;
    u64 legacy = 0;
    if (!readPtr(bp + kBlockLegacyOff, legacy) || !legacy) return false;
    return readStrSafe(norm(legacy) + 8, out, n);
}

// 只为日志：读方块名到线程局部缓冲（不要拿它的返回值做判断）
const char *readBlockNameWrap(void *block) {
    static thread_local char nm[48];
    nm[0] = 0;
    readBlockName((u64)block, nm, sizeof(nm));
    return nm;
}

// 名字精确匹配（允许 "tile.water" 匹配 "tile.water" 与 "tile.water.xxx"，但不匹配 "tile.waterlily"）
bool nameMatches(const char *nm, const char *want) {
    const size_t n = std::strlen(want);
    if (std::strncmp(nm, want, n) != 0) return false;
    return nm[n] == 0 || nm[n] == '.';
}

// 维度最低 Y：getBlock 一进来就用 BlockSource+0x42 做下界判断，所以这个字段可以直接读。
int dimMinY(void *level) {
    if (!level) return -64;
    const short m = *(const short*)((const char*)level + 0x42);
    if (m > -256 && m < 256) return (int)m;
    return -64;
}

bool isHazardBlock(u64 block);   // 定义在下面

// 玩家的真实碰撞箱：水平只占 0.6（中心 ±0.3），竖直 1.8。
// 单格点检测（floor(眼高-1.62)）在半格、贴边时会漏判 —— 人已经被顶住一半，
// 判决却还是"空的"。这里按真实箱体采样格子。
struct BodyBox { int x0, x1, z0, z1, yb, yt; };

BodyBox bodyBoxOf(float fx, float fy, float fz) {
    BodyBox b{};
    b.x0 = (int)std::floor(fx - 0.3f); b.x1 = (int)std::floor(fx + 0.3f);
    b.z0 = (int)std::floor(fz - 0.3f); b.z1 = (int)std::floor(fz + 0.3f);
    b.yb = (int)std::floor(fy);
    b.yt = (int)std::floor(fy + 1.79f);        // 1.8 高，留 0.01 避免整格误差
    return b;
}

bool cellsFree(void *level, const BodyBox &b, int yFrom, int yTo) {
    if (yFrom > yTo) return true;
    for (int x = b.x0; x <= b.x1; ++x)
        for (int z = b.z0; z <= b.z1; ++z)
            for (int y = yFrom; y <= yTo; ++y)
                if (!isAir(getBlockAt(level, x, y, z))) return false;
    return true;
}

// 站得住 = 箱体在脚格以上的部分都空；跳得动 = 再加头顶再上那一格
inline bool boxCanStand(void *level, const BodyBox &b) { return cellsFree(level, b, b.yb + 1, b.yt); }
inline bool boxCanJump(void *level, const BodyBox &b) {
    return boxCanStand(level, b) && cellsFree(level, b, b.yt + 1, b.yt + 1);
}

// 脚下这一列往下还有没有实体方块（void / 深空判定；只看 8 格，够用且便宜）
bool solidBelow(void *level, int x, int y, int z, int depth) {
    for (int i = 1; i <= depth; ++i) {
        void *b = getBlockAt(level, x, y - i, z);
        if (b && !isAir(b)) return !isHazardBlock((u64)b);   // 危险的也算"没有安全落点"
    }
    return false;
}

// 危险/非站立方块：**不能当作"已经落地"**（否则会在它们上方把垫块收掉，人直接掉进去）
bool isHazardBlock(u64 block) {
    char nm[64];
    if (!block || !readBlockName(block, nm, sizeof(nm))) return false;
    // 精确前缀（允许 "tile.water" 命中 "tile.water.xxx"）
    static const char *kHazards[] = {
        "tile.water", "tile.flowing_water",
        "tile.lava", "tile.flowing_lava",
        "tile.fire", "tile.soul_fire", "tile.campfire", "tile.soul_campfire",
        "tile.magma", "tile.cactus", "tile.lava_cauldron",
        "tile.powder_snow", "tile.sweet_berry_bush", "tile.wither_rose",
        "tile.cobweb", "tile.web", "tile.spore_blossom", "tile.pointed_dripstone",
    };
    for (const char *h : kHazards) if (nameMatches(nm, h)) return true;
    // 方块名里带 water / lava 的一律按流体处理（"tile.waterlily" 不含 "water." 之外的危险性，
    // 但它也就多留一块垫块，宁可保守）；上面两条前缀已覆盖常见形式，这里兜住变体。
    if (std::strstr(nm, "water") || std::strstr(nm, "lava") || std::strstr(nm, "magma")) return true;
    return false;
}

// 收掉所有"已离开身体"的残块（调用方持有 level/air）。
// 保留集 = 当前 g_lastPos ∪ 玩家脚下正踩着的那一层我们的块；
// 其余表项：已不是我们的材料 → 删条目；还是我们的材料 → 写空气并删条目。
// 这样重锚/身体清理/切档/关闭时丢掉 g_hasLast，块不会失去回收路径。
void sweepGhosts(void *level, void *airBlock, float fx, float fy, float fz) {
    if (!g_getBlock || !g_setBlock) return;
    const u64 mat = g_blockToPlace.load(std::memory_order_relaxed);
    if (!mat) return;                       // 材料还没校准，认不出自己的块：先不动
    const BodyBox bb = bodyBoxOf(fx, fy, fz);
    const int footY = (int)std::floor(fy) - 1;
    BlockPos last{};
    bool hasLast = false;
    BlockPos keep[kGhostMax];
    int nk = 0;
    BlockPos sweep[kGhostMax];
    int ns = 0;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        last = g_lastPos; hasLast = g_hasLast;
        for (int i = 0; i < g_ghostCount; ++i) {
            const BlockPos &q = g_ghost[i];
            if (hasLast && samePos(q, last)) { keep[nk++] = q; continue; }   // 当前链条块由各档逻辑管
            const bool foot = (q.y == footY && q.x >= bb.x0 && q.x <= bb.x1 &&
                               q.z >= bb.z0 && q.z <= bb.z1);
            if (foot) keep[nk++] = q;                                        // 玩家还踩着：先留
            else sweep[ns++] = q;
        }
        g_ghostCount = 0;
        for (int i = 0; i < nk; ++i) ghostAddLocked(keep[i]);
    }
    if (ns == 0) return;
    void *air = clearBlock(airBlock);
    for (int i = 0; i < ns; ++i) {
        const BlockPos &q = sweep[i];
        void *cur = getBlockAt(level, q.x, q.y, q.z);
        const bool ours = cur && !isAir(cur) && sameBlockType(cur, (void*)mat);
        if (!ours) continue;                 // 被服务端/玩家改掉 → 只删表项
        if (!air) {                          // 拿不到空气块：先留着，下次再试
            std::lock_guard<std::mutex> lock(g_mu);
            ghostAddLocked(q);
            continue;
        }
        setBlockAt(level, q, air, 3);
    }
}

// 落点层 3×3 是否都是"真实安全实地"（非空气、非危险、非我们自己的材料）。
// 用于 Down 决定是否释放最后一块：落点不安全（水/岩浆/缺口）时不释放，保持在当前层。
bool landingSafe(void *level, int cx, int ny, int cz, void *mat) {
    for (int dx = -1; dx <= 1; ++dx)
        for (int dz = -1; dz <= 1; ++dz) {
            void *b = getBlockAt(level, cx + dx, ny, cz + dz);
            if (!b || isAir(b)) return false;
            if (isHazardBlock((u64)b)) return false;
            if (mat && sameBlockType(b, mat)) return false;
        }
    return true;
}

// 它是不是"名字对得上"的 Block（want 可写 minecraft:barrier / barrier）
bool blockNameIs(u64 b, const char *want) {
    char nm[48];
    if (!readBlockName(b, nm, sizeof(nm))) return false;
    const char *w = want;
    if (std::strncmp(w, "minecraft:", 10) == 0) w += 10;
    char expect[48];
    std::snprintf(expect, sizeof(expect), "tile.%s", w);
    const size_t n = std::strlen(expect);
    if (std::strncmp(nm, expect, n) != 0) return false;
    return nm[n] == 0 || nm[n] == '.';
}

// 在 obj 的字段 / vector 里找名字对得上的 Block。*seenOut 是"看过多少个像 Block 的指针"
void *scanNamedBlock(u64 obj, const char *want, u64 *seenOut) {
    if (!obj || !readable(obj, 0x40)) return nullptr;
    for (int off = 0; off <= 0x600; off += 8) {
        u64 p = 0;
        if (!readPtr(obj + (u64)off, p) || !p || ((u64)p & 7)) continue;
        if (blockNameIs(p, want)) return (void*)norm(p);
        if (seenOut) ++*seenOut;
    }
    for (int off = 0; off <= 0x600; off += 8) {
        u64 begin = 0, end = 0;
        if (!readPtr(obj + (u64)off, begin) || !readPtr(obj + (u64)off + 8, end)) continue;
        if (!begin || end <= begin || ((end - begin) % 8) != 0) continue;
        const u64 cnt = (end - begin) / 8;
        if (cnt == 0 || cnt > 1024) continue;
        for (u64 q = begin, i = 0; q < end && i < 64; q += 8, ++i) {
            u64 p = 0;
            if (!readPtr(q, p) || !p || ((u64)p & 7)) continue;
            if (blockNameIs(p, want)) return (void*)norm(p);
            if (seenOut) ++*seenOut;
        }
    }
    return nullptr;
}

// 取不到时的诊断：把候选对象里"像 Block"的名字打出来（每个候选最多 6 条），方便下次按日志修正
void dumpBlockNames(u64 obj, int *left) {
    if (*left <= 0 || !obj || !readable(obj, 0x40)) return;
    for (int off = 0; off <= 0x600 && *left > 0; off += 8) {
        u64 p = 0;
        if (!readPtr(obj + (u64)off, p) || !p || ((u64)p & 7)) continue;
        char nm[48];
        if (!readBlockName(p, nm, sizeof(nm))) continue;
        if (std::strncmp(nm, "tile.", 5) != 0) continue;
        LOGD('I', "reg dump: +%#x -> %p name=%s", off, (void*)norm(p), nm);
        --*left;
    }
    for (int off = 0; off <= 0x600 && *left > 0; off += 8) {
        u64 begin = 0, end = 0;
        if (!readPtr(obj + (u64)off, begin) || !readPtr(obj + (u64)off + 8, end)) continue;
        if (!begin || end <= begin || ((end - begin) % 8) != 0) continue;
        const u64 cnt = (end - begin) / 8;
        if (cnt == 0 || cnt > 1024) continue;
        for (u64 q = begin, i = 0; q < end && i < 64 && *left > 0; q += 8, ++i) {
            u64 p = 0;
            if (!readPtr(q, p) || !p || ((u64)p & 7)) continue;
            char nm[48];
            if (!readBlockName(p, nm, sizeof(nm))) continue;
            if (std::strncmp(nm, "tile.", 5) != 0) continue;
            LOGD('I', "reg dump: +%#x vec -> %p name=%s", off, (void*)norm(p), nm);
            --*left;
        }
    }
}

// 这个 Block 还活着吗：方块名还读得出来才算（名字查表命中的 Block 会随世界释放）
bool blockAlive(u64 b) {
    if (!blockPtr(b)) return false;
    char nm[48];
    if (readBlockName(b, nm, sizeof(nm)) && std::strncmp(nm, "tile.", 5) == 0) return true;
    loadMapsThrottled();                          // 也可能是可读区间表过期导致的误判
    return readBlockName(b, nm, sizeof(nm)) && std::strncmp(nm, "tile.", 5) == 0;
}

// 名字 → 里现役的 Block*（名字查表命中的对象），换世界后要重取
void *registryBlockByName(const char *name) {
    loadMapsThrottled();                         // 刷新可读区间（节流：每 3 秒最多一次）
    void *looked[2] = { lookupBlockType(name), lookupByWalking(name) };
    for (int i = 0; i < 2; ++i) {
        const u64 vp = norm((u64)looked[i]);
        if (!vp) continue;
        LOGD('I', "reg: %s via %s -> %llx", name, i ? "walk" : "lookup", (unsigned long long)vp);
        u64 cands[8] = { vp, 0, 0, 0, 0, 0, 0, 0 };
        int nc = 1;
        u64 d0 = 0;                              // 查表值有时是"指向 BlockType 的槽位"，多解一层
        if (readPtr(vp, d0) && d0 && norm(d0) != vp) cands[nc++] = norm(d0);
        for (int off = 0; off <= 0x40 && nc < 8; off += 8) {
            u64 p = 0;
            if (!readPtr(vp + (u64)off, p) || !p) continue;
            bool dup = false;
            for (int k = 0; k < nc; ++k) if (cands[k] == norm(p)) dup = true;
            if (!dup) cands[nc++] = norm(p);
        }
        for (int k = 0; k < nc; ++k) {
            if (blockNameIs(cands[k], name)) {     // 查表值本身可能就是 Block
                LOGD('I', "reg: %s Block=%p (cand%d 直接命中)", name, (void*)cands[k], k);
                return (void*)cands[k];
            }
            u64 seen = 0;
            if (void *b = scanNamedBlock(cands[k], name, &seen)) {
                LOGD('I', "reg: %s Block=%p (cand%d seen=%llu)", name, b, k, (unsigned long long)seen);
                return b;
            }
            if (seen) LOGD('W', "reg: %s cand%d=%llx seen=%llu 无同名 Block", name, k,
                              (unsigned long long)cands[k], (unsigned long long)seen);
        }
    }
    logLine('W', "reg: %s 按名取 Block 失败", name);
    // 失败时把候选里像 Block 的名字打出来（每个候选 6 条），下一次按日志定结构
    for (int i = 0; i < 2; ++i) {
        const u64 vp = norm((u64)looked[i]);
        if (!vp) continue;
        int left = 6;
        dumpBlockNames(vp, &left);
        u64 d0 = 0;
        if (readPtr(vp, d0) && d0 && norm(d0) != vp) { left = 6; dumpBlockNames(norm(d0), &left); }
    }
    return nullptr;
}

// 放置用方块 / 清格用空气块都从注册表取。
// 主选 barrier（和废弃项目一致，隐形）；前一个按名解析不出来才退下一个（都还是注册表方块，不碰世界）。
constexpr const char *kPlaceBlockNames[] = {"minecraft:barrier", "minecraft:glass", "minecraft:stone"};
constexpr const char *kAirBlockName = "minecraft:air";

bool calibrateStone(void *level, const BlockPos &feet) {
    (void)level; (void)feet;
    if (!g_airReg.load(std::memory_order_relaxed)) {
        if (void *a = registryBlockByName(kAirBlockName)) {
            g_airReg.store((u64)a, std::memory_order_relaxed);
            LOGD('I', "cal: air(reg)=%p", a);
        }
    }
    for (const char *nm : kPlaceBlockNames) {
        void *b = registryBlockByName(nm);
        if (!b) continue;
        g_blockToPlace.store((u64)b, std::memory_order_relaxed);
        g_calFails = 0;
        logLine('I', "cal: material(reg %s)=%p", nm, b);
        return true;
    }
    ++g_calFails;
    logLine('W', "cal: 按名取不到放置方块（放置停用, fails=%d）", g_calFails);
    return false;
}

// 清格统一用"注册表空气块"，取不到才退回世界里的空气块
inline void *clearBlock(void *fallback) {
    void *a = (void*)g_airReg.load(std::memory_order_relaxed);
    if (a && !blockAlive((u64)a)) { g_airReg.store(0, std::memory_order_relaxed); a = nullptr; }
    return a ? a : fallback;
}

void applyMode(int mode, const char *why, bool userChoice = true);   // 定义见「11. HUD」

// ================================================================ 8. 主 tick ====
void blockflyTick(void *player) {
    static std::atomic<int> ticks{0};
    const int n = ticks.fetch_add(1, std::memory_order_relaxed);
    if (!player) return;
    g_tickCount.fetch_add(1, std::memory_order_relaxed);
    TickProbe probe;
    {
        static long long lastStart = 0;
        const long long t0 = probe.t0;
        if (kDiag && lastStart && t0 - lastStart > 80) {  // 正常 50ms/tick；>80ms 就是被饿住了
            if (t0 - lastStart > g_tickGapMax) g_tickGapMax = t0 - lastStart;
            logLine('W', "TICK GAP %lldms (n=%d, max=%lld)", t0 - lastStart, n, g_tickGapMax);
        }
        lastStart = t0;
    }
    // 关开关 → 先把最后放的那块收回来（勾子还在，所以关掉之后这里照样跑得到）
    if (g_pendingClear.load(std::memory_order_relaxed) && g_getBlock && g_setBlock) {
        bool ch = false;
        if (void *lv = resolveBlockSource(player, &ch)) {
            void *w = (void*)g_airBlock.load(std::memory_order_relaxed);
            if (!w) {
                BlockPos oob{0, 10000, 0};
                w = ((FnGetBlock)g_getBlock)(lv, &oob);
                if (w && !isAir(w)) w = nullptr;
                else if (w) g_airBlock.store((u64)w, std::memory_order_relaxed);
            }
            BlockPos lp{};
            { std::lock_guard<std::mutex> lock(g_mu); lp = g_lastPos; }
            void *belowBlk = getBlockAt(lv, lp.x, lp.y - 1, lp.z);
            const bool belowHazard = isHazardBlock((u64)belowBlk) ||
                                     (isAir(belowBlk) && !solidBelow(lv, lp.x, lp.y, lp.z, 8));
            const u64 cur = g_curWorld.load(std::memory_order_relaxed);
            if (cur && cur != (u64)lv) {
                // 关着的时候换过世界：旧坐标不属于这个世界，不能拿它去写空气
                { std::lock_guard<std::mutex> lock(g_mu); g_hasLast = false; }
                logLine('I', "clear on disable: world changed, skip");
            } else if (belowHazard) {
                // 收掉就会掉进水里/岩浆里：暂时留着，只丢记录。
                // 残块表仍记着它，等玩家离开这一格后由 sweepGhosts 收掉（不再永久遗留）。
                { std::lock_guard<std::mutex> lock(g_mu); g_hasLast = false; }
                logLine('I', "clear on disable: below is hazard, keep block");
            } else if (doRemove(lv, w)) {
                logLine('I', "clear on disable");
            }
            g_pendingClear.store(false, std::memory_order_relaxed);
            { std::lock_guard<std::mutex> lock(g_mu); g_yInit = false; g_downGrounded = false; }
        }
    }
    // —— 世界/玩家观测（关着也做）——
    // 以前这段在 enabled 分支里：关着时 tick 提前 return，首个世界从未被记录，
    // 之后手动打开 mod 会被当成"首次进入世界"，平白多等 2.5s 校准才响应。
    // 现在每拍都记一次世界变化，校准延后只在"真的刚进世界"时生效。
    if (g_getBlock && g_setBlock) {
        bool obsCh = false;
        void *obsLv = resolveBlockSource(player, &obsCh);
        if (obsLv) {
            const u64 prevW = g_curWorld.exchange((u64)obsLv);
            const u64 prevP = g_curPlayer.exchange((u64)player);
            if (prevW != (u64)obsLv || prevP != (u64)player) {
                const bool firstWorld = (prevW == 0);
                { std::lock_guard<std::mutex> lock(g_mu); g_hasLast = false; g_yInit = false;
                  g_downRebaseMs = 0; g_ghostCount = 0; g_prevPosValid = false; }
                g_airBlock.store(0, std::memory_order_relaxed);
                g_airReg.store(0, std::memory_order_relaxed);
                g_blockToPlace.store(0, std::memory_order_relaxed);
                g_lastCalMs = 0;
                g_calFails = 0;
                // 不再延迟校准：世界构建期不再按名扫注册表（walkFrom 已改用校验过的
                // readStrSafe + 节点对齐检查，构建期扫到非预期对象也不会把进程带崩）。
                // 进世界/换世界后当拍即可校准并开始响应。
                g_calDueMs = 0;
                g_hazardUnder.store(false, std::memory_order_relaxed);
                logLine('I', firstWorld ? "first world (level=%p)"
                                        : "world changed (level=%p)", obsLv);
            }
        }
    }
    if (!g_enabled.load(std::memory_order_relaxed)) {
        // 关着时也要把残块收干净：玩家离开支撑后就收（还踩着的不动）
        if (g_getBlock && g_setBlock) {
            int gc = 0;
            { std::lock_guard<std::mutex> lock(g_mu); gc = g_ghostCount; }
            if (gc > 0) {
                Vec3 *pv = *(Vec3**)((char*)player + g_playerPosOffset);
                if (pv && readable((u64)pv, sizeof(Vec3))) {
                    const float fx = pv->x, fy = pv->y - kEyeHeight, fz = pv->z;
                    bool ch = false;
                    void *lv = resolveBlockSource(player, &ch);
                    if (lv && std::isfinite(fx) && std::isfinite(fy) && std::isfinite(fz)) {
                        if ((u64)lv != g_ghostWorld) {
                            std::lock_guard<std::mutex> lock(g_mu);
                            g_ghostCount = 0;
                        } else {
                            sweepGhosts(lv, nullptr, fx, fy, fz);
                        }
                    }
                }
            }
        }
        return;
    }
    aliveBeat();
    if (!g_getBlock || !g_setBlock) return;

    Vec3 *v = *(Vec3**)((char*)player + g_playerPosOffset);
    if (!v || !readable((u64)v, sizeof(Vec3))) return;   // 世界建立期位置指针可能还没挂上
    bool bsChanged = false;
    void *level = resolveBlockSource(player, &bsChanged);
    if (!level) { idleNote("level=null"); return; }

    const float fx = v->x, fy = v->y - kEyeHeight, fz = v->z;
    if (!std::isfinite(fx) || !std::isfinite(fy) || !std::isfinite(fz)) return;

    // 上一拍到这一拍的水平位移（Down 判断"近乎静止"用；不是速度/轨迹外推）
    const bool wasStatic = g_prevPosValid &&
        std::fabs(fx - g_prevFx) < 0.02f && std::fabs(fz - g_prevFz) < 0.02f;
    g_prevFx = fx; g_prevFz = fz; g_prevPosValid = true;

    const BlockPos feet{ (int)std::floor(fx), (int)std::floor(fy), (int)std::floor(fz) };
    void *airBlock = getBlockAt(level, feet.x, feet.y, feet.z);
    // 脚下的危险探测：脚下方那格是水/岩浆/火…，或脚格本身已经泡在危险方块里。
    // 无论玩家是否滞空都更新；Down 模式下由 autoJump 据此写跳跃位（用户要求）。
    {
        void *belowFeet = getBlockAt(level, feet.x, feet.y - 1, feet.z);
        const bool hz = (belowFeet && isHazardBlock((u64)belowFeet)) ||
                        (airBlock && isHazardBlock((u64)airBlock));
        g_hazardUnder.store(hz, std::memory_order_relaxed);
    }
    // 切存档/换维度：放置用的材料来自注册表（跨世界稳定，不用动）；
    // 只需要作废旧世界留下的放置记录，以及"世界空气块"这个兜底。
    // 放置/下降流程本身不增加任何每 tick 的检查。
    // 残块表归属：换世界后旧坐标作废（不能拿去新世界写空气）
    if (g_ghostWorld != (u64)level) {
        std::lock_guard<std::mutex> lock(g_mu);
        g_ghostCount = 0;
        g_ghostWorld = (u64)level;
    }
    const long long tUnstick = nowMsSteady();
    // 头格也要看：玩家往下穿过自己搭的链时，我们的块会落到头格（脚格仍是空气），
    // 旧逻辑只看脚格 → 清不到 → 被当成天花板，误触发"头顶被挡"。
    const BodyBox ubb = bodyBoxOf(fx, fy, fz);
    void *headCell = getBlockAt(level, feet.x, feet.y + 1, feet.z);
    if (!isAir(airBlock) || !isAir(headCell) || !boxCanStand(level, ubb)) {
        // 被（幽灵）方块挤住（按真实碰撞箱判定，半格/贴边也算）→ 先清身体"我们自己"的块
        void *air = clearBlock(nullptr);
        if (!air) {                        // 注册表空气块没取到：现取本世界的空气块（校验后再用）
            void *w = (void*)g_airBlock.load();
            if (!w) {
                BlockPos oob{0, 10000, 0};
                w = ((FnGetBlock)g_getBlock)(level, &oob);
                if (w && isAir(w)) g_airBlock.store((u64)w, std::memory_order_relaxed);
                else w = nullptr;
            }
            air = w;
        }
        bool clearedAny = false;
        if (air) {
            for (int bx = ubb.x0; bx <= ubb.x1; ++bx)
            for (int bz = ubb.z0; bz <= ubb.z1; ++bz)
            for (int by = ubb.yb; by <= ubb.yt; ++by) {
                BlockPos q{bx, by, bz};
                void *b = getBlockAt(level, q.x, q.y, q.z);
                // 身体格里的块：**只**收类型等于当前材料的那种（自己搭的链会滚到身体格）。
                // 客户端占位块是服务端加载标记，客户端写空气没有意义，这里不再清它
                // （以前把它算作"清到了"，会让整拍跳过放置，表现就是开关打开也没反应）。
                if (b && !isAir(b) &&
                    sameBlockType(b, (void*)g_blockToPlace.load(std::memory_order_relaxed))) {
                    setBlockAt(level, q, air, 2);
                    clearedAny = true;
                }
            }
        }
        probe.unstick = nowMsSteady() - tUnstick;
        if (clearedAny) {
            // 真的清掉了身体格里的块：这一 tick 到此为止（原行为）
            std::lock_guard<std::mutex> lock(g_mu);
            g_hasLast = false; g_yInit = false;
            idleNote("body-clear");       // 每拍都在清身体格 → 放不出块，这条会说明原因
            return;
        }
        // 没清掉任何东西（身体格里是别人的方块，或切模式后 g_hasLast 已被清空、
        // 残留方块不再被认作"我们的"）：**不能因此整拍跳过放置**——
        // 之前这里无条件 return，切模式那一下就会连续几拍不放块，人在幽灵方块上干等。
        // 现在继续走下面的正常放置/下探（目标格在脚下，与身体格不冲突）。
    }
    probe.unstick = nowMsSteady() - tUnstick;

    // 残块回收：已离开身体的旧块，每拍扫一遍（最多 16 项，代价可控）。
    // 还踩着的（脚下这一层）保留，等离开后下一拍收。
    {
        int gc = 0;
        { std::lock_guard<std::mutex> lock(g_mu); gc = g_ghostCount; }
        if (gc > 0) sweepGhosts(level, airBlock, fx, fy, fz);
    }

    if (g_guardTicks.load(std::memory_order_relaxed) > 0) {
        g_guardTicks.fetch_sub(1);
        return;                            // 起步空转，不算停滞（idleNote 有 2 秒节流兜底）
    }
    const long long tMat = nowMsSteady();
    void *mat = (void*)g_blockToPlace.load(std::memory_order_relaxed);
    if (mat && !blockAlive((u64)mat)) {              // 对象已随世界失效 → 不要拿它去 setBlock
        logLine('W', "material stale -> 按名重取");
        g_blockToPlace.store(0, std::memory_order_relaxed);
        g_lastCalMs = 0;
        mat = nullptr;
    }
    if (!mat) {
        const long long now = nowMsSteady();
        const long long wait = g_calFails >= 2 ? 10000 : 2000;   // 名字路贵：连续失败就放慢重试
        if (now >= g_calDueMs && now - g_lastCalMs > wait) {
            g_lastCalMs = now;
            calibrateStone(level, feet);
        }
        mat = (void*)g_blockToPlace.load(std::memory_order_relaxed);
        probe.mat = nowMsSteady() - tMat;
        if (!mat) {
            idleNote(nowMsSteady() < g_calDueMs ? "material pending" : "no-material");
            return;
        }
    }
    probe.mat = nowMsSteady() - tMat;

    if (g_modeDirty.exchange(false, std::memory_order_relaxed)) {
        // 只重算 Y、清下探计时器；**保留 g_hasLast**：上一个模式放的块还在那儿，
        // 保留它才能被"我们的块"认出来、被正常回收。以前这里清空 hasLast，
        // 结果切模式后残留的幽灵块变成"陌生方块"，只能卡在身体格里干等（就是那个停顿）。
        { std::lock_guard<std::mutex> lock(g_mu);
          g_yInit = false;
          g_downRebaseMs = 0;             // 换模式后允许立刻重锚
          g_lastDownMs = 0; }             // 进 Down 的首个 tick 就能下探，不必等 g_downMs 的边界
        g_hazardHover.store(false, std::memory_order_relaxed);   // 切模式后"危险悬停"不继承
    }

    const long long tPlace = nowMsSteady();
    // 自动下降途中，一旦头顶重新有"能跳"的空间（feet+1、feet+2 都空）→ 回 Up。
    // 回 Up 之后由 Up 自己判断：能完整上升就升，上方马上是顶就转成悬停跳跃。
    if (g_autoDown.load(std::memory_order_relaxed) && g_mode.load(std::memory_order_relaxed) == 2 &&
        g_userMode.load(std::memory_order_relaxed) == 0) {
        const BodyBox ab = bodyBoxOf(fx, fy, fz);
        if (boxCanJump(level, ab)) {
            g_autoDown.store(false, std::memory_order_relaxed);
            applyMode(0, "空间足够跳跃 -> 回 Up", false);
            logLine('I', "auto up: 头顶已能跳，回到 Up");
        }
    }

    switch (g_mode.load(std::memory_order_relaxed)) {
    case 0: {                              // Up：每帧放脚下一格
        { std::lock_guard<std::mutex> lock(g_mu); g_yInit = false; }
        // Up 里的三种情况（只"避障"，不清方块：地形由服务端权威）：
        //  ① feet+1、feet+2 都空 → 正常上升（跳跃位 + 脚下垫块，一格格往上）
        //  ② feet+2 被堵（跳不上去）→ **悬停跳跃**：保支撑、保跳跃位，原地弹，等玩家自己移动
        //  ③ feet+1 被堵（玩家走进更矮的遮挡）→ 转 Down 下降
        const BodyBox bb = bodyBoxOf(fx, fy, fz);
        const bool canStand = boxCanStand(level, bb);   // 按真实碰撞箱判"能不能站"
        const bool canJump = canStand && cellsFree(level, bb, bb.yt + 1, bb.yt + 1);
        const bool canRise = canJump;
        void *h1 = getBlockAt(level, feet.x, feet.y + 1, feet.z);   // 只用于日志里指出被堵的块

        if (!canStand) {
            // ③ 头格被堵：站在幽灵块上跳不起来会被服务端拉回 → 下降
            g_hoverJump.store(false, std::memory_order_relaxed);
            g_upBlocked.store(true, std::memory_order_relaxed);
            void *underFeet = getBlockAt(level, feet.x, feet.y - 1, feet.z);
            const bool onTerrain = !isAir(underFeet) && !sameBlockType(underFeet, mat);
            if (!onTerrain && g_userMode.load(std::memory_order_relaxed) == 0 &&
                !g_autoDown.load(std::memory_order_relaxed)) {
                g_autoDown.store(true, std::memory_order_relaxed);
                applyMode(2, "头格被堵 -> 自动 Down", false);
                logLine('I', "auto down: 头格被堵（走进了更矮的遮挡 head=%s）",
                        readBlockNameWrap(h1));
            } else if (onTerrain) {
                doRemove(level, airBlock);        // 站在真实地面上：垫块没用，收掉
            }
            break;
        }

        if (!canRise) {
            // ② 悬停跳跃：跳跃位照常写（autoJump 不拦），上方是顶所以人只会原地弹。
            // **关键**：支撑必须钉在"进入悬停那一层"，绝不能跟着弹跳往上补，
            // 否则一弹一垫，方块自己就堆到头顶，把跳跃彻底封死。
            g_hoverJump.store(true, std::memory_order_relaxed);
            g_upBlocked.store(false, std::memory_order_relaxed);
            int anchor = feet.y - 1;
            { std::lock_guard<std::mutex> lock(g_mu);
              if (g_hasLast && g_lastPos.y < anchor) anchor = g_lastPos.y; }
            const BlockPos hp{feet.x, anchor, feet.z};
            removeIfMoved(level, hp, airBlock);
            if (isAir(getBlockAt(level, hp.x, hp.y, hp.z))) placeGuarded(level, hp, mat, fy);
            break;
        }

        // ① 正常上升
        g_hoverJump.store(false, std::memory_order_relaxed);
        g_upBlocked.store(false, std::memory_order_relaxed);
        g_autoDown.store(false, std::memory_order_relaxed);
        const BlockPos p{feet.x, feet.y - 1, feet.z};
        removeIfMoved(level, p, airBlock);
        placeGuarded(level, p, mat, fy);
        break;
    }
    case 1: {                              // Default：锁 Y，±3 格
        const float want = fy - 1.0f;
        {
            std::lock_guard<std::mutex> lock(g_mu);
            if (!g_yInit) { g_savedY = std::floor(want); g_yInit = true; }
            if (std::fabs(want - g_savedY) > 3.0f) { g_hasLast = false; return; }
        }
        int sy;
        { std::lock_guard<std::mutex> lock(g_mu); sy = (int)g_savedY; }
        const BlockPos p{feet.x, sy, feet.z};
        removeIfMoved(level, p, airBlock);
        placeGuarded(level, p, mat, fy);
        break;
    }
    case 2: {                              // Down：savedY 自追 + 放置前不高于脚底 + 落点安全才释放
        {
            std::lock_guard<std::mutex> lock(g_mu);
            if (!g_yInit) { g_savedY = std::floor(fy - 1.0f); g_yInit = true; }
        }
        const long long now = nowMsSteady();
        bool blocked = false;
        {
            std::lock_guard<std::mutex> lock(g_mu);
            // 【2026-12-12 修：玩家自己爬到高处再一跃而下会被摔】重锚逻辑保持不变：
            // dev = 脚底相对垫块顶面的差值；偏离超过 1.05 格就重锚到 floor(fy)-1。
            const float dev = fy - (g_savedY + 1.0f);
            bool rebased = false;
            if (dev > 1.05f || dev < -1.05f) {
                const long long last = g_downRebaseMs;
                if (last == 0 || now - last > 250) {
                    const bool climbed = dev > 0.0f;
                    g_savedY = std::floor(fy) - 1.0f;
                    g_yInit = true;
                    g_downRebaseMs = now;
                    g_lastDownMs = 0;
                    g_hasLast = false;                 // 旧高度那块不再属于这条链（残块表仍记着）
                    g_hazardHover.store(false, std::memory_order_relaxed);
                    g_downGrounded = false;
                    rebased = true;
                    logLine('I', "down: rebase y=%.1f (player %.2f, %s)",
                            (double)g_savedY, (double)fy,
                            climbed ? "climbed" : "dropped below");
                }
            }
            // caughtUp 必须在重锚之后算
            const bool caughtUp = rebased || (fy <= g_savedY + 1.05f);
            // 20 tps 的 tick 周期正好是 50ms，而 downMs 默认也是 50ms；
            // 允许提前 kDownJitter 触发，抖动就吃不掉这一拍。
            const long long due = g_lastDownMs + (long long)g_downMs.load(std::memory_order_relaxed);
            if (caughtUp && now >= due - kDownJitter) {
                g_lastDownMs = now;
                const float ny = g_savedY - 1.0f;
                void *below = getBlockAt(level, feet.x, (int)ny, feet.z);
                if ((int)ny < dimMinY(level) + 1) {
                    // 再往下就是世界底/虚空：停在这儿起跳，别把玩家送下去
                    g_downGrounded = false;
                    blocked = false;
                    g_hazardHover.store(true, std::memory_order_relaxed);
                } else if (sameBlockType(below, mat)) {
                    // 下面还是"我们自己搭的那串幽灵链"：**可以穿**，不是地面。
                    g_savedY = ny;
                    g_downGrounded = false;
                    g_hazardHover.store(false, std::memory_order_relaxed);
                } else if (isAir(below)) {
                    g_savedY = ny;
                    g_downGrounded = false;
                } else if (isHazardBlock((u64)below)) {
                    // 下面是水/岩浆/火等：不能当落地；持续写跳跃位，停在幽灵块上。
                    g_downGrounded = false;
                    blocked = false;
                    g_hazardHover.store(true, std::memory_order_relaxed);
                } else {
                    // 下面是安全实心方块：候选"已经落地"。
                    // 【本次修】这里不直接释放——只有玩家近乎静止、或落点那层 3×3 全是
                    // 真实安全实地时才释放；否则保持当前层，在新列同一层继续补支撑，
                    // 避免从侧面悬空进入危险列（海面）时被写进自己脚格再挤出去。
                    g_hazardHover.store(false, std::memory_order_relaxed);
                    const int cx = feet.x, cz = feet.z;
                    const int nyi = (int)ny;
                    // 落点层 3×3 全是真实安全实地才允许在移动中释放；否则保持当前层，
                    // 在新列同一层继续补支撑（玩家落下去最多 1 格，落点安全）。
                    const bool safe = landingSafe(level, cx, nyi, cz, mat);
                    if (wasStatic || safe) {
                        blocked = true;                          // 可以释放
                        g_downGrounded = true;
                    } else {
                        blocked = false;
                        g_downGrounded = false;
                    }
                }
            } else if (caughtUp && g_downGrounded) {
                blocked = true;                              // 还在落地状态，继续维持
            }
        }
        if (blocked && g_downGrounded) {
            // 可以释放：玩家踩到实地（或静止/落点安全），把我们垫的那块收掉
            doRemove(level, airBlock);
            break;
        }
        int sy;
        { std::lock_guard<std::mutex> lock(g_mu); sy = (int)g_savedY; }
        // 硬不变量：目标格顶面不高于脚底。玩家正在穿过这一层（悬空侧入、下落中）时
        // 不能把块写进自己的脚格，先把游标钳到脚下方格，这一拍按新位置补支撑。
        if (sy + 1 > fy + 1e-3f) {
            sy = (int)std::floor(fy) - 1;
            std::lock_guard<std::mutex> lock(g_mu);
            g_savedY = (float)sy;
            g_yInit = true;
        }
        const BlockPos p{feet.x, sy, feet.z};
        const BlockPos p1{feet.x, sy + 1, feet.z};
        bool needRemove;
        { std::lock_guard<std::mutex> lock(g_mu);
          needRemove = g_hasLast &&
              (g_lastPos.x != p.x || (g_lastPos.y != p1.y && g_lastPos.y != p.y) || g_lastPos.z != p.z); }
        if (needRemove) doRemove(level, airBlock);
        void *atP = getBlockAt(level, p.x, p.y, p.z);
        if (!isAir(atP) && sameBlockType(atP, mat)) {
            // 目标格已经是我们自己那块（往下穿链）：直接接管，不重复放置
            std::lock_guard<std::mutex> lock(g_mu);
            g_lastPos = p; g_hasLast = true;
            ghostAddLocked(p);
        } else if (isAir(atP)) {
            {
                void *above = getBlockAt(level, p1.x, p1.y, p1.z);
                if (!isAir(above)) {
                    // 只回收我们自己之前放的那块（或客户端占位块）；真实地形归服务端管，不动
                    bool ours = false;
                    { std::lock_guard<std::mutex> lock(g_mu);
                      ours = g_hasLast && g_lastPos.x == p1.x && g_lastPos.y == p1.y &&
                             g_lastPos.z == p1.z; }
                    if (ours) {
                        doRemove(level, airBlock);
                    } else {
                        char un[40] = {0};
                        void *lg = *(void**)((char*)above + kBlockLegacyOff);
                        if (lg && readable((u64)lg + 8, 0x20))
                            readStrSafe(norm((u64)lg) + 8, un, sizeof(un));
                        if (std::strstr(un, "placeholder"))
                            setBlockAt(level, p1, clearBlock(airBlock), 3);
                    }
                }
            }
            placeGuarded(level, p, mat, fy);
        }
        break;
    }
    default: break;
    }
    probe.place = nowMsSteady() - tPlace;

}

// ================================================================ 9. 自动跳 ====
// 输入结构 +0x60 置 bit4（等价游戏 setFlag(4,true)）
void autoJump(void *arg9) {
    if (!g_enabled.load(std::memory_order_relaxed)) return;
    if (!arg9) return;
    // 手上没有垫块材料（刚换世界/还没校准）时别跳：脚下没有支撑，跳=往下掉
    if (!g_blockToPlace.load(std::memory_order_relaxed)) return;
    const int mode = g_mode.load(std::memory_order_relaxed);
    // Down：只要脚下（或脚格）是危险方块（水/岩浆/火…），无论是否滞空都尝试跳跃。
    // 走向海面时脚还没落到水面上（滞空）也会写跳跃位，落到水面那拍引擎自然把人跳起来。
    if (mode == 2 && !g_downJump.load(std::memory_order_relaxed) &&
        !g_hazardHover.load(std::memory_order_relaxed) &&
        !g_hazardUnder.load(std::memory_order_relaxed)) return;
    // Up：只有"头格被堵"（stand 不了）时才不跳；悬停跳跃本来就靠跳跃位原地弹。
    if (mode == 0 && g_upBlocked.load(std::memory_order_relaxed)) return;
    *(volatile u64*)((char*)arg9 + 0x60) |= 0x10ull;
}

} // namespace

// =============================================================== 10. 钩子安装 ====
extern "C" {
void *g_origTick = nullptr;
void *g_origInput = nullptr;
unsigned char g_saveBuf[0x100] __attribute__((aligned(16)));
void bf_on_tick(void *player) { blockflyTick(player); }
void bf_on_input_after(void *arg9) {
    autoJump(arg9);
    static std::atomic<int> n{0};
    if (n.fetch_add(1) == 0) logLine('I', "input hook first write arg9=%p", arg9);
}
void bf_detourTick(void);
void bf_detourInput(void);
void bf_detourGm1(void);
void bf_detourGm2(void);
void bf_detourGm3(void);
void *g_origGm1 = nullptr;
void *g_origGm2 = nullptr;
void *g_origGm3 = nullptr;
}

asm(R"(
    .text
    .globl bf_detourTick
    .type  bf_detourTick, %function
bf_detourTick:
    sub  sp, sp, #0x140
    stp  x0, x1, [sp, #0x00]
    stp  x2, x3, [sp, #0x10]
    stp  x4, x5, [sp, #0x20]
    stp  x6, x7, [sp, #0x30]
    str  x8, [sp, #0x40]
    stp  q0, q1, [sp, #0x50]
    stp  q2, q3, [sp, #0x70]
    stp  q4, q5, [sp, #0x90]
    stp  q6, q7, [sp, #0xb0]
    stp  x29, x30, [sp, #0xd0]
    add  x29, sp, #0xd0
    bl   bf_on_tick
    ldp  x29, x30, [sp, #0xd0]
    ldp  q6, q7, [sp, #0xb0]
    ldp  q4, q5, [sp, #0x90]
    ldp  q2, q3, [sp, #0x70]
    ldp  q0, q1, [sp, #0x50]
    ldr  x8, [sp, #0x40]
    ldp  x6, x7, [sp, #0x30]
    ldp  x4, x5, [sp, #0x20]
    ldp  x2, x3, [sp, #0x10]
    ldp  x0, x1, [sp, #0x00]
    add  sp, sp, #0x140
    adrp x9, g_origTick
    ldr  x9, [x9, #:lo12:g_origTick]
    br   x9
    .size bf_detourTick, .-bf_detourTick

    .globl bf_detourInput
    .type  bf_detourInput, %function
bf_detourInput:
    adrp x9, g_saveBuf
    add  x9, x9, #:lo12:g_saveBuf
    stp  x0, x1, [x9, #0x00]
    stp  x2, x3, [x9, #0x10]
    stp  x4, x5, [x9, #0x20]
    stp  x6, x7, [x9, #0x30]
    str  x8, [x9, #0x40]
    stp  q0, q1, [x9, #0x50]
    stp  q2, q3, [x9, #0x70]
    stp  q4, q5, [x9, #0x90]
    stp  q6, q7, [x9, #0xb0]
    str  x30, [x9, #0xd0]
    adrp x10, g_origInput
    ldr  x10, [x10, #:lo12:g_origInput]
    blr  x10
    adrp x9, g_saveBuf
    add  x9, x9, #:lo12:g_saveBuf
    str  x0, [x9, #0xd8]
    ldr  x0, [sp]
    bl   bf_on_input_after
    adrp x9, g_saveBuf
    add  x9, x9, #:lo12:g_saveBuf
    ldr  x0, [x9, #0xd8]          // 恢复原函数返回值
    ldp  q6, q7, [x9, #0xb0]
    ldp  q4, q5, [x9, #0x90]
    ldp  q2, q3, [x9, #0x70]
    ldp  q0, q1, [x9, #0x50]
    ldr  x30, [x9, #0xd0]
    ret
    .size bf_detourInput, .-bf_detourInput

    .globl bf_detourGm1
    .type  bf_detourGm1, %function
bf_detourGm1:
    adrp x9, g_interact
    mov  w10, #4
    str  w10, [x9, #:lo12:g_interact]
    adrp x11, g_gmCalls
    ldr  w12, [x11, #:lo12:g_gmCalls]
    add  w12, w12, #1
    str  w12, [x11, #:lo12:g_gmCalls]
    adrp x9, g_origGm1
    ldr  x9, [x9, #:lo12:g_origGm1]
    br   x9
    .size bf_detourGm1, .-bf_detourGm1

    .globl bf_detourGm2
    .type  bf_detourGm2, %function
bf_detourGm2:
    adrp x9, g_interact
    mov  w10, #4
    str  w10, [x9, #:lo12:g_interact]
    adrp x11, g_gmCalls
    ldr  w12, [x11, #:lo12:g_gmCalls]
    add  w12, w12, #1
    str  w12, [x11, #:lo12:g_gmCalls]
    adrp x9, g_origGm2
    ldr  x9, [x9, #:lo12:g_origGm2]
    br   x9
    .size bf_detourGm2, .-bf_detourGm2

    .globl bf_detourGm3
    .type  bf_detourGm3, %function
bf_detourGm3:
    adrp x9, g_interact
    mov  w10, #4
    str  w10, [x9, #:lo12:g_interact]
    adrp x11, g_gmCalls
    ldr  w12, [x11, #:lo12:g_gmCalls]
    add  w12, w12, #1
    str  w12, [x11, #:lo12:g_gmCalls]
    adrp x9, g_origGm3
    ldr  x9, [x9, #:lo12:g_origGm3]
    br   x9
    .size bf_detourGm3, .-bf_detourGm3
)");

namespace {

// ---------------- 安装 ----------------
bool prologueOk(u64 addr, const unsigned char *pat, int n) {
    return std::memcmp((const void*)addr, pat, (size_t)n) == 0;
}

// 掩掉所有 PC 相对立即数族（B/BL、B.cond、CBZ/CBNZ、TBZ/TBNZ、ADR/ADRP、LDR 字面量）后逐字比对。
// 深锚点里含 BL/ADRP，同一函数在不同版本重新链接后这些立即数会变，掩掉才可比。
inline u32 maskPcRel(u32 w) {
    if ((w >> 26) == 0x25 || (w >> 26) == 0x05) return w & 0xFC000000;
    if ((w & 0xFF000010) == 0x54000000) return w & 0xFF00001F;
    if ((w & 0x7E000000) == 0x34000000) return w & 0x7E00001F;
    if ((w & 0x7E000000) == 0x36000000) return w & 0x7E00001F;
    if ((w & 0x9F000000) == 0x10000000) return w & 0x9F00001F;
    if ((w & 0x1F000000) == 0x10000000) return w & 0x9F00001F;
    if ((w & 0xFF000000) == 0x58000000) return w & 0xFF00001F;
    return w;
}

bool patchMasked(u64 addr, const unsigned char *pat, int n) {
    for (int i = 0; i + 4 <= n; i += 4) {
        u32 a = 0, b = 0;
        std::memcpy(&a, (const void*)(addr + (u64)i), 4);
        std::memcpy(&b, pat + i, 4);
        if (maskPcRel(a) != maskPcRel(b)) return false;
    }
    return true;
}

// 选档案：整套锚点头字节都对上才算（一个都不对 = 不认识的版本，什么都不挂）
const BuildProfile *pickProfile(u64 base) {
    for (const BuildProfile &p : kProfiles) {
        const Anchors &a = p.anchors ? *p.anchors
            : Anchors{kTickHead, kInputHead, kGetBlockHead, kSetBlockHead, kLookupHead,
                      kTickDeep, kInputDeep, kGetBlockDeep, kSetBlockDeep, kLookupDeep};
        const bool deep =
            patchMasked(base + p.tick + kDeepOff, a.tickDeep, 32) &&
            patchMasked(base + p.input + kInputDeepOff, a.inputDeep, 32) &&
            patchMasked(base + p.getBlock + kDeepOff, a.getBlockDeep, 32) &&
            patchMasked(base + p.setBlock + kDeepOff, a.setBlockDeep, 32) &&
            patchMasked(base + p.lookup + kDeepOff, a.lookupDeep, 32);
        const bool head =
            prologueOk(base + p.tick, a.tickHead, 40) &&
            prologueOk(base + p.input, a.inputHead, 40) &&
            prologueOk(base + p.getBlock, a.getBlockHead, 40) &&
            prologueOk(base + p.setBlock, a.setBlockHead, 40) &&
            prologueOk(base + p.lookup, a.lookupHead, 40);
        // 头字节被别的 mod 的内联钩改掉是常态，所以以**深锚点**为准；头锚点只当额外证据。
        const bool ok = deep || head;
        logLine(ok ? 'I' : 'W', "profile %s -> %s (deep=%d head=%d)", p.name,
                ok ? (deep ? "match" : "match-by-head") : "no", deep ? 1 : 0, head ? 1 : 0);
        if (ok) {
            if (!head && deep) {
                // 把被改写的头几个字节打出来，确认是谁占了函数头（多为其它 mod 的 trampoline）
                char b1[40] = {0};
                const unsigned char *h = (const unsigned char *)(base + p.tick);
                int n = 0;
                for (int i = 0; i < 8; ++i) n += std::snprintf(b1 + n, sizeof(b1) - n, "%02X ", h[i]);
                logLine('W', "tick 头被改写（深锚点仍命中）：%s", b1);
            }
            return &p;
        }
    }
    // 不认识：把第一个档案的锚点位置实测字节打出来，下一次加档案直接抄
    const BuildProfile &p = kProfiles[0];
    auto dump = [base](const char *what, u64 rva) {
        char buf[64]; int n = 0;
        const unsigned char *b = (const unsigned char *)(base + rva);
        for (int i = 0; i < 8 && n < 60; ++i) n += std::snprintf(buf + n, sizeof(buf) - n, "%02X ", b[i]);
        logLine('W', "  %s@+%#llx = %s", what, (unsigned long long)rva, buf);
    };
    dump("tick", p.tick); dump("input", p.input); dump("getBlock", p.getBlock);
    dump("setBlock", p.setBlock); dump("lookup", p.lookup);
    return nullptr;
}

void installThread() {
    loadMaps();
    for (int i = 0; i < 400 && g_base == 0; ++i) {
        dl_iterate_phdr(phdrCb, nullptr);
        if (!g_base) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    if (!g_base) { logLine('E', "libminecraftpe not found"); g_installing.store(false); return; }
    logLine('I', "base=0x%llx", (unsigned long long)g_base);

    const BuildProfile *p = pickProfile(g_base);
    if (!p) { logLine('E', "未知的游戏版本（无档案匹配），拒绝启用"); g_installing.store(false); return; }
    logLine('I', "api ok (%s): tick=0x%llx input=0x%llx getBlock=0x%llx setBlock=0x%llx "
                 "lookup=0x%llx",
            p->name, (unsigned long long)(g_base + p->tick), (unsigned long long)(g_base + p->input),
            (unsigned long long)(g_base + p->getBlock), (unsigned long long)(g_base + p->setBlock),
            (unsigned long long)(g_base + p->lookup));

    g_playerPosOffset = (p->anchors != nullptr) ? 0x230 : 0x228;   // 26.70: Actor 组件 +8
    g_strictBlockSource = (p->anchors != nullptr);                   // 26.70: BlockSource 槽 2 强校验
    g_registry = g_base + p->registry;      // BlockRegistry::get()（adrp+add+ret）
    g_lookup   = g_base + p->lookup;
    { const u64 reg = ((u64(*)())g_registry)();
      if (!reg || !readable(reg, 0x40)) { logLine('E', "registry 取到非法值 %llx，拒绝启用",
                                                  (unsigned long long)reg);
                                                g_installing.store(false); return; }
      g_registry = reg; }
    g_getBlock = g_base + p->getBlock;
    g_setBlock = g_base + p->setBlock;
    g_tickAddr = g_base + p->tick;
    g_inputAddr = g_base + p->input;

    int r1 = pl::memory::hook((void*)g_tickAddr, (void*)&bf_detourTick, &g_origTick);
    int r2 = pl::memory::hook((void*)g_inputAddr, (void*)&bf_detourInput, &g_origInput);
    // GameMode 三个入口只用于诊断（g_interact / g_gmCalls），档案没给就跳过
    int r4 = 0, r5 = 0, r6 = 0;
    if (p->gm1) r4 = pl::memory::hook((void*)(g_base + p->gm1), (void*)&bf_detourGm1, &g_origGm1);
    if (p->gm2) r5 = pl::memory::hook((void*)(g_base + p->gm2), (void*)&bf_detourGm2, &g_origGm2);
    if (p->gm3) r6 = pl::memory::hook((void*)(g_base + p->gm3), (void*)&bf_detourGm3, &g_origGm3);
    logLine(r1 || r2 ? 'E' : 'I', "hooks tick=%d input=%d gm=%d%d%d", r1, r2, r4, r5, r6);
    g_installing.store(false);
    if (r1 || r2) {
        auto dumpHead = [](const char *what, u64 a) {
            char b[40] = {0};
            const unsigned char *h = (const unsigned char *)a;
            int n = 0;
            for (int i = 0; i < 8; ++i) n += std::snprintf(b + n, sizeof(b) - n, "%02X ", h[i]);
            logLine('W', "  %s head=%s", what, b);
        };
        if (r1) dumpHead("tick", g_tickAddr);
        if (r2) dumpHead("input", g_inputAddr);
    }
    g_installed.store(r1 == 0 && r2 == 0);
}


// ========================================================= 11. HUD / 菜单 / 配置 ====
JavaVM *g_vm = nullptr;
std::string g_hudModuleId;
bool g_hudOk = false;
std::atomic<int> g_screenW{0}, g_screenH{0};
float g_btnRect[4] = {0, 0, 0, 0};
std::atomic<int> g_pressPtr{-1};
std::atomic<bool> g_pressed{false};
std::atomic<bool> g_dragging{false};
std::atomic<float> g_downY{0}, g_lastY{0}, g_accum{0};
std::atomic<long long> g_pressedAt{0};
std::atomic<int> g_gearForHud{1};
std::atomic<int> g_btnX{930}, g_btnY{468}, g_btnSize{130}, g_btnOpacity{80};
std::atomic<bool> g_haptics{true};
std::atomic<bool> g_hudActive{false};
std::atomic<bool> g_hudModuleOn{true};   // modmenu 里"悬浮按钮"模块是否启用（按钮显隐 + 触摸门控）
long long g_lastHaptic = 0;
std::map<std::string, std::string> g_cfg;
std::mutex g_cfgMu;                        // g_cfg 会被安装线程(load/disable)与 UI 线程同时碰

long long nowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

void g_cfgSet(const std::string &k, const std::string &v) {
    std::string body;
    {
        std::lock_guard<std::mutex> lock(g_cfgMu);
        if (g_cfg[k] == v) return;
        g_cfg[k] = v;
    }
    std::string cfgPath;
    {
        std::lock_guard<std::mutex> pl(g_pathMu);
        cfgPath = g_cfgPath;
    }
    if (cfgPath.empty()) return;
    {
        std::lock_guard<std::mutex> lock(g_cfgMu);
        body.reserve(256);
        for (const auto &kv : g_cfg) { body += kv.first; body += '='; body += kv.second; body += '\n'; }
    }
    // 配置整份覆盖写：交给后台线程 tmp + rename，调用方（HUD 主线程/tick 线程）零 I/O
    ioEnsure();
    {
        std::lock_guard<std::mutex> lock(g_io.mu);
        g_io.cfg.swap(body);
        g_io.cfgPending = true;
    }
    g_io.cv.notify_one();
}
std::string g_cfgGet(const std::string &k, const std::string &def) {
    std::lock_guard<std::mutex> lock(g_cfgMu);
    const auto it = g_cfg.find(k);
    return it == g_cfg.end() ? def : it->second;
}
int g_cfgInt(const std::string &k, int def) { return std::atoi(g_cfgGet(k, std::to_string(def)).c_str()); }
bool g_cfgBool(const std::string &k, bool def) { return g_cfgGet(k, def ? "1" : "0") != "0"; }

void loadCfg() {
    std::string cfgPath;
    {
        std::lock_guard<std::mutex> pl(g_pathMu);
        cfgPath = g_cfgPath;
    }
    if (cfgPath.empty()) return;
    FILE *f = std::fopen(cfgPath.c_str(), "r");
    if (!f) return;
    char line[256];
    while (std::fgets(line, sizeof(line), f)) {
        char *eq = std::strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        std::string k(line), v(eq + 1);
        while (!v.empty() && (v.back() == '\n' || v.back() == '\r')) v.pop_back();
        std::lock_guard<std::mutex> lock(g_cfgMu);
        g_cfg[k] = v;
    }
    std::fclose(f);
}

void vibrate(int ms, int amplitude) {
    if (!g_haptics.load() || !g_vm) return;
    const long long t = nowMs();
    if (t - g_lastHaptic < 30) return;
    g_lastHaptic = t;
    JNIEnv *env = nullptr;
    bool attached = false;
    const jint st = g_vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6);
    if (st == JNI_EDETACHED) {
        if (g_vm->AttachCurrentThread(&env, nullptr) != JNI_OK) return;
        attached = true;
    } else if (st != JNI_OK) return;
    if (env->PushLocalFrame(16) == 0) {
        jclass at = env->FindClass("android/app/ActivityThread");
        jmethodID cur = at ? env->GetStaticMethodID(at, "currentApplication", "()Landroid/app/Application;") : nullptr;
        jobject app = cur ? env->CallStaticObjectMethod(at, cur) : nullptr;
        if (app) {
            jclass ctxCls = env->GetObjectClass(app);
            jmethodID getSvc = ctxCls ? env->GetMethodID(ctxCls, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;") : nullptr;
            jstring name = env->NewStringUTF("vibrator");
            jobject vib = (getSvc && name) ? env->CallObjectMethod(app, getSvc, name) : nullptr;
            if (vib) {
                jclass vibCls = env->GetObjectClass(vib);
                jmethodID vlong = vibCls ? env->GetMethodID(vibCls, "vibrate", "(J)V") : nullptr;
                if (vlong) env->CallVoidMethod(vib, vlong, static_cast<jlong>(ms));
            }
        }
        env->PopLocalFrame(nullptr);
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (attached) g_vm->DetachCurrentThread();
    (void)amplitude;
}

bool queryScreen(int &w, int &h) {
    w = g_screenW.load(); h = g_screenH.load();
    if (w > 0 && h > 0) return true;
    if (!g_vm) return false;
    JNIEnv *env = nullptr;
    bool attached = false;
    const jint st = g_vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6);
    if (st == JNI_EDETACHED) {
        if (g_vm->AttachCurrentThread(&env, nullptr) != JNI_OK) return false;
        attached = true;
    } else if (st != JNI_OK) return false;
    bool ok = false;
    if (env->PushLocalFrame(16) == 0) {
        jclass resCls = env->FindClass("android/content/res/Resources");
        jmethodID getSys = resCls ? env->GetStaticMethodID(resCls, "getSystem", "()Landroid/content/res/Resources;") : nullptr;
        jobject res = getSys ? env->CallStaticObjectMethod(resCls, getSys) : nullptr;
        if (res) {
            jclass rc = env->GetObjectClass(res);
            jmethodID getDm = rc ? env->GetMethodID(rc, "getDisplayMetrics", "()Landroid/util/DisplayMetrics;") : nullptr;
            jobject dm = getDm ? env->CallObjectMethod(res, getDm) : nullptr;
            if (dm) {
                jclass dc = env->GetObjectClass(dm);
                jfieldID wf = dc ? env->GetFieldID(dc, "widthPixels", "I") : nullptr;
                jfieldID hf = dc ? env->GetFieldID(dc, "heightPixels", "I") : nullptr;
                if (wf && hf) {
                    w = env->GetIntField(dm, wf);
                    h = env->GetIntField(dm, hf);
                    ok = (w > 0 && h > 0);
                }
            }
        }
        env->PopLocalFrame(nullptr);
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (attached) g_vm->DetachCurrentThread();
    if (ok) { g_screenW.store(w); g_screenH.store(h); }
    return ok;
}

void hudGeometry(float &x, float &y, float &s) {
    int w = 0, h = 0;
    if (!queryScreen(w, h)) { w = 1080; h = 2400; }
    s = static_cast<float>(std::clamp(g_btnSize.load(), 96, 300));
    const float cx = static_cast<float>(w) * static_cast<float>(std::clamp(g_btnX.load(), 0, 1000)) / 1000.f;
    const float cy = static_cast<float>(h) * static_cast<float>(std::clamp(g_btnY.load(), 0, 1000)) / 1000.f;
    x = cx - s * 0.5f;
    y = cy - s * 0.5f;
}

void drawHud();

void applyMode(int mode, const char *why, bool userChoice) {
    g_mode.store(mode);
    if (userChoice) {
        g_userMode.store(mode, std::memory_order_relaxed);
        g_autoDown.store(false, std::memory_order_relaxed);   // 手动选档即取消自动
        g_hoverJump.store(false, std::memory_order_relaxed);
        g_autoUpTicks.store(0, std::memory_order_relaxed);
    }
    g_modeDirty.store(true, std::memory_order_relaxed);   // 状态复位交给 tick 线程，切换零等待
    g_gearForHud.store(2 - mode);                         // 按钮指示始终跟着实际模式走
    if (userChoice) g_cfgSet("gear", std::to_string(2 - mode));   // 只有用户选的那次才落盘
    logLine('I', "mode=%d (%s)%s", mode, why, userChoice ? "" : " [auto]");
}
void setEnabledHud(bool on, const char *why);

void registerHudForMod(const std::string &modId);

void drawHud() {
    using namespace pl::modmenu;
    if (!g_hudOk) return;
    if (!g_hudModuleOn.load()) {                  // 模块关闭：清空绘制与命中矩形
        g_btnRect[0] = g_btnRect[1] = g_btnRect[2] = g_btnRect[3] = 0.f;
        pl::modmenu::submitDrawCommands(g_hudModuleId, {});
        return;
    }
    float x, y, s;
    hudGeometry(x, y, s);
    g_btnRect[0] = x; g_btnRect[1] = y; g_btnRect[2] = s; g_btnRect[3] = s;
    const bool on = g_enabled.load();
    const int gear = g_gearForHud.load();
    const bool pressed = g_pressed.load();
    const int alpha = std::clamp(g_btnOpacity.load(), 10, 100) * 255 / 100;
    std::vector<DrawCommand> cmds;
    cmds.reserve(24);
    auto rect = [&](float rx, float ry, float rw, float rh, float radius, std::uint32_t color) {
        DrawCommand c{};
        c.type = DrawCommandType::RectFilled;
        c.x = rx; c.y = ry; c.w = rw; c.h = rh; c.x3 = radius; c.color = color;
        cmds.push_back(c);
    };
    auto line = [&](float ax, float ay, float bx, float by, std::uint32_t color, float thick) {
        DrawCommand c{};
        c.type = DrawCommandType::Line;
        c.x = ax; c.y = ay; c.x3 = bx; c.y3 = by; c.color = color; c.size = thick;
        cmds.push_back(c);
    };
    if (pressed) {
        const float grow = s * 0.10f;
        rect(x - grow, y - grow, s + grow * 2, s + grow * 2, s * 0.28f,
             (static_cast<std::uint32_t>(alpha) << 24) | (on ? 0x00A5D6A7u : 0x00BDBDBDu));
    }
    rect(x, y, s, s, s * 0.24f,
         (static_cast<std::uint32_t>(alpha) << 24) | (on ? 0x002E7D32u : 0x00303030u));
    if (pressed) rect(x + s * 0.06f, y + s * 0.06f, s * 0.88f, s * 0.88f, s * 0.22f,
                      (static_cast<std::uint32_t>(alpha) << 24) | (on ? 0x004CAF50u : 0x00505050u));
    const float cx = x + s * 0.5f, cy = y + s * 0.5f;
    const std::uint32_t dim = 0x66FFFFFFu, lit = 0xF0FFFFFFu;
    const float t = std::max(2.f, s * 0.07f);
    line(cx - s * 0.20f, cy - s * 0.06f, cx, cy - s * 0.24f, gear == 2 ? lit : dim, t);
    line(cx, cy - s * 0.24f, cx + s * 0.20f, cy - s * 0.06f, gear == 2 ? lit : dim, t);
    rect(cx - s * 0.20f, cy - s * 0.035f, s * 0.40f, t, t * 0.5f, gear == 1 ? lit : dim);
    line(cx - s * 0.20f, cy + s * 0.06f, cx, cy + s * 0.24f, gear == 0 ? lit : dim, t);
    line(cx, cy + s * 0.24f, cx + s * 0.20f, cy + s * 0.06f, gear == 0 ? lit : dim, t);
    for (int i = 0; i < 3; ++i) {
        const int g = 2 - i;
        rect(x + s * 0.80f, cy - s * 0.18f + static_cast<float>(i) * s * 0.16f, s * 0.055f,
             s * 0.055f, 0, g == gear ? lit : 0x38FFFFFFu);
    }
    pl::modmenu::submitDrawCommands(g_hudModuleId, cmds);
}

bool onTouch(const pl::input::TouchEvent &e) {
    // 模块在 modmenu 里被关掉时，按钮已经不画了，这里也必须立刻放行触摸，
    // 否则那一片区域仍然被吃掉（旧版就是这个问题）。
    if (!g_hudActive.load() || !g_hudModuleOn.load() || !g_hudOk) return false;
    const float x = g_btnRect[0], y = g_btnRect[1], s = g_btnRect[2];
    if (s <= 0) return false;
    const bool inside = e.x >= x && e.x <= x + s && e.y >= y && e.y <= y + s;
    if (e.action == 0 || e.action == 5) {
        if (!inside) return false;
        g_pressPtr.store(e.pointerId);
        g_pressed.store(true);
        g_dragging.store(false);
        g_downY.store(e.y); g_lastY.store(e.y); g_accum.store(0);
        g_pressedAt.store(nowMs());
        vibrate(12, 0);
        drawHud();
        return true;
    }
    if (e.pointerId != g_pressPtr.load()) return false;
    if (e.action == 2) {
        const float dy = e.y - g_lastY.load();
        g_lastY.store(e.y);
        if (!g_dragging.load() && std::fabs(e.y - g_downY.load()) > 12.f) g_dragging.store(true);
        if (g_dragging.load()) {
            float acc = g_accum.load() - dy;
            g_accum.store(acc);
            const int step = static_cast<int>(std::lround(acc / 96.0f));
            const int g = std::clamp(g_gearForHud.load() + step, 0, 2);
            if (step != 0) {
                if (g != g_gearForHud.load()) {
                    g_gearForHud.store(g);
                    g_cfgSet("gear", std::to_string(g));
                    applyMode(2 - g, "hud drag");   // gear 2=上升→mode0/Up, 0=下降→mode2/Down
                    vibrate(14, 0);
                }
                g_accum.store(acc - step * 96.0f);
            }
            drawHud();
        }
        return false;
    }
    if (e.action == 1 || e.action == 6) {
        const bool dragged = g_dragging.load();
        g_pressed.store(false);
        g_pressPtr.store(-1);
        g_dragging.store(false);
        if (!dragged && nowMs() - g_pressedAt.load() <= 350) setEnabledHud(!g_enabled.load(), "hud");
        drawHud();
        return true;
    }
    if (e.action == 3) {
        g_pressed.store(false);
        g_pressPtr.store(-1);
        g_dragging.store(false);
        drawHud();
        return false;
    }
    return false;
}

void setEnabledHud(bool on, const char *why) {
    g_enabled.store(on);
    if (on) {
        // 从"关着"起来：清放置状态；若还挂着清场就先留着 hasLast，让 tick 先把旧块收掉
        if (!g_pendingClear.load(std::memory_order_relaxed)) {
            std::lock_guard<std::mutex> lock(g_mu);
            g_hasLast = false; g_yInit = false; g_downGrounded = false;
        }
        // 立即可用：不空转、不沿用之前的校准退避（开开关后下一拍就校准/放块）
        g_guardTicks.store(0);
        g_lastCalMs = 0;
        g_calFails = 0;
        g_calDueMs = 0;
    } else {
        g_pendingClear.store(true, std::memory_order_relaxed);   // 由 tick 收块（那里才有 level）
        g_guardTicks.store(0);
    }
    g_cfgSet("enabled", on ? "1" : "0");
    logLine('I', "enabled=%d (%s)", on ? 1 : 0, why);
}

void registerHudForMod(const std::string &modId) {
    using namespace pl::modmenu;
    g_hudModuleId = modId + ".hud";
    ModuleBuilder hud(g_hudModuleId, i18n::trs("BlockFly 悬浮按钮", "BlockFly HUD Button"));
    hud.modId(modId)
        .description(i18n::trs("控制悬浮按钮的显隐：关闭后按钮消失，原位置也不再拦截触摸。",
                               "Shows/hides the HUD button. When off, the button disappears and its "
                               "area no longer swallows touches."))
        .defaultEnabled(true)
        .hideInHudEditor(true)
        // 按钮显隐完全由这个模块的启用状态决定（启动器自己记住状态）；
        // onToggle 也可能在注册过程中同步触发，所以这里只改状态、不回调。
        .onToggle([](std::string_view, bool enabled) {
            g_hudModuleOn.store(enabled, std::memory_order_relaxed);
            g_cfgSet("hudOn", enabled ? "1" : "0");
            g_pressed.store(false);
            g_pressPtr.store(-1);
            g_dragging.store(false);
            drawHud();
            logLine('I', "hud module=%d", enabled ? 1 : 0);
        });
    g_hudOk = hud.registerModule();
    logLine(g_hudOk ? 'I' : 'W', "hud registered=%d", g_hudOk ? 1 : 0);
}

constexpr const char *kModuleId = "BlockFly";

void registerMenu(const std::string &modId) {
    using namespace pl::modmenu;
    ModuleBuilder b(kModuleId, "BlockFly");
    b.modId(modId)
        .description(i18n::trs(
                "自动垫方块 / 自动跳（26.60 / 26.62 / 26.66 / 26.70）。Up=每帧脚下放；Default=锁 Y；Down=向下探。",
                "Auto-bridge / auto-jump (26.60/26.62/26.66/26.70). Up = one block under your feet each frame; "
                "Default = lock Y; Down = descend step by step."))
        .defaultEnabled(false)
        .config("mode", i18n::trs("模式", "Mode"), ConfigType::Radio, "0",
                i18n::trs("上升,保持,下降", "Up,Default,Down"))
        .config("downMs", i18n::trs("Down 下降间隔(ms)", "Down step interval (ms)"),
                ConfigType::SliderInt, std::to_string(g_downMs.load()), "50", "1000")
        .config("downJump", i18n::trs("Down 也写跳跃位(防服务端拉回)",
                                      "Down also sets jump bit (anti rubber-band)"),
                ConfigType::Toggle, g_downJump.load() ? "true" : "false")
        .config("btnX", i18n::trs("按钮X(0-1000)", "Button X (0-1000)"),
                ConfigType::SliderInt, std::to_string(g_btnX.load()), "0", "1000")
        .config("btnY", i18n::trs("按钮Y(0-1000)", "Button Y (0-1000)"),
                ConfigType::SliderInt, std::to_string(g_btnY.load()), "0", "1000")
        .config("btnSize", i18n::trs("按钮大小(px)", "Button size (px)"),
                ConfigType::SliderInt, std::to_string(g_btnSize.load()), "96", "300")
        .config("btnOpacity", i18n::trs("按钮透明度(%)", "Button opacity (%)"),
                ConfigType::SliderInt, std::to_string(g_btnOpacity.load()), "10", "100")
        .config("haptics", i18n::trs("震动反馈", "Haptic feedback"), ConfigType::Toggle, "true")
        .onToggle([](std::string_view, bool enabled) {
            // 启动器在注册完成后会补发一次 onToggle(true)（面板里的开关其实是关的），
            // 以我们自己持久化的开关为准：启动窗口内、且当前是关着的，就忽略这次 true。
            if (enabled && !g_enabled.load(std::memory_order_relaxed) &&
                nowMs() < g_bootUntilMs.load(std::memory_order_relaxed)) {
                logLine('I', "boot toggle(true) ignored (cfg=0)");
                return;
            }
            setEnabledHud(enabled, "menu");
        })
        .onConfigChanged([](std::string_view, std::string_view key, std::string_view value) {
            if (key == "mode") {
                const int m = std::atoi(std::string(value).c_str());
                applyMode((m >= 0 && m <= 2) ? m : 0, "menu");
                g_gearForHud.store(2 - g_mode.load());
                g_cfgSet("gear", std::to_string(g_gearForHud.load()));
                drawHud();
            } else if (key == "downJump") {
                const bool on = (value == "true" || value == "1");
                g_downJump.store(on);
                g_cfgSet("downJump", on ? "1" : "0");
                logLine('I', "downJump=%d", on ? 1 : 0);
            } else if (key == "btnX") {
                g_btnX.store(std::clamp(std::atoi(std::string(value).c_str()), 0, 1000));
                g_cfgSet("btnX", std::string(value)); drawHud();
            } else if (key == "btnY") {
                g_btnY.store(std::clamp(std::atoi(std::string(value).c_str()), 0, 1000));
                g_cfgSet("btnY", std::string(value)); drawHud();
            } else if (key == "btnSize") {
                g_btnSize.store(std::clamp(std::atoi(std::string(value).c_str()), 96, 300));
                g_cfgSet("btnSize", std::string(value)); drawHud();
            } else if (key == "btnOpacity") {
                g_btnOpacity.store(std::clamp(std::atoi(std::string(value).c_str()), 10, 100));
                g_cfgSet("btnOpacity", std::string(value)); drawHud();
            } else if (key == "haptics") {
                const bool on = (value == "true" || value == "1");
                g_haptics.store(on);
                g_cfgSet("haptics", on ? "1" : "0");
            } else if (key == "downMs") {
                const int v = std::atoi(std::string(value).c_str());
                g_downMs.store((v >= 50 && v <= 1000) ? v : 150);
                g_cfgSet("downMs", std::to_string(g_downMs.load()));
                logLine('I', "downMs=%d", g_downMs.load());
            }
        });
    logLine(b.registerModule() ? 'I' : 'W', "menu register");
}

} // namespace

struct BlockFlyMod {
    static BlockFlyMod &instance() { static BlockFlyMod m; return m; }
    bool load(pl::mod::ModContext &ctx) {
        // 日志/崩溃/心跳只在模组私有目录，不再探测或写入 /sdcard/Download，
        // 也不在 load/tick/信号上下文里同步 open（后台线程统一落盘）。
        {
            std::lock_guard<std::mutex> pl(g_pathMu);
            g_logPath = ctx.modRootPath().native() + "/blockfly.log";
            g_crashPath = ctx.modRootPath().native() + "/blockfly-crash.txt";
            g_alivePath = ctx.modRootPath().native() + "/blockfly-alive.txt";
            g_cfgPath = ctx.modRootPath().native() + "/blockfly.cfg";
        }
        installCrashRecorder();
        ioEnsure();   // 后台落盘线程在 load 就起好，tick 线程只入队
        g_vm = ctx.javaVm();
        i18n::detect(ctx.javaVm());     // 菜单文本随系统语言（zh* → 中文，其它 → 英文）
        loadCfg();
        g_enabled.store(g_cfgBool("enabled", false));
        g_gearForHud.store(std::clamp(g_cfgInt("gear", 2), 0, 2));
        // 不再设置起步空转（2026-12-19）：用户要求开开关后立刻响应；注册表读取已加固，
        // 进世界当拍即可校准并放块。
        g_mode.store(2 - g_gearForHud.load());
        g_btnX.store(std::clamp(g_cfgInt("btnX", 930), 0, 1000));
        g_btnY.store(std::clamp(g_cfgInt("btnY", 468), 0, 1000));
        g_btnSize.store(std::clamp(g_cfgInt("btnSize", 130), 96, 300));
        g_btnOpacity.store(std::clamp(g_cfgInt("btnOpacity", 80), 10, 100));
        g_haptics.store(g_cfgBool("haptics", true));
        {
            const int v = g_cfgInt("downMs", 50);
            g_downMs.store((v >= 50 && v <= 1000) ? v : 50);
        }
        g_downJump.store(g_cfgBool("downJump", false));
        // 按钮模块上一次的状态：先按自己记的来，启动器若在注册时回调 onToggle 会覆盖它
        g_hudModuleOn.store(g_cfgBool("hudOn", true));
        logLine('I', "load %s v%s cfg enabled=%d gear=%d btn=%d,%d %dpx",
                ctx.name().c_str(), ctx.info().version.c_str(), g_enabled.load() ? 1 : 0,
                g_gearForHud.load(), g_btnX.load(), g_btnY.load(), g_btnSize.load());
        return true;
    }
    bool enable(pl::mod::ModContext &ctx) {
        if (!g_installed.load() && !g_installing.exchange(true)) std::thread(installThread).detach();
        registerMenu(ctx.id());
        registerHudForMod(ctx.id());
        pl::input::registerTouchCallback([](const pl::input::TouchEvent &e) { return onTouch(e); });
        int w = 0, h = 0;
        queryScreen(w, h);
        g_hudActive.store(true);
        g_bootUntilMs.store(nowMs() + 3000);   // 3 秒内忽略启动器补发的 onToggle(true)
        drawHud();
        logLine('I', "hud screen %dx%d ok=%d", w, h, g_hudOk ? 1 : 0);
        return true;
    }
    bool disable(pl::mod::ModContext &) {
        g_enabled.store(false);
        g_cfgSet("enabled", "0");
        g_pendingClear.store(true, std::memory_order_relaxed);
        g_hazardUnder.store(false, std::memory_order_relaxed);
        g_hudActive.store(false);
        if (g_hudOk) {
            std::vector<pl::modmenu::DrawCommand> empty;
            pl::modmenu::submitDrawCommands(g_hudModuleId, empty);
        }
        logLine('I', "disable");
        return true;
    }
    bool unload(pl::mod::ModContext &) { return true; }
};

PL_REGISTER_MOD(BlockFlyMod, BlockFlyMod::instance())
