#!/usr/bin/env python3
"""BlockFly Down 模式"基准重锚"离线模型。

复刻 libblockfly 里 case 2 的判定顺序，验证 2026-12-12 的修复：
  · 站在基准附近下探：行为与旧版一致（每拍降一格）
  · 玩家爬高后跳下：基准跟上去，脚下立刻有块，不再自由落体
  · 玩家掉到基准以下：同样重锚，不会一路掉到地面
  · 重锚限流 250ms，且重锚后不会每 tick 自我循环

只是决策模型，不是引擎行为。
"""
from __future__ import annotations

import math
from dataclasses import dataclass

JITTER = 12
DOWN_MS = 50
REBASE_DEBOUNCE = 250
MIN_Y = -64  # 世界底


@dataclass
class Down:
    saved_y: float = 0.0
    init: bool = False
    rebase_ms: int = 0
    last_down_ms: int = 0
    grounded: bool = False
    rebases: int = 0

    def tick(self, now: int, fy: float, below_is_air: bool):
        """返回 (是否下探, 下探到哪一层 or None)。"""
        if not self.init:
            self.saved_y = math.floor(fy) - 1.0
            self.init = True

        dev = fy - (self.saved_y + 1.0)
        rebased = False
        if dev > 1.05 or dev < -1.05:
            if self.rebase_ms == 0 or now - self.rebase_ms > REBASE_DEBOUNCE:
                self.saved_y = math.floor(fy) - 1.0
                self.rebase_ms = now
                self.last_down_ms = 0
                self.grounded = False
                rebased = True
                self.rebases += 1

        caught_up = rebased or (fy <= self.saved_y + 1.05)
        due = self.last_down_ms + DOWN_MS
        if caught_up and now >= due - JITTER:
            self.last_down_ms = now
            ny = self.saved_y - 1.0
            if ny < MIN_Y + 1:
                self.grounded = False
                return (False, None)
            if below_is_air:
                self.saved_y = ny
                self.grounded = False
                return (True, ny)
            self.grounded = True
            return (False, None)
        return (False, None)


def case_hold(fails):
    """A. 站在地上不动：不应该重锚，也不应该下探到地面以下。"""
    d = Down()
    for i in range(20):
        d.tick(i * 50, 64.0, below_is_air=False)
    if d.rebases != 0:
        fails.append(f"A: 站立不动却重锚了 {d.rebases} 次")
    if d.saved_y != 63.0:
        fails.append(f"A: 站立时 saved_y 被改动为 {d.saved_y}")


def case_descend(fails):
    """B. 空投下探：每拍降一格，且不重锚。"""
    d = Down()
    d.init = True
    d.saved_y = 99.0
    steps = []
    for i in range(7):
        fy = 100.0 - i  # 跟着往下掉
        ok, ny = d.tick(i * 50, fy, below_is_air=True)
        steps.append(ny)
    # 首拍受 downMs 冷却（due=50 > now=0-12）不下探，属设计；之后每拍都要降。
    if any(s is None for s in steps[1:]):
        fails.append(f"B: 下探中途卡住 {steps}")
    if d.rebases != 0:
        fails.append(f"B: 正常下探却重锚 {d.rebases} 次")


def case_climb_then_jump(fails):
    """C. 核心回归：爬到高处再跳下，必须立刻有垫块。"""
    d = Down()
    d.init = True
    d.saved_y = 63.0
    d.last_down_ms = 0
    d.tick(50, 64.0, below_is_air=False)      # 落地，grounded

    # 玩家用跳跃/攀爬升到 y=100
    ok, ny = d.tick(200, 100.0, below_is_air=True)
    if not ok:
        fails.append("C: 爬高后的第一拍没有垫块（会掉一格以上，之后追不上）")
    if d.rebases != 1:
        fails.append(f"C: 爬高应重锚 1 次，实际 {d.rebases}")
    # 重锚当拍 caughtUp 为真 → 同一拍立刻下探一格，所以 saved_y 是 floor(fy)-2。
    # 这正是修复的意图：从高处跳下的**第一拍**脚下就有块，而不是白等。
    if abs(d.saved_y - 98.0) > 0.001:
        fails.append(f"C: 重锚后首拍未下探 saved_y={d.saved_y}（期望 98 = floor(100)-2）")

    # 继续从高处下落：每拍都应该有垫
    for i in range(5):
        fy = 99.0 - i
        ok, ny = d.tick(300 + i * 50, fy, below_is_air=True)
        if not ok:
            fails.append(f"C: 高处下落第 {i} 拍没有垫块")
            break


def case_dropped_below(fails):
    """D. 掉到基准以下（踩空/被击退）：也要重锚。"""
    d = Down()
    d.init = True
    d.saved_y = 99.0
    ok, ny = d.tick(100, 40.0, below_is_air=True)
    if d.rebases != 1:
        fails.append(f"D: 掉到基准以下应重锚 1 次，实际 {d.rebases}")
    if abs(d.saved_y - 38.0) > 0.001:
        fails.append(f"D: 重锚后首拍未下探 saved_y={d.saved_y}（期望 38 = floor(40)-2）")


def case_no_loop(fails):
    """E. 重锚后不能每 tick 反复重锚。"""
    d = Down()
    d.init = True
    d.saved_y = 63.0
    d.tick(100, 100.0, below_is_air=True)   # 触发一次重锚
    base = d.rebases
    for i in range(10):
        d.tick(200 + i * 50, 100.0, below_is_air=True)
    if d.rebases != base:
        fails.append(f"E: 重锚自我循环（{base} -> {d.rebases}）")


def case_debounce(fails):
    """F. 250ms 内不重复重锚。"""
    d = Down()
    d.init = True
    d.saved_y = 63.0
    d.tick(1000, 100.0, below_is_air=True)
    n1 = d.rebases
    d.tick(1010, 40.0, below_is_air=True)   # 10ms 后又偏了，应被限流
    if d.rebases != n1:
        fails.append("F: 250ms 限流失效")


def main() -> int:
    fails: list[str] = []
    case_hold(fails)
    case_descend(fails)
    case_climb_then_jump(fails)
    case_dropped_below(fails)
    case_no_loop(fails)
    case_debounce(fails)
    for f in fails:
        print("FAIL", f)
    print("result:", "PASS" if not fails else f"{len(fails)} FAILED")
    return 0 if not fails else 1


if __name__ == "__main__":
    raise SystemExit(main())
