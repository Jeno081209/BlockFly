#!/usr/bin/env python3
"""BlockFly 海面侧入 / 放置不变量 / 释放策略 / 残块表 离线模型。

复刻 main.cpp 里 1.7.16 的判定顺序：
  · Down 的 savedY 自追 + 重锚（1.7.6 行为不变）
  · 放置硬不变量：方块顶面 <= 脚底（违反就钳制游标 / 不写块）
  · 释放最后一块：玩家近乎静止 或 落点层 3x3 全是真实安全实地
  · 残块登记表：g_hasLast 丢了也能回收；还踩着的不动

只做决策模型，不是引擎行为；不预测速度/轨迹。
"""
from __future__ import annotations

import math

MIN_Y = -64
JITTER = 12
DOWN_MS = 50
REBASE_DEBOUNCE = 250
GHOST_MAX = 16

AIR = "air"
GRASS = "grass"
WATER = "water"
MAT = "barrier"       # 我们放的材质
HAZARDS = {WATER}


def floor(v: float) -> int:
    return int(math.floor(v))


class Sim:
    def __init__(self, legacy: bool = False):
        self.world: dict[tuple[int, int, int], str] = {}
        self.legacy = legacy
        self.ghost: list[tuple[int, int, int]] = []
        self.violations: list[str] = []
        # Down 状态
        self.saved_y = 0.0
        self.y_init = False
        self.rebase_ms = 0
        self.last_down_ms = 0
        self.grounded = False
        self.hazard = False
        self.last = None
        self.has_last = False

    # ---------- 方块 ----------
    def get(self, x: int, y: int, z: int) -> str:
        return self.world.get((x, y, z), AIR)

    def set(self, x: int, y: int, z: int, b: str):
        if b == AIR:
            self.world.pop((x, y, z), None)
        else:
            self.world[(x, y, z)] = b

    # ---------- 残块表 ----------
    def ghost_add(self, p):
        if p in self.ghost:
            return
        if len(self.ghost) >= GHOST_MAX:
            self.ghost.pop(0)
        self.ghost.append(p)

    def ghost_del(self, p):
        if p in self.ghost:
            self.ghost.remove(p)

    def sweep(self, fx, fy, fz):
        """镜像 sweepGhosts：保留 lastPos 与脚下这一层；其余不是我们的就删表项，是我们的就收掉。"""
        if self.legacy:
            return
        bb = body_box(fx, fy, fz)
        foot_y = floor(fy) - 1
        keep, sweep = [], []
        for q in self.ghost:
            if self.has_last and q == self.last:
                keep.append(q)
            elif q[1] == foot_y and bb[0] <= q[0] <= bb[1] and bb[2] <= q[2] <= bb[3]:
                keep.append(q)
            else:
                sweep.append(q)
        self.ghost = keep
        for q in sweep:
            if self.get(*q) == MAT:
                self.set(*q, AIR)
                if self.has_last and self.last == q:
                    self.has_last = False

    # ---------- 放置 / 回收 ----------
    def place(self, p, fy):
        if p[1] + 1 > fy + 1e-3:
            self.violations.append(f"place {p} with fy={fy:.2f}")
            if not self.legacy:
                return False
        if self.get(*p) != AIR:
            return False
        self.set(*p, MAT)
        self.last = p
        self.has_last = True
        if not self.legacy:
            self.ghost_add(p)
        return True

    def do_remove(self):
        if not self.has_last:
            return False
        old = self.last
        self.has_last = False
        if self.get(*old) != MAT:
            self.ghost_del(old)
            return False
        self.set(*old, AIR)
        self.ghost_del(old)
        return True

    # ---------- 落点安全 ----------
    def landing_safe(self, cx, ny, cz):
        for dx in (-1, 0, 1):
            for dz in (-1, 0, 1):
                b = self.get(cx + dx, ny, cz + dz)
                if b == AIR or b in HAZARDS or b == MAT:
                    return False
        return True

    # ---------- Down ----------
    def down_tick(self, fx, fy, fz, now, was_static):
        if not self.y_init:
            self.saved_y = float(floor(fy - 1.0))
            self.y_init = True
        dev = fy - (self.saved_y + 1.0)
        rebased = False
        if dev > 1.05 or dev < -1.05:
            if self.rebase_ms == 0 or now - self.rebase_ms > REBASE_DEBOUNCE:
                self.saved_y = float(floor(fy) - 1)
                self.y_init = True
                self.rebase_ms = now
                self.last_down_ms = 0
                self.has_last = False
                self.hazard = False
                self.grounded = False
                rebased = True
        caught = rebased or (fy <= self.saved_y + 1.05)
        due = self.last_down_ms + DOWN_MS
        blocked = False
        if caught and now >= due - JITTER:
            self.last_down_ms = now
            ny = self.saved_y - 1.0
            below = self.get(floor(fx), int(ny), floor(fz))
            if int(ny) < MIN_Y + 1:
                self.grounded = False
                self.hazard = True
            elif below == MAT:
                self.saved_y = ny
                self.grounded = False
                self.hazard = False
            elif below == AIR:
                self.saved_y = ny
                self.grounded = False
            elif below in HAZARDS:
                self.grounded = False
                self.hazard = True
            else:
                self.hazard = False
                if self.legacy:
                    blocked = True
                    self.grounded = True
                else:
                    # 落点层 3x3 全是真实安全实地才释放；否则保持当前层，
                    # 在新列同一层继续补支撑（海面侧入不会被丢下去）。
                    safe = self.landing_safe(floor(fx), int(ny), floor(fz))
                    if was_static or safe:
                        blocked = True
                        self.grounded = True
                    else:
                        blocked = False
                        self.grounded = False
        elif caught and self.grounded:
            blocked = True
        if blocked and self.grounded:
            self.do_remove()
            return
        sy = int(self.saved_y)
        if not self.legacy and sy + 1 > fy + 1e-3:
            sy = floor(fy) - 1
            self.saved_y = float(sy)
            self.y_init = True
        p = (floor(fx), sy, floor(fz))
        p1 = (p[0], sy + 1, p[2])
        if self.has_last and (self.last[0] != p[0] or (self.last[1] != p1[1] and self.last[1] != p[1]) or self.last[2] != p[2]):
            self.do_remove()
        at_p = self.get(*p)
        if at_p == MAT:
            self.last = p
            self.has_last = True
            if not self.legacy:
                self.ghost_add(p)
        elif at_p == AIR:
            above = self.get(*p1)
            if above != AIR:
                ours = self.has_last and self.last == p1
                if ours:
                    self.do_remove()
                elif "placeholder" in above:
                    self.set(*p1, AIR)
            self.place(p, fy)


def body_box(fx, fy, fz):
    x0 = floor(fx - 0.3)
    x1 = floor(fx + 0.3)
    z0 = floor(fz - 0.3)
    z1 = floor(fz + 0.3)
    yb = floor(fy)
    yt = floor(fy + 1.79)
    return x0, x1, z0, z1, yb, yt


def supported(sim: Sim, fx, fy, fz) -> bool:
    """玩家是否站在某块（地形或我们的块）顶面上：AABB 水平重叠且脚底贴着顶面。"""
    if fy <= 0:
        return False
    by = floor(fy - 1e-3)
    top = by + 1
    if abs(fy - top) > 0.05:
        return False
    for bx in range(floor(fx - 0.3), floor(fx + 0.3) + 1):
        for bz in range(floor(fz - 0.3), floor(fz + 0.3) + 1):
            b = sim.get(bx, by, bz)
            if b in (GRASS, MAT):
                return True
    return False


def run_sea(legacy: bool):
    """海面场景：站 (0,1,0) 草方块顶，疾跑 0.281 格/tick，不跳。"""
    sim = Sim(legacy=legacy)
    sim.set(0, 1, 0, GRASS)      # 玩家站的草方块
    sim.set(0, 0, 0, GRASS)      # 它下面的地面（否则 Down 会一直向下“下探”）
    sim.set(0, 0, 1, GRASS)      # 低一层的草方块
    for z in range(2, 20):
        sim.set(0, 0, z, WATER)  # 海面（向前延伸）
    fx, fz = 0.5, 0.5
    fy = 2.0
    vy = 0.0
    prev = (fx, fz)
    log = []
    for t in range(0, 14):
        now = t * 50
        was_static = abs(fx - prev[0]) < 0.02 and abs(fz - prev[1]) < 0.02
        sim.sweep(fx, fy, fz)
        sim.down_tick(fx, fy, fz, now, was_static)
        log.append((t, round(fz, 3), round(fy, 3), floor(fz), floor(fy), sim.hazard))
        prev = (fx, fz)
        # 物理：水平 0.281；有支撑则站住，否则下落
        fz += 0.281
        if supported(sim, fx, fy, fz):
            vy = 0.0
        else:
            vy -= 0.08
            fy += vy
    return sim, log


def case_sea_fixed(fails):
    sim, log = run_sea(legacy=False)
    if sim.violations:
        fails.append(f"海面: 出现放置不变量违反 {sim.violations}")
    # tick 2（钩子看到脚格 z=1、脚 y=2.0）必须补 (0,1,1)
    t2 = [e for e in log if e[0] == 2][0]
    if not (t2[2] == 2.0 and t2[3] == 1):
        fails.append(f"海面: tick2 几何与预期不符 {t2}")
    # 玩家全程不掉：fy 始终 >= 2.0
    if any(e[2] < 1.999 for e in log):
        fails.append("海面: 玩家下落了（应被幽灵块托住）")
    # 最终只有最后一块，且在海面列上方
    if sim.ghost != [(0, 1, 12)] and (0, 1, floor(log[-1][1])) not in sim.ghost:
        fails.append(f"海面: 残块表与预期不符 {sim.ghost}")
    # 世界里的我们的块：同一时刻只有一块
    ours = [p for p, b in sim.world.items() if b == MAT]
    if len(ours) != 1:
        fails.append(f"海面: 应只剩 1 块，实际 {ours}")
    # hazard 标记出现过
    if not any(e[5] for e in log):
        fails.append("海面: 进入海面列后应置 hazardHover")


def case_sea_legacy_repro(fails):
    sim, log = run_sea(legacy=True)
    if not sim.violations:
        fails.append("旧版对照: 预期应出现一次“块写进自己脚格”")
    # 旧版在 z=2 列、fy<2 时写入 (0,1,2)
    bad = [v for v in sim.violations if v.startswith("place (0, 1, 2)")]
    if not bad:
        fails.append(f"旧版对照: 未复现 (0,1,2) 脚格写入，violations={sim.violations}")
    # 旧版重锚丢 has_last → 残块留在海面上方
    if not any(b == MAT and p[1] == 1 and p[2] >= 2 for p, b in sim.world.items()):
        fails.append("旧版对照: 未留下海面上方残块")


def case_clamp_no_foot_write(fails):
    """玩家已悬空在脚格层（fy=1.5），savedY 仍为 1：不能把块写进脚格。"""
    sim = Sim()
    sim.set(0, 0, 2, WATER)
    sim.y_init = True
    sim.saved_y = 1.0
    sim.last_down_ms = 0
    sim.sweep(0.5, 1.5, 2.5)
    sim.down_tick(0.5, 1.5, 2.5, 100, was_static=False)
    if sim.violations:
        fails.append(f"钳制: 违反不变量 {sim.violations}")
    if sim.get(0, 1, 2) == MAT:
        fails.append("钳制: 仍然把块写进了玩家脚格 (0,1,2)")
    if sim.saved_y != 0.0:
        fails.append(f"钳制: savedY 应钳到 0，实际 {sim.saved_y}")


def case_release_static(fails):
    """落点 3x3 不安全但玩家静止：释放，落到实地。"""
    sim = Sim()
    sim.set(0, 0, 2, GRASS)
    sim.set(0, 0, 3, WATER)
    sim.set(0, 1, 2, MAT)
    sim.last = (0, 1, 2)
    sim.has_last = True
    sim.ghost_add((0, 1, 2))
    sim.y_init = True
    sim.saved_y = 1.0
    sim.last_down_ms = 0
    sim.sweep(0.5, 2.0, 2.5)
    sim.down_tick(0.5, 2.0, 2.5, 100, was_static=True)
    if sim.get(0, 1, 2) != AIR:
        fails.append("释放: 静止时应收掉垫块")


def case_release_moving_safe(fails):
    """落点 3x3 安全：移动中也释放。"""
    sim = Sim()
    for dx in (-1, 0, 1):
        for dz in range(1, 5):
            sim.set(dx, 0, dz, GRASS)
    sim.set(0, 1, 2, MAT)
    sim.last = (0, 1, 2)
    sim.has_last = True
    sim.ghost_add((0, 1, 2))
    sim.y_init = True
    sim.saved_y = 1.0
    sim.last_down_ms = 0
    sim.sweep(0.5, 2.0, 2.5)
    sim.down_tick(0.5, 2.0, 2.5, 100, was_static=False)
    if sim.get(0, 1, 2) != AIR:
        fails.append("释放: 落点 3x3 安全时移动中也应释放")


def case_keep_moving_unsafe(fails):
    """落点 3x3 不安全且移动中：保持当前层，在新列同层补块。"""
    sim = Sim()
    sim.set(0, 0, 2, GRASS)
    sim.set(0, 0, 3, WATER)
    sim.set(0, 1, 2, MAT)
    sim.last = (0, 1, 2)
    sim.has_last = True
    sim.ghost_add((0, 1, 2))
    sim.y_init = True
    sim.saved_y = 1.0
    sim.last_down_ms = 0
    # 玩家已到 z=3 列（脚 y=2.0，站在 (0,1,2) 上），下方 (0,0,3) 是水
    sim.sweep(0.5, 2.0, 3.5)
    sim.down_tick(0.5, 2.0, 3.5, 100, was_static=False)
    if sim.get(0, 1, 3) != MAT:
        fails.append("保持: 应在 (0,1,3) 补块托住玩家")
    if sim.get(0, 1, 2) == MAT:
        fails.append("保持: 旧列 (0,1,2) 应被收掉")
    if sim.hazard is not True:
        fails.append("保持: 水上方应置 hazardHover")


def case_ghost_reclaim(fails):
    """g_hasLast 丢失后（重锚/身体清理）：玩家离开，残块应被回收。"""
    sim = Sim()
    sim.set(0, 1, 2, MAT)
    sim.ghost_add((0, 1, 2))
    sim.has_last = False
    # 玩家已掉到水里、离开了那一列
    sim.sweep(0.5, 0.5, 6.0)
    if sim.get(0, 1, 2) != AIR:
        fails.append("残块: 玩家离开后应回收 (0,1,2)")
    if sim.ghost:
        fails.append(f"残块: 表应清空，实际 {sim.ghost}")


def case_ghost_keep_under_foot(fails):
    """玩家还踩着它：不能收。"""
    sim = Sim()
    sim.set(0, 1, 2, MAT)
    sim.ghost_add((0, 1, 2))
    sim.has_last = False
    sim.sweep(0.5, 2.0, 2.5)
    if sim.get(0, 1, 2) != MAT:
        fails.append("残块: 玩家还踩着时不应收掉")
    if (0, 1, 2) not in sim.ghost:
        fails.append("残块: 还踩着时应保留表项")


def case_ghost_not_ours(fails):
    """格子已被服务端/玩家改掉：只删表项，不写空气。"""
    sim = Sim()
    sim.set(0, 1, 2, GRASS)
    sim.ghost_add((0, 1, 2))
    sim.has_last = False
    sim.sweep(0.5, 0.5, 6.0)
    if sim.get(0, 1, 2) != GRASS:
        fails.append("残块: 别人的方块不应被清掉")
    if sim.ghost:
        fails.append("残块: 非我们的方块应删表项")


def auto_jump_gate(mode, down_jump, hazard_hover, hazard_under, up_blocked=False):
    """镜像 autoJump 的门禁（1.7.16）：Down 下只要脚下/脚格是危险方块，无论是否滞空都写跳跃位。"""
    if mode == 2 and not down_jump and not hazard_hover and not hazard_under:
        return False
    if mode == 0 and up_blocked:
        return False
    return True


def case_down_hazard_under_jump(fails):
    """Down 模式：脚下是危险方块（hazardUnder=true）但尚未悬停（hazardHover=false）时也要跳。"""
    if not auto_jump_gate(2, False, False, True):
        fails.append("跳跃门禁: Down + 脚下危险方块(未悬停) 应放行自动跳跃")
    if auto_jump_gate(2, False, False, False):
        fails.append("跳跃门禁: Down + 脚下安全 不应放行自动跳跃")
    if not auto_jump_gate(2, True, False, False):
        fails.append("跳跃门禁: Down + 用户开启 downJump 应放行")
    if auto_jump_gate(0, False, False, False, up_blocked=True):
        fails.append("跳跃门禁: Up + 头格被堵(悬停跳跃) 不应写跳跃位")
    if not auto_jump_gate(0, False, False, False, up_blocked=False):
        fails.append("跳跃门禁: Up 正常上升 应写跳跃位")


def main() -> int:
    fails: list[str] = []
    case_down_hazard_under_jump(fails)
    case_sea_fixed(fails)
    case_sea_legacy_repro(fails)
    case_clamp_no_foot_write(fails)
    case_release_static(fails)
    case_release_moving_safe(fails)
    case_keep_moving_unsafe(fails)
    case_ghost_reclaim(fails)
    case_ghost_keep_under_foot(fails)
    case_ghost_not_ours(fails)
    for f in fails:
        print("FAIL", f)
    print("result:", "PASS" if not fails else f"{len(fails)} FAILED")
    return 0 if not fails else 1


if __name__ == "__main__":
    raise SystemExit(main())
