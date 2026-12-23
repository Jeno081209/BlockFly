# BlockFly

A lightweight ghost-block flight helper for Minecraft Bedrock. It places blocks under your feet so
you can fly, hover and descend without ever touching the ground.

## Features

- **Three flight modes**
  - **Up** – places a block under your feet every tick and keeps you climbing.
  - **Default** – locks onto one Y level and holds it (within ±3 blocks).
  - **Down** – descends one block at a time at a configurable interval.
- **Auto-jump** – writes the engine's jump bit for you, so you keep rising while flying up. In
  **Down** mode it also jumps whenever the block below you (or the block your feet are in) is a
  hazard such as water, lava or fire — airborne or not — so walking off a shore into the sea makes
  you hop up onto the water surface while the ghost floor catches you.
- **HUD button** – tap to toggle, swipe up/down to change mode. Adjustable position, size and
  opacity, with haptic feedback.
- **In-game mod menu** – mode, descent interval, HUD options and haptics; every setting is saved
  and restored on the next launch.
- **Bilingual UI** – Chinese and English, following your system language.
- **One build, three game versions** – addresses are selected at startup by per-version byte
  anchors, and the mod refuses to run on an unknown version instead of guessing.

## What it gives you in survival

Ghost blocks are free — nothing is taken from your inventory — so every one of these costs zero
materials:

- **Never die from a long fall** — step off a cliff, a ravine or a mountain and descend at a
  controlled one-block-per-tick pace, landing on the platform instead of hitting the ground.
- **Climb without pillaring** — go straight up out of a hole, a cave or a ravine with an empty
  inventory: no scaffolding, no dirt tower, no mining break.
- **Bridge gaps and chasms without looking down** — walk forward over an abyss and the floor
  follows you, so you can keep your view on the target.
- **Escape in one press** — hop up a few blocks to break line of sight from mobs, or to reach a
  ledge you cannot jump to.
- **Build precisely in mid-air** — hold one height and place blocks with both hands free instead
  of fighting the touchscreen.
- **Cross hazard areas** — the mod will not drop you into water, lava, fire, cactus or powder snow,
  and it keeps you hopping above them instead.
- **Server-safe pacing** — descent follows the game's own tick rate, so the server does not
  rubber-band you back down.

## Requirements

| Item | Requirement |
|---|---|
| Minecraft Bedrock | 1.26.60.x / 1.26.62.x / 1.26.66.x / 1.26.70.x (arm64-v8a) |
| Launcher | A preload-native capable LeviLauncher (`org.levimc.launcher`, tested on 1.7.x) |
| Device | Android arm64, writable mod directory |

## Installation

1. Copy `BlockFly.levipack` to your device.
2. Open the launcher → **Mods** → **Import**, and select the `.levipack`.
3. Enable the mod, then start the game (the hooks are installed at launch).
4. Enter a world and open **Mod Menu → BlockFly**, or tap the floating HUD button, to switch it on.
5. Swipe the HUD button up/down to change mode; the current mode is shown by the icon.

If the mod does not respond, check `/sdcard/Download/blockfly.log` — it prints the detected game
version and whether the hooks were installed.
