# Android game shell with system-wide vInputKit — design

Status: draft for approval. Name: **Motus** (the shell). The input service is **vikd** (working name).

## Intent

Turn any rooted Android device into a dedicated game console that never looks or feels like a phone. On boot the
user lands in a controller-driven interface modelled on SteamOS game mode. Android's own home screen, status bar,
navigation bar and menus never appear. vInputKit runs underneath the whole OS, the way Steam Input does on SteamOS,
so every game (controller, keyboard/mouse or touch-only) can be played with per-game controller layouts.

It is for the owner's own devices first: Android handhelds and Android phones, all rooted. Phone features (calls,
SMS, notifications) do not matter on any of them.

## Target devices

| Device | Android (API) | SoC / ABI | Controls |
|---|---|---|---|
| Nvidia Shield Portable | 5.1 (22) | Tegra 4, armeabi-v7a only | Built-in pad |
| Moqi i7s (first test device) | 8.1 (27) | SD710, arm64 | Built-in pad `i7s-gamepad`, bezel START/SELECT on the touch controller |
| AYN Odin (1) | 10 (29) | SD845, arm64 | Built-in pad |
| Retroid Pocket 6 | 13–14 (33–34) | SD 8 Gen 2, arm64 | Built-in pad |
| Owner's Motorola phone | 14–15 (34–35) | arm64 | None built in; Bluetooth/USB controllers and touch |

Range: **API 22 to 35, armeabi-v7a and arm64-v8a.** All devices have full root. Current Magisk needs Android 6+,
so the Shield Portable needs an older root solution; the package must not depend on features of a specific Magisk
version (plain `su` + a boot script is the lowest common denominator).

## Goals

1. **Shell replaces Android's UI.** Set as the default home app; system bars hidden everywhere; Android Settings,
   recents and notification shade never reachable by accident. Boots straight into the shell.
2. **SteamOS-style layout** (original look, see anti-goals):
   - Home: a horizontal row of recently played games with large art, plus shelves (e.g. "Recently added").
   - Library: a grid of every installed game/app, with tabs (All, Games, Apps; favourites).
   - Main menu (one button): Home, Library, Store (opens the device's app store), Settings, Power.
   - Quick Access Menu (QAM, one button, works **over a running game**): Wi-Fi, Bluetooth, brightness, volume,
     performance profile, battery, controller layout for the current game, exit game.
   - Shell settings: display, controllers, performance, about.
   - Power: sleep, restart, power off.
3. **System-wide vInputKit (vikd).** A native root service that:
   - takes exclusive control of real input devices (built-in pads, connected controllers);
   - runs the vInputKit engine (`core/`, plain C99, `vik.h`) on them every frame;
   - outputs a virtual gamepad, keyboard, mouse and touchscreen that all apps see instead;
   - switches the active layout automatically when the foreground app changes (per-game layouts, a default
     layout otherwise);
   - catches a global button combo (the "Steam button" equivalent) and tells the shell to open the QAM or main menu,
     even when a game is in front.
4. **Works with touch and without built-in controls.** On phones, the shell is fully usable by touch, and controllers
   can connect/disconnect at any time.
5. **One install.** A single flashable package (Magisk-style module, plus an install path that works without current
   Magisk) installs vikd, the shell as a system/privileged app, and the boot-time setup.
6. **Performance profiles, generalized.** The Moqi's `moqiperf` (game / balanced, CPU min freq, GPU min power level,
   top-app scheduler boost, deadline I/O) becomes a per-device-family module the QAM toggles. Thermal limits are never
   touched.

## Non-goals (for this project)

- Phone features: calls, SMS, notifications, carrier anything.
- A configurator UI for editing layouts on Android in the first release. Layouts are Steam Input v3 `.vdf` files the
  user (or we) provide; the QAM only picks between existing layouts. An on-device editor is a later phase.
- A game store, downloads manager, achievements, friends or any other online service. "Store" just opens the device's
  existing app store. The one exception is cover-art downloads (below).
- Unrooted devices.
- Emulator front-end features (scraping ROM collections, per-ROM launch) — the library lists installed apps.

## Anti-goals (failure even if it works)

- **Android peeking through.** If the status bar, nav bar, Android home or Android recents shows up during normal use,
  the product has failed.
- **Input lag or dropped input.** vikd sits between every button and every game; it must add no noticeable latency
  (target: under one frame at 60 Hz from evdev event to virtual-device event) and must never lose or stick a button.
- **Bricking or boot-looping a device.** Anything the package changes at boot must have an escape: if the shell or vikd
  crashes repeatedly, the device must still boot to a usable state with input working (vikd releases its device grab
  on exit; a crash loop disables the module).
- **Stutter on the weakest device.** The shell must stay smooth (60 fps scrolling) on the Shield Portable's Tegra 4.
- **Using Valve's assets or trademarks.** The layout resembles SteamOS; logos, icons, fonts, sounds and the "Steam"
  name are not used. All art is original.

## Constraints

- Android API 22–35; armeabi-v7a and arm64-v8a.
- Root required; must work with Magisk (current, 6+) and with an older root solution on Android 5.1.
- vInputKit source is proprietary (kaioh1990/vInputKit, `core/`); this project links it, it does not change its
  licence. vInputKit's Android Java/JNI layer (`android/`) is in-app only and has never run on a device — vikd uses
  the C core directly, not that layer.
- Per-device quirks exist and must be data, not code paths: e.g. the Moqi's START/SELECT come from the touchscreen
  controller (`goodix-ts`, `BTN_START`/`BTN_SELECT`), not the gamepad device.
- System-bar hiding differs by version: `settings put global policy_control immersive.full=*` works up to Android 10
  and was removed in 11; Android 11+ needs another mechanism (root-applied).

## Approaches considered

**Input service:** one sensible design — a native C daemon on the Linux input layer: `EVIOCGRAB` on the real
`/dev/input/event*` devices, the vInputKit engine, and virtual devices through `/dev/uinput`. This is how Steam
Input works on SteamOS. Alternatives rejected: an Android accessibility service (cannot grab hardware, adds latency,
cannot synthesize gamepad input), or vInputKit's in-app Android library (only works inside our own app).

**Shell UI** (owner picked A):

- **A. Standard Android views in Java, minSdk 22 — chosen.** Light enough for Tegra 4, built-in D-pad focus
  navigation restyled to look like SteamOS, one code path for API 22–35. Cost: the SteamOS look (blur, animated
  cards) is hand-built.
- B. Jetpack Compose. Faster to build polished screens; heavier startup and rendering, would likely stutter on the
  Shield Portable; weaker controller focus.
- C. Web UI in a WebView (SteamOS's real UI is web-based). Easiest exact look; Android 5.1's WebView is old, slow and
  varies by device — laggy on older handhelds, which defeats the point.

## Decisions made with the owner

- Target devices and range as above; phones get full replacement too, no phone features.
- vInputKit runs system-wide at the lowest level (root daemon), not per-app; extra work is accepted for that.
- Shell built with approach A.
- **Cover art is downloaded automatically and cached on the device.** Source: a free online art database (SteamGridDB
  is the obvious one; the owner signs up for a free API key, entered once in shell settings). Each installed app is
  matched by its label (and package name as a hint); the user can pick a different match or image from the library.
  Images (portrait capsule, wide banner, hero, logo) are stored under the shell's own storage and never fetched again
  unless the user asks. With no network or no match, the shell falls back to the app's banner, then its icon on a
  generated background.
- **One device at a time.** The Moqi i7s (Magisk 31.1) comes first. Each other device's root method and install path
  are settled when that device is brought up. vikd and the shell stay independent of the root method; only the
  installer differs per method, so the first release ships as a Magisk module.
- The shell has **its own Wi-Fi screen** (scan, pick, password, forget) and **its own controller-friendly on-screen
  keyboard** (an IME, so it also serves text fields in games and apps; Gboard never shows). Bluetooth pairing uses
  Android's own screen at first (Claude's proposal), replaced later.
- **Controller → screen taps** for touch-only games is a new vInputKit `main` feature (core output, VDF, editor),
  built by the vInputKit session first, together with bringing vInputKit's Android layer up to `main` (configurator,
  touch overlay, touch editor). vikd consumes it through a uinput touchscreen. Until it lands, vikd ships without
  touch output.

## Decisions proposed by Claude (owner may override)

- **Landscape only.** The shell is landscape (SteamOS-like) on every device, including portrait phones.
- **Menu buttons:** each device's quirk file names a main-menu button and a QAM button: a dedicated Home/guide button
  where the device has one, otherwise a combo. On the Moqi: bezel SELECT opens the main menu, bezel START opens the
  QAM. Controllers without spare buttons use a combo (default: hold SELECT and press START for the main menu, hold
  SELECT and press R1 for the QAM). How games still receive START/SELECT as normal buttons (tap vs hold, or combo
  only) is settled on the device.
- **Communication:** shell ↔ vikd over a local Unix socket with a small line-based protocol (foreground app, active
  layout, open-menu events, performance profile).
- **Foreground detection:** the shell (privileged/system app with root) reports the foreground package to vikd; vikd
  can fall back to polling `dumpsys activity` if the shell is not running.
- **Layouts live in** `/data/adb/vikd/layouts/<package>.vdf` with `default.vdf`; bundled starter layouts for the
  built-in pads.
- **Virtual gamepad identity:** an Xbox-compatible vendor/product id so every Android version maps it with its stock
  key layout.
- **Repository:** `kaioh1990/kaioh-shell` (private); vInputKit is consumed from its `main` like its other
  projects.
- **Several controllers:** each physical controller becomes its own virtual gamepad (its own player), as Steam does.
  The built-in pad is player 1. Layouts are chosen per game *and* per controller type (built-in pad, Xbox-style,
  DualSense/DS4, generic), with several named layouts allowed per game:
  `/data/adb/vikd/layouts/<package>/<controller-type>/<name>.vdf`, the chosen one recorded in
  `/data/adb/vikd/selection.json`, and `default/<controller-type>/default.vdf` as the fallback.
- **Gyro is a first-class feature in release 1** (the name Motus comes from it: gyro motion is what started
  vInputKit). Two sources, both in the first release:
  - the device's own motion sensor (the Moqi has an STMicro LSM6DSM gyroscope behind Qualcomm's sensor hub, reachable
    through Android's sensor framework, not raw evdev). The shell's process reads it with SensorManager and streams
    samples to vikd over the socket; vikd feeds them to the engine as the device gyro (the iOS layer's
    GyroLook / device-gyro equivalent). A native NDK sensor reader inside vikd is the builder's option if latency
    needs it;
  - controller motion from evdev where the controller exposes it (DualSense/DS4 motion nodes).
  Gyro aim on the handheld itself must work on the Moqi before the first milestone counts as done.
- **Performance profiles:** "generalized" means the Moqi's `moqiperf` first (it exists: the `moqi-tune` Magisk module
  on the Moqi, source at `D:\Moqi-i7s-root\moqi-tune` on the owner's PC), then one profile per SoC family as each
  device is brought up.
- **Hardware access:** Claude has adb root on the Moqi through the owner's Windows PC (KAIOH-BEQUIET); its evdev
  layout is captured (`C:\Users\Travis\Documents\Moqi-i7s\button-capture.txt`, `survey.txt`). Other devices are
  brought up when the owner connects them. Phase 1 starts by recording evdev streams on the Moqi for host tests.

## Left to the builder

- Exact virtual-device descriptors, the uinput touchscreen for touch-only games, timing loop design.
- System-bar hiding mechanism per Android version, and how the QAM overlay is drawn over games (overlay window
  permission granted via root).
- Art direction within the anti-goals; animation details.
- Packaging details for the pre-Magisk-6 path on Android 5.1.
- Test strategy (vInputKit's own `tests/run.sh` stays green; vikd gets host-side tests with recorded evdev streams).

## Rough phases (sizing, not the plan)

1. vikd on the Moqi: grab, engine, virtual gamepad, default layout, safe release on exit.
2. Shell skeleton: home app, library grid, controller focus, launch games, hide Android UI on 8.1.
3. QAM over games via vikd's global combo; performance profiles; per-game layout switching.
4. Portability: Android 5.1 (Shield), 10, 13–15; phones with external controllers and touch.
5. Packaging as one install; crash-loop safety.
6. Later: on-device layout configurator (port of the iOS configurator), touch-only game mapping polish.
