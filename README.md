# Stellaris Diplomatic Action Hook (`diplo_action_hook`)

English | [简体中文](README_zh.md)

[![Platform](https://img.shields.io/badge/platform-Windows%20x64-blue)](#compatibility)
[![Target](https://img.shields.io/badge/Stellaris-4.6.0%20%2B%20legacy-green)](#compatibility)

A native **Windows x64** engine extension plugin for **Stellaris** that lets mods define **brand-new diplomatic actions** under `common/diplomatic_actions/`. Vanilla actions remain completely untouched, and no game files are modified on disk.

## Features

- **Dynamic lexer token registration**: Registers custom diplomatic action names via the engine's `CStaticLexer::AddDynamicToken` instead of failing with the invalid sentinel token `0xc` (`Diplomatic action is missing token`).
- **Generic action factory & concrete vtable**: Synthesizes a valid `CDiplomaticAction` object with concrete localization-prefix and clone implementations whenever the vanilla factory returns `NULL` for a plugin-registered token.
- **Scripted AI proposal support**: Routes the `ShouldAIPropose` vtable slot on synthetic action objects to the engine's `CDiplomaticAction::ScriptedShouldAIPropose`, so AI empires evaluate `should_ai_propose` just like vanilla actions.
- **Scripted `AI_acceptance_base_value` support**: Adds the action's scripted `AI_acceptance_base_value` on top of `GetAIAcceptance` strictly for plugin-registered tokens, after verifying the field offset against the stock action database.
- **Dynamic runtime resolution**: Resolves constructor signatures (5-parameter on `4.6.0` or 3-parameter on legacy builds), factory, offsets, and AI hooks from string anchors and call patterns at startup—supporting both early and late injection.

## Installation

### Prerequisites

Install and enable `stellaris_mod_injector` (proxy DLL or external EXE injector).

### Steps

1. Place `diplo_action_hook.dll` inside a one-level subdirectory under `<Stellaris>/injected_mods/`:

```text
Stellaris/
├── stellaris.exe
├── dxgi.dll                                      # Proxy DLL from stellaris_mod_injector
└── injected_mods/
    └── diplo_action_hook/
        └── diplo_action_hook.dll
```

2. Enable a mod that defines custom entries in `common/diplomatic_actions/` (a complete working sample is included in [`test_mod/`](test_mod/)).
3. Launch Stellaris normally.

### Disabling & Uninstalling

- **Temporarily disable**: Exit Stellaris and create an empty file named `diplo_action_hook.dllnoinject` next to the DLL.
- **Uninstall**: Exit Stellaris and delete `injected_mods/diplo_action_hook/`.

## Usage for Modders

Define new actions in `common/diplomatic_actions/<your_file>.txt` using standard Stellaris syntax:

```pdx
action_example_greeting = {
    icon = "GFX_diplomacy_status_is_friendly"
    auto_accepted = no
    requires_actor_peace = no
    AI_acceptance_base_value = -25

    potential = { always = yes }
    possible = { always = yes }
    proposable = { always = yes }

    should_ai_propose = {
        weight = { base = 10 }
    }
    ai_acceptance = {
        base = 0
        modifier = {
            add = 50
            opinion = { who = from value >= 50 }
        }
    }
    on_accept = {
        log = "action_example_greeting accepted"
    }
}
```

- Always define `should_ai_propose` explicitly so AI empires do not rely on the engine's empty-MTTH default.
- Total AI acceptance follows the vanilla rule: `AI_acceptance_base_value + ai_acceptance + favors > 0`.
- See [`test_mod/`](test_mod/) for a ready-to-enable sample mod with English and Chinese localization.

## Compatibility

| Stellaris Version (Windows x64) | Verification | Notes |
| --- | --- | --- |
| `4.6.0 (3d1a)` | In-game verified | Verified 5-parameter constructor, all 3 hooks, diplomacy UI cloning, `on_accept`, `AI_acceptance_base_value` scoring, and probe-only mode. |
| `4.5.1` | In-game verified (earlier build) | Verified registration, diplomacy check slots, AI proposal gate, and acceptance field self-verification. |
| `3.14.1592653`, `4.2.4`, `4.4.1`, `4.4.2`, `4.4.4`–`4.4.6`, `4.5.0`, `4.5.2`–`4.5.4` | Offline binary check | 3-parameter constructor and full resolver assertions verified offline; not individually tested in-game. |

- **Game files**: Untouched on disk.
- **Checksum / Achievements**: Adding `common/diplomatic_actions/` files in a mod alters the game checksum as normal.
- **Save games**: Custom actions do not change the save format unless your mod scripts store persistent flags/modifiers.
- **Multiplayer**: All players must run the same plugin and mod set; live multiplayer synchronization has not been tested.

## Logging & Troubleshooting

`diplo_action_hook.log` is written next to the DLL on each run:

| Log Entry | Meaning |
| --- | --- |
| `ready -- define 'action_<your name> = { ... }' ...` | All core hooks installed and active. |
| `registered keyword '<name>' -> token N` | Custom action received a valid dynamic token. |
| `AI propose gate wired: vtable slot +0x...` | Scripted `should_ai_propose` is active for custom actions. |
| `AI acceptance base field (...): ... -> trusted` | `AI_acceptance_base_value` offset self-verified against stock actions and enabled. |
| `partial -- action names get real tokens, but no action object will be ...` | Token registration succeeded, but factory/vtable synthesis was skipped safely. |
| `probe finished: every address resolved; the hook would install` | Probe-only check passed without installing hooks. |

- **Probe-only mode**: Create an empty `diplo_action_hook_probe_only.txt` next to the DLL (or set `probe=1` in `stellaris_mod_injector.ini`) to verify address resolution without hooking.
- **Reporting issues**: Attach your full Stellaris version & checksum, Windows version, and `diplo_action_hook.log`.

## Known Limitations

- Windows x64 only.
- Live AI-initiated proposal execution across multi-year campaigns and multiplayer sessions has not been verified end-to-end.
- On `3.14.*`, if the `AI_acceptance_base_value` offset self-check does not match the vanilla distribution (`NOT trusted`), the plugin safely disables only that field while keeping core hooks active.

## Building from Source

### Requirements

- Windows x64
- MinGW-w64 (`g++` in `PATH`, or set `MINGW_BIN`)
- Python 3 + `capstone` (optional, only for LDE validation tools)

### Build & Offline Verification

```bat
build.bat
build\resolve_test.exe "X:\Games\Stellaris\stellaris.exe"
```

The built DLL is statically linked (zero third-party runtime dependencies) and output to `build/diplo_action_hook.dll`.

## Documentation

- Sample mod: [`test_mod/`](test_mod/)
- Detailed reverse-engineering analysis (Chinese): [`mechanism analysis`](stellaris_4.5_diplomatic_action_%E6%96%B0%E5%A2%9E%E6%9C%BA%E5%88%B6%E5%88%86%E6%9E%90.md)

## Credits, License & Disclaimer

- Uses Windows system libraries only (no third-party runtime dependencies).
- **Disclaimer**: This is an unofficial community tool and is not affiliated with or endorsed by Paradox Interactive.
