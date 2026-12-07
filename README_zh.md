# Stellaris Diplomatic Action Hook（自定义外交行动扩展）

[English](README.md) | 简体中文

[![Platform](https://img.shields.io/badge/platform-Windows%20x64-blue)](#兼容性)
[![Target](https://img.shields.io/badge/Stellaris-4.6.0%20%2B%20legacy-green)](#兼容性)

适用于 **Windows x64 版《群星》（Stellaris）**的原生引擎扩展插件，使 Mod 能够在 `common/diplomatic_actions/` 中**真正新增全新的外交行动**。原版外交行动路径保持完全不变，且**不修改任何游戏原始文件**。

## 功能特性

- **动态词法 Token 注册**：在 `CDiplomaticActionType` 构造时调用引擎自带的 `CStaticLexer::AddDynamicToken` 注册新行动名，消除哨兵值 `0xc` 与 `Diplomatic action is missing token` 报错。
- **通用行动工厂与合成虚表**：当原版工厂 `CreateEmptyAction` 对本插件注册的新 Token 返回 `NULL` 时，构造通用 `CDiplomaticAction` 并装配包含本地化前缀与原生克隆实现的具体虚表。
- **AI 主动提议支持**：将合成虚表的 `ShouldAIPropose` 槽路由至引擎原生 `CDiplomaticAction::ScriptedShouldAIPropose`，使 AI 帝国按脚本 `should_ai_propose` 权重评估是否主动发起新行动。
- **`AI_acceptance_base_value` 接受度基数支持**：经原版行动数据库自证偏移可信后，仅对本插件注册的新 Token 在 `GetAIAcceptance` 返回值中计入脚本配置的 `AI_acceptance_base_value`。
- **运行时动态解析**：通过字符串锚点与指令调用链自动识别构造函数签名（`4.6.0` 五参数 / 旧版三参数）、工厂、偏移与 AI 钩子，同时兼容早注入与晚注入（自动回扫数据库补齐 Token）。

## 安装

### 前置依赖

请先安装并启用 `stellaris_mod_injector`（代理 DLL 或外部 EXE 注入器）。

### 安装步骤

1. 将 `diplo_action_hook.dll` 放入游戏目录下 `injected_mods/` 的一层子目录：

```text
Stellaris/
├── stellaris.exe
├── dxgi.dll                                      # 来自 stellaris_mod_injector 的代理 DLL
└── injected_mods/
    └── diplo_action_hook/
        └── diplo_action_hook.dll
```

2. 启用定义了自定义外交行动的 Mod（本目录附带可直接启用的示例 Mod [`test_mod/`](test_mod/)）。
3. 正常启动游戏即可。

### 停用与卸载

- **临时停用**：退出游戏后，在 DLL 同目录新建空文件 `diplo_action_hook.dllnoinject`。
- **彻底卸载**：退出游戏后直接删除 `injected_mods/diplo_action_hook/` 目录即可。

## Mod 作者使用示例

在 `common/diplomatic_actions/<你的文件>.txt` 中按标准群星语法编写新行动：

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

- 建议显式编写 `should_ai_propose`，避免 AI 落入引擎空权重默认逻辑。
- AI 接受度总分遵循原版规则：`AI_acceptance_base_value + ai_acceptance + 好感额度 > 0`。
- 含中英文本地化的完整可用示例见 [`test_mod/`](test_mod/)。

## 兼容性

| 游戏版本（Windows x64） | 验证状态 | 说明 |
| --- | --- | --- |
| `4.6.0 (3d1a)` | 实机验证 | 已实机验证五参数构造、全部三处钩子、外交界面克隆、`on_accept` 执行、`AI_acceptance_base_value` 评分与仅探测模式。 |
| `4.5.1` | 实机验证（早期版本） | 已验证动态 Token 注册、外交界面虚表槽自检、AI 提议槽与接受度偏移自证。 |
| `3.14.1592653`、`4.2.4`、`4.4.1`、`4.4.2`、`4.4.4`–`4.4.6`、`4.5.0`、`4.5.2`–`4.5.4` | 离线二进制校验 | 三参数入口与完整地址解析断言离线通过；未逐版实机启动验证。 |

- **游戏原始文件**：不修改任何磁盘文件。
- **校验和 / 成就**：Mod 在 `common/diplomatic_actions/` 新增脚本文件会按游戏常规规则改变校验和。
- **存档兼容性**：不改动原版存档格式（除非 Mod 脚本自行写入持久化标记或修正）。
- **多人联机**：联机各方需安装相同插件与 Mod；尚未在真实多人对局中验证联机同步。

## 日志与排障

每次运行会在 DLL 同目录输出 `diplo_action_hook.log`：

| 日志关键内容 | 含义与处理 |
| --- | --- |
| `ready -- define 'action_<your name> = { ... }' ...` | 全部核心钩子安装成功并已就绪。 |
| `registered keyword '<name>' -> token N` | 自定义外交行动已获得有效动态 Token。 |
| `AI propose gate wired: vtable slot +0x...` | AI 主动提议槽已成功接管至脚本实现。 |
| `AI acceptance base field (...): ... -> trusted` | `AI_acceptance_base_value` 字段偏移通过原版数据库分布自证并已启用。 |
| `partial -- action names get real tokens, but no action object will be ...` | 仅动态 Token 注册生效，工厂或虚表合成已安全跳过。 |
| `probe finished: every address resolved; the hook would install` | 仅探测模式全部地址解析通过，未安装钩子。 |

- **仅探测模式**：在 DLL 同目录新建空文件 `diplo_action_hook_probe_only.txt`（或在 `stellaris_mod_injector.ini` 中设 `probe=1`），仅验证解析结果、不安装任何钩子。
- **反馈问题**：提交 Issue 时请附上游戏完整版本号与校验和、Windows 版本及完整的 `diplo_action_hook.log`。

## 已知限制

- 仅支持 Windows x64。
- 长期对局中的真实 AI 主动发起频率与多人联机同步尚未端到端实机验证。
- 在 `3.14.*` 等旧版上，若 `AI_acceptance_base_value` 偏移分布自证未通过（日志写 `NOT trusted`），插件会自动仅关闭该项而不影响核心外交行动功能。

## 从源码构建

### 构建环境

- Windows x64
- MinGW-w64（将 `g++` 加入 `PATH`，或设置 `MINGW_BIN`）
- Python 3 + `capstone`（可选，仅用于反汇编解码器校验工具）

### 构建与离线校验

```bat
build.bat
build\resolve_test.exe "X:\Games\Stellaris\stellaris.exe"
```

构建产物静态链接（无第三方运行库依赖），输出至 `build/diplo_action_hook.dll`。

## 延伸文档

- 示例测试模组：[`test_mod/`](test_mod/)
- 外交行动新增机制逆向分析：[`stellaris_4.5_diplomatic_action_新增机制分析.md`](stellaris_4.5_diplomatic_action_%E6%96%B0%E5%A2%9E%E6%9C%BA%E5%88%B6%E5%88%86%E6%9E%90.md)

## 致谢、许可证与免责声明

- 仅依赖 Windows 系统库，不含第三方运行库依赖。
- **免责声明**：本项目为独立社区开源工具，与 Paradox Interactive 无任何官方关联。
