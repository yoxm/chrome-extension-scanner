# Chrome Extension Permission Scanner

Open `index.html` in Chrome with `scanner.js`, `ui.js`, `audit-data.js` and `vendor/` beside it. The same folder can be served as a static site at the EP03 address. [GitHub Pages](https://yoxm.github.io/chrome-extension-scanner/)

After the page loads, you can disconnect and use all four presets, drop a CRX or ZIP, paste a manifest, simulate site access, and download the audit JSON. The monitor excludes first-party page assets. While scanning, the page has no network transport and its policy blocks programmatic connections. The exported JSON can contain extension metadata and test origins you supplied.

| Fictional sample | Default score | Main grants |
| --- | ---: | --- |
| Least-privilege PDF tool | 3 | activeTab, storage |
| Over-privileged coupon tracker | 75 | Broad hosts, cookies, combination |
| December 2024 OAuth profile | 90 | Broad hosts, cookies, exposed resources, activeTab, storage, combination |
| MV3 script-injector profile | 77 | Broad hosts, scripting, exposed resources, combination |

From the episode directory, regenerate the unsigned CRX3 and ZIP parser fixtures and test the tool with the commands below. Fixtures live in `assets/fixtures/`. All demo JavaScript consists of inert comments. The December preset uses illustrative inputs for 90 points.

```sh
python3 tools_src/make_demo_crx.py
node tools_src/test_tool.mjs
```

The scanner evaluates declared and optional permissions, deduplicates aliases, applies the supplied combination bonuses and caps the sum at 100. The ownership model assigns one point per three months of age up to 12, plus eight after a publisher or domain change. Both apply only with a broad host declaration and auto-updates enabled in the model. The runtime simulator compares the origin you entered with the selected host policy. It models passive cookie and page-script paths and surfaces other capabilities separately.

The static linter scans package JavaScript as UTF-8 text, including comments and strings. Large and unreadable sources count as skipped. A manifest-only scan cannot inspect code. Permission scores, linter signals, and the simulated access state are review aids. Use Chrome’s Details screen to change live settings. The ZIP parser accepts a root-level manifest and uses the CRX header to find its payload. It does not validate publisher signatures.

The bundled fflate distribution and its license are copied byte for byte from the supplied vendor assets. [License](vendor/fflate.LICENSE.txt)

## EP03 制作交接

本地工具已通过 Chrome 文件模式验收。固定 Pages 地址在本次核验时返回 404，发布前需将 `tool/` 的内容部署为站点根目录。

在本集目录使用 macOS Swift 工具链、Python 3.10+、Node 和带 libx264 / AAC 的 FFmpeg。音床读取已有试播集的 `../../pilot_humidifier_60s/build/`，用该集的 `timeline.json` 恢复原配乐及拟音的音量包络。

```sh
./build_all.sh --prepare
```

这会验收工具、编译两支渲染器、生成两张封面和估时字幕与元数据。估时版的长片、短片分别约 8:40、0:34，时间轴位于 `build/preview/`。

在已可用的本机 VoiceStudio 会话中，从 [SCRIPT_EP03.md](../SCRIPT_EP03.md) 生成正式 Oliver 干声，再运行成片管线。

```sh
python3 tools_src/synth_ep03_takes.py
./build_all.sh
```

如果已有 43 个 48 kHz 单声道 PCM16 干声，放入 `build/takes/c01.wav` 至 `c38.wav` 和 `build/short_takes/s01.wav` 至 `s05.wav`，先运行 `python3 tools_src/synth_ep03_takes.py --from-takes`。两个正式时间轴决定成片、字幕、章节和抽帧。正式视频通过 QC 后进入 `output/`。PCM 母带和上传压缩版位于 `build/`，封面预览和报告位于 `build/qa/`。短片 s04 前的数字静音在 PCM 母带上精确锁定为 10,560 个样本。

可选实拍 PNG 放在 `assets/capture/`，文件名为 `chrome_site_access.png`、`scanner_coupon.png`、`scanner_site_lock.png`、`scanner_ownership.png` 和 `scanner_export.png`。没有对应截图时，渲染器使用带说明标记的矢量画面。证据镜头直接读取 `assets/docs/` 的原始 PDF。静帧可用 `EP03_BUILD_DIR=build/preview build/render_ep03_full --frame 0 build/qa/frame.png` 预览。

QC 失败时，构建会打印暂存目录。修复验证问题后，可通过 `EP03_RESUME_STAGE=build/ep03_stage.XXXXXXXX ./build_all.sh` 复检现有成片。素材或时间轴有变化时，直接运行新的构建。
