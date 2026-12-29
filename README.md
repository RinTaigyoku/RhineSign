<p align="center"><img src="assets/icon.png" width="96" alt="RhineSign"></p>

<h1 align="center">RhineSign</h1>

<p align="center">Apple ID 个人签名与 iPhone USB 安装。Windows 桌面工具。</p>

<p align="center">
  <a href="https://github.com/RinTaigyoku/RhineSign/releases"><img alt="Download" src="https://img.shields.io/github/v/release/RinTaigyoku/RhineSign?include_prereleases&label=Download&color=c7dc8d&labelColor=18221c"></a>
  <a href="https://github.com/RinTaigyoku/RhineSign/actions/workflows/build.yml"><img alt="Windows build" src="https://github.com/RinTaigyoku/RhineSign/actions/workflows/build.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="MIT" src="https://img.shields.io/badge/License-MIT-c7dc8d?labelColor=18221c"></a>
</p>

<p align="center"><a href="#下载">下载</a> · <a href="#界面">界面</a> · <a href="#怎么用">使用方法</a> · <a href="#几个常见问题">常见问题</a> · <a href="#english">English</a></p>

我做这个工具，就是想把选IPA、Apple ID个人签名和USB安装放到一个窗口里。认证或者网络出问题时，至少能看清卡在哪一步，不至于每次都只弹一句“账号或密码错误”。

支持中文和英文，由 **RinTaigyoku** 维护 · [哔哩哔哩主页](https://space.bilibili.com/630856108)。

## 能做什么

| 功能 | 说明 |
| --- | --- |
| Apple ID个人签名 | 自由选择IPA，支持双重认证、团队选择、标准应用扩展（`.appex`）保留或省略，自动省略嵌套Watch伴生应用并无损保留大小写同名资源，结果单独输出 |
| 完整个人签名权限 | 默认自动赋予App Groups应用组权限（主应用与扩展共享容器），可选开启大内存权限（Increased Memory Limit），并兼容LiveContainer钥匙串共享组 |
| 常用IPA兼容选项 | 可选开启「文件」App文档访问（`UIFileSharingEnabled`）以及移除`UISupportedDevices`机型限制，不改动原IPA |
| USB连接与安装 | 读取iPhone、带入UDID、安装已签名IPA，也可以签名完直接接着安装 |
| 认证容错与代理兜底 | 默认直连Apple服务；单请求级HTTP/1.1无脏连接池，补齐2026年12月GrandSlam协议头解决`-20970`/`-29004`，支持5节点健康Anisette轮换、DPAPI身份缓存复用、开发接口瞬断重试与TUN虚拟网卡检测提示 |
| 可选记住账号 | 默认关闭；勾选后用Windows当前用户加密保存在本机，取消勾选就删掉 |
| 证书额度处理 | 碰到7460时列出已有证书，由你自己选并二次确认，不会擅自撤销 |
| 看得见的执行过程 | 默认展开运行详情，把认证、权限配置、签名、打包、校验、安装和网络故障分类写清楚 |
| 中英切换 | 界面、提示和常见报错都支持中文和英文 |

## 界面

### 个人签名

账号、目标设备和 IPA 放在同一页。“记住账号”位于密码栏下方靠右，签名期间密码继续显示掩码。密码和双重验证码输入框右侧的眼睛按钮可切换显示／隐藏。

![个人签名界面](docs/screenshots/sign-zh.png)

### 设备安装

已有签名的 IPA 可以直接安装，不必重新登录 Apple ID。安装前会再次确认目标设备和文件。

![设备安装界面](docs/screenshots/install-zh.png)

<details>
<summary>设置与关于 / English interface</summary>

![设置与关于](docs/screenshots/settings-zh.png)

![English interface](docs/screenshots/sign-en.png)

</details>

## 下载

从 [Releases](https://github.com/RinTaigyoku/RhineSign/releases) 下载 Windows x64 压缩包，完整解压后打开 `RhineSign.exe`。不要单独移动 EXE，旁边的 `_internal` 也要保留。

**当前版本：3.1.2（`v3.1.2`，Windows桌面版）**，专项修复Apple 2026年12月下旬收紧风控引发的登录`-20970`与`-29004`报错：补齐`capp: Xcode`及完整GrandSlam客户端应用头、切换实测稳定的macOS 15.6标识，支持5节点健康Anisette v3池自动轮换与全新身份重签、带版本号的DPAPI加密身份复用、开发接口瞬断重试、resync `cpd`一致性、损坏IPA明确诊断，以及WebSocket断连死循环和超时修复。[3.1.2更新说明](docs/release-3.1.2.md) · [3.1.1更新说明](docs/release-3.1.1.md) · [3.1.0更新说明](docs/release-3.1.0.md)

## 怎么用

1. 安装 Apple 官方的 Windows 设备软件。程序“设备安装”和“设置与关于”均有下载与帮助按钮，也可以查看 [Apple 官方安装说明](https://support.apple.com/zh-cn/118290)，或打开 [Microsoft Store 的 Apple 设备页面](https://apps.microsoft.com/detail/9np83lwlpz9k)。电脑已经能通过 Apple Devices 或 iTunes 识别手机的话，通常可以直接用。
2. 数据线连接 iPhone，解锁，在手机上信任电脑。打开“设备安装”，刷新并连接设备，UDID 会带到签名页。
3. 在“个人签名”填写 Apple ID、登录密码，选择有权签名且来源可信的 IPA。阅读设置里的服务说明，勾选同意后开始。需要双重认证时，在弹窗输入验证码。
4. 签名完成后，到程序旁的 `签名输出` 找到新 IPA。原文件不会覆盖。可以勾选签名完成后安装，也可以在“设备安装”单独选择已有签名的 IPA。

需要记住账号时，填好密码后勾选密码栏下方的选项即可。保持不勾选时，下次启动仍需手动输入。保存的是本机加密副本，不是把密码写进配置文件。

右上角“−”可最小化到 Windows 任务栏，点击任务栏图标恢复。最小化不会取消签名或安装；“×”是关闭窗口，运行中的任务会先要求确认。

安装会再次显示文件和目标设备。同包名应用可能覆盖更新，程序不会为了安装而自动卸载旧 App。重要数据请自己备份。首次运行个人签名应用时，还可能需要在手机设置中信任开发者、启用开发者模式。

## 几个常见问题

**7460 是密码错了吗？** 不是。它表示个人开发证书数量达到上限。工具会列出现有证书，默认不选、不撤销。只有你选择一张，并在第二个确认框确认，才会替换这一张。依赖旧证书的其他自签 App 可能需要重新签名；不认识的证书不要随便撤销。

**免费账号能一直用吗？为什么才过了一两天 App 就突然变成「尚未验证」且点验证没反应？** 有效期、设备数、App ID 与安装数量由 Apple 限制，免费账号 7 天到期需重签。但如果**还没到 7 天就突然全部闪退、设置里变成「尚未验证」且点「验证 App」毫无反应**，几乎都是因为**免费 Apple ID 最多只能同时保留 2 张个人开发证书**：当你在同一账号上混用其他自签工具（如爱思助手、SideStore、Sideloadly、AltStore 等）时，那些工具在名额满后会直接静默吊销最老的证书，导致原本用 RhineSign 证书签过的 App 全部被 Apple 判定失效。解决办法很简单——**不要卸载旧 App**，直接用 RhineSign 重新签名覆盖安装即可（数据会保留），平时尽量固定只用一个签名工具。

**扩展和插件怎么选？** 3.0能识别标准的`PlugIns/*.appex`。选保留会给每个扩展单独签一份描述文件（会多占App ID），开启App Groups时会把主应用和所有保留扩展绑进同一个应用组；只签主应用的话，只从输出副本里省掉这些扩展，不动原包。两种方式都会保留主应用的动态库和框架，点取消不会登录Apple。像推送、iCloud、VPN这类仅限付费账号的能力受Apple服务器端限制，免费个人账号无法强开；如果是付费开发者账号并在后台提前开启，程序会从描述文件原样透传签入。

**支持App Groups和大内存权限吗？** 支持。「个人签名」页默认勾选「赋予 App Groups 应用组权限」，会自动注册并绑定`group.<包名>.<TeamID>`；玩大型游戏、模拟器或重负载插件时，可以按需勾选「启用大内存权限（Increased Memory Limit）」。此外还提供「允许「文件」App 访问文档」和「移除机型限制（`UISupportedDevices`）」两个可选开关。

**开着代理登录卡住、连接被重置或者报 -20970 / -29004 / 503 / 429？** 「设置与关于 → 网络设置」里默认勾选了「Apple 认证与开发服务直连（绕过本机系统代理）」，只在登录和签名时对`.apple.com`/`apple.com`生效。3.1.2补齐了Apple 2026年12月下旬新增的`capp: Xcode`与GrandSlam应用头校验（根治有效账号误报`-20970`与`-29004`），并加入5节点健康Anisette v3池自动轮换、全新身份重签（最多10轮）以及Windows DPAPI加密缓存复用（`.rhinesign-anisette.dpapi`，不含账号密码和会话）。如果仍然撞`-29004`，建议先在Windows设置里同步一下系统时间；如果本机开着VPN的TUN虚拟网卡模式，软件也会直接提示关掉TUN或切换节点。

**识别不到手机怎么办？** 先检查数据线、解锁和信任状态，再检查 Apple Mobile Device Service。只支持 USB，不会自动连接网络设备。

**会保存密码吗？** 默认不保存。勾选“记住 Apple ID 和密码”后，用 Windows 当前用户加密保存在程序旁 `.rhinesign-account.dpapi`，下次打开自动填入。取消勾选就删除，验证码和登录会话始终不保存。认证请求发送给 Apple，认证辅助数据来自第三方 `ani.iloader.app`。签名私钥同样由 Windows 当前用户加密，存放在 `.签名密钥`，用于复用证书；不要分享账号缓存和密钥目录。配对记录由 Apple 本地设备服务管理。没有遥测、后台自动更新或自动撤销证书。

**大 IPA 会不会很占内存？** USB 传输使用固定 1 MiB 缓冲，不整包读入内存。签名需要解包和重新压缩，磁盘建议预留原 IPA 大小三倍的空间。取消可能留下临时构建目录，确认没有任务运行后可以删除 `临时构建`；不要删除密钥目录。

## 源码与构建

| 位置 | 内容 |
| --- | --- |
| `window.py`、`qt_dialogs.py` | 桌面界面、验证弹窗与证书选择 |
| `operations.py`、`security.py` | 任务调度、本机加密存储与输入检查 |
| `engine/src/` | Apple ID 认证、签名校验和 USB 设备安装 |
| `tests/`、`.github/workflows/build.yml` | 检查与 Windows 发布包构建 |

反馈问题可以到 [Issues](https://github.com/RinTaigyoku/RhineSign/issues)，附上软件版本、操作步骤和失败阶段。请遮挡账号、设备标识，不要上传密码、验证码、签名密钥或完整描述文件。

窗口使用 Python/Qt，认证与签名、USB 连接和安装使用 Rust。签名依赖固定版本，并包含嵌套动态库权限格式修正；签名后会检查代码结构，再重新打包并核验资源。

```powershell
python -m pip install PySide6-Essentials==6.10.0
python patch_signing_dependency.py
cargo test --locked --release --manifest-path engine/Cargo.toml
cargo build --locked --release --manifest-path engine/Cargo.toml
python -m unittest discover -s tests -v
python engine/collect_licenses.py
python -m pip install pyinstaller==6.16.0
python scripts/package.py
```

Windows 发布流程在 `.github/workflows/build.yml`。发布附带校验和、依赖许可和对应源码，修改后可以重新编译并替换 `_internal/engine/rhinesign-engine.exe`。Python 3.12，Rust stable。

自己的代码采用 MIT 许可。依赖保留各自许可，特别是修改后的 `apple-codesign-quick` 采用 LGPL-2.1-or-later，对应源码随每次发布提供。

界面常用图标采用 [Font Awesome Free](https://fontawesome.com/) 7.3.1，由 Fonticons, Inc. 提供，SVG 图标遵循 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)；原始文件与署名保留，程序只在显示时调整颜色和尺寸。GitHub、哔哩哔哩品牌图标分别用于对应服务链接。完整说明见 [第三方许可](THIRD_PARTY_NOTICES.txt)。

## English

RhineSign is a Windows desktop app for Apple ID personal signing and USB installation of signed IPAs. Maintained by **RinTaigyoku**. Switch the interface language with **中文 / EN**; the choice is remembered locally.

Download the Windows x64 archive from [Releases](https://github.com/RinTaigyoku/RhineSign/releases), extract the entire folder and run `RhineSign.exe`. Install Apple's device drivers/services, connect and trust your iPhone, then choose a device. Sign an arbitrary IPA with your Apple ID, or install an already signed IPA without signing in again. Existing apps are never automatically uninstalled.

The Devices and Settings pages link to [Apple's official setup instructions](https://support.apple.com/en-us/118290) and the Apple Devices listing in Microsoft Store. Use the eye buttons to show or hide a password or verification code. The title bar's minimize button keeps the operation running in the Windows taskbar.

**Version 3.1.2 (`v3.1.2`)** is the current Windows desktop release, fixing Apple's late-December 2026 `-20970` and `-29004` login rejections with `capp: Xcode`, full GrandSlam Xcode client headers, a coherent macOS 15.6 identity, automatic identity regeneration across a 5-server healthy Anisette v3 pool, versioned DPAPI-encrypted caching of Apple-accepted Anisette identities, developer API transport retries, resync `cpd` alignment, corrupt-IPA diagnostics, and WebSocket timeout/EOF fixes, alongside the full automated Rust, Python, offline extension matrix, and frozen UI verification suites. Apple account limits, expiry, signature verification, and Developer Mode still apply.

Remembering the Apple ID and password is off by default. If enabled, Windows encrypts them for the current user in `.rhinesign-account.dpapi`; unchecking removes them. Verification codes and login sessions are never saved. Authentication goes to Apple; helper data comes from `ani.iloader.app` (with automatic fallback across 5 healthy Anisette v3 servers). Private signing keys are also encrypted for the current Windows user. Do not share account caches, the private-key folder or pairing records. No telemetry or automatic certificate revocation.

What is new in 3.1.2: complete fix for Apple's December 2026 `-20970` (valid accounts rejected at `GsService2/init`) and `-29004` ("possible environment mismatch") checks by sending `capp: Xcode` in `cpd` (without `X-Apple-I-MD-RINFO`), `X-Apple-Client-App-Name: Xcode`, `X-Apple-I-Client-Bundle-Id: com.apple.dt.Xcode`, `X-Apple-I-SRL-NO: C02000000000`, and a coherent real macOS `Mac OS X;15.6` identity; automatic fresh identity rotation across 5 healthy Anisette v3 servers on `-29004` / `-22410` / `-332000` (up to 10 attempts); versioned DPAPI-encrypted local caching of Apple-accepted Anisette identities (`.rhinesign-anisette.dpapi`, no credentials or session tokens stored); transport and 429/5xx retries across developer portal and entitlement APIs; resync `cpd` alignment in `login_inner`; 2FA `serviceErrors` detection and retry prompt; clear diagnostics for corrupt source IPAs; throttled USB progress reporting and cross-volume save fallback; WebSocket EOF busy-loop and HTTP/frame timeout fixes in `RemoteV3AnisetteProvider`; and `-29004` / `-332000` / `429` auto route fallback. All previous 3.1.x / 3.0.x capabilities remain included.

Build instructions are above. Source is MIT; dependencies retain their licenses. Corresponding source for the patched LGPL signing library is included in each release. This is an unofficial community project.
