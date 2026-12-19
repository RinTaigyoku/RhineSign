# RhineSign 3.0｜更新说明与兼容性

3.0这版重点把个人Apple ID能拿到的签名权限、几种常见的砸壳IPA兼容开关，还有GrandSlam认证时的网络容错一次性补齐了。从2.0升过来的话，建议先把3.0解压到独立目录，再把原来的`.签名密钥`、`.rhinesign-account.dpapi`（如果有）和`签名输出`自己迁过去，别直接覆盖旧目录。

## 这版主要改了什么

1. **补齐 App Groups 应用组权限（默认开启）**：
   - 以前RhineSign注册完App ID就直接下描述文件，没调Apple的App Groups接口，导致签出来的包不带`com.apple.security.application-groups`。
   - 3.0现在跟iloader一样，会自动创建或复用`group.<包名>.<TeamID>`（检测到SideStore+LiveContainer组合包时自动对齐`group.com.SideStore.SideStore.<TeamID>`），给主应用和所有保留的扩展开启`APG3427HIY`并绑定应用组，再下载描述文件并校验证书里确实带上了这条权限。
   - 如果原IPA的`Info.plist`里原本就有`ALTAppGroups`，会顺手同步成新的组名；普通IPA不乱加字段。签名页可以随时手动取消勾选。

2. **补齐大内存权限（Increased Memory Limit，按需开启）**：
   - 玩大型游戏、模拟器或者重负载插件容易触发iOS内存杀后台的话，可以在签名页勾选「启用大内存权限（Increased Memory Limit）」。
   - 开启后会通过Apple Developer接口为主应用申请`com.apple.developer.kernel.increased-memory-limit`并核验描述文件；对`.appex`扩展做尽力尝试，避免Apple拒绝给某个小组件开大内存时把主应用一起拦掉。

3. **补齐 LiveContainer / SideStore+LC 钥匙串共享组**：
   - 修掉了之前签名入口传空参数的问题，现在签LiveContainer或SideStore+LiveContainer时会自动补入对应的`keychain-access-groups`（`shared`及`shared.1..127`），对普通IPA没有影响。

4. **新增两项实用IPA选项（均默认关闭，按需勾选）**：
   - **允许「文件」App 访问文档**：往主应用`Info.plist`写入`UIFileSharingEnabled`和`LSSupportsOpeningDocumentsInPlace`，方便直接在iPhone自带「文件」App里导存档、补丁或配置。
   - **移除机型限制（`UISupportedDevices`）**：删掉部分砸壳IPA里锁死特定提取机型的`UISupportedDevices`，解决跨机型安装报错的问题；同时照旧严守`LSSupportsGameMode`、高刷、`CFBundleVersion`等受保护字段不动。

5. **GrandSlam 登录网络容错增强与报错细化**：
   - 针对晚间线路波动或者代理隧道瞬断，在进入2FA弹窗前给URL Bag / GrandSlam / Anisette传输层故障补了最多3次自动退避重试（账号密码错、429限流、2FA拒绝不会乱重试）。
   - 如果本机开着系统代理且GrandSlam仍然连不上，会自动在「直连」和「走系统代理」之间切过去补试一次。
   - 把原本笼统的GrandSlam连接失败细化为连接超时、TLS握手/证书失败、域名解析失败、系统代理/隧道失败、端口拒绝和连接重置六类提示，照旧不输出URL、IP、Token或原始响应。

6. **几处细节修正**：
   - 个人签名页6个开关排成整齐的3×2网格，所有新选项都会记住在本地`.rhinesign-settings.json`（兼容旧配置文件）。
   - 修了切换到英文界面后初始日志里还残留中文「等待选择 IPA。」的问题，以及代理自动回退在边缘情况下状态栏没有复位的问题。

## 验证情况

- **本版自动化与离线验收**：Rust引擎单元测试23项（0编译警告）、标准扩展矩阵离线回归16项、Python/Qt单元测试30项、冻结成品`RhineSign.exe --ui-self-test`中英文界面检查20项均通过；同时用本地网络实测探针核对了`gsa.apple.com`、Apple Root CA与`ani.iloader.app`链路。
- **说明**：3.0本次尚未在新设备上重跑真机USB实测（基础USB配对/签名/安装链路此前已在2.0的iPhone 17 / iOS 26.5.1上实测跑通）。像推送通知、iCloud、Associated Domains、VPN、NFC、Extended Virtual Addressing这类能力属于Apple对免费个人账号的服务器端限制，无法强开；如果是付费开发者账号且在后台给App ID开好了，RhineSign会从描述文件原样透传签入。

遇到问题提Issue时，写清版本号、操作步骤、卡在哪一步和脱敏后的报错就行，不要上传密码、验证码、签名密钥、完整描述文件或完整UDID。
