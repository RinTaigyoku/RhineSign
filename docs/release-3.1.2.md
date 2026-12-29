# RhineSign 3.1.2｜修复Apple登录-20970/-29004报错与底层稳定性优化

这版专门解决2026年12月下旬起Apple连续收紧登录校验后高频出现的`-29004`和有效账号也报`-20970`的问题，顺手把开发接口瞬断重试、损坏IPA诊断、2FA重输提示、Anisette节点健康筛选和WebSocket死循环一并修干净了。

## 为什么会频繁报 -29004 和 -20970

2026年12月21日和26日，Apple的GrandSlam认证网关连续加了两轮校验：
1. 第一轮对旧版macOS 10.12客户端标识和缺序列号的新签发Anisette身份大量返回`-29004`（`possible environment mismatch`）；
2. 第二轮开始强制校验客户端应用标识：如果`cpd`里没带`capp: Xcode`，或者请求头缺了`X-Apple-Client-App-Name`、`X-Apple-I-Client-Bundle-Id`、`X-Apple-I-SRL-NO`，哪怕Apple ID和密码完全正确，第一步`GsService2/init`也会直接退回`-20970`。

另外实测还发现社区近期流传的虚假`27.2.1`标识会被Apple `startMachineProvisioning`直接掐断连接，所以这版直接换成了实测稳定直通的真实macOS 15.6标识。

## 3.1.2 改了什么

1. **补齐2026年12月Apple GrandSlam协议头与`cpd`字段（根治`-20970`与`-29004`）**：
   - 在`cpd`补上`capp: "Xcode"`（同时不附带会触发`-29004`的`X-Apple-I-MD-RINFO`）；
   - 请求头补齐`X-Apple-Client-App-Name: Xcode`、`X-Apple-I-Client-Bundle-Id: com.apple.dt.Xcode`、`X-Apple-I-SRL-NO: C02000000000`；
   - 统一采用实测稳定的真实macOS 15.6标识（`<MacBookPro18,3> <Mac OS X;15.6;24G84>` + `Darwin/24.6.0`），省去多余的`/v3/client_info`往返请求。
2. **-29004 / -22410 / -332000 自动重签身份 + 5节点健康Anisette v3池轮换**：
   - 剔除TLS证书已失效的`ani.846969.xyz`，保留5个实测低延迟在线节点（`ani.iloader.app`、`new.ani.sidestore.io`、`ani.sidestore.io`、`ani.stikstore.app`、`ani.sidestore.app`）；
   - 进入双重认证前如果遇到`-29004`、`-22410`、偶发`-332000`或Anisette波动，立即作废旧身份并切换节点重新生成全新随机身份重试（最多10轮，登录等待放宽至240秒）；断网等传输错误则严格限制在3次以内，不再空转；
   - 如果开启了系统代理，遇到`-29004`、`-332000`、HTTP 429或503时还会自动切换直连/代理兜底试一次；
   - 缓存身份首次遇`-20970`时自动清缓存用新身份重跑一次，全新身份报`-20970`则立即停止，绝不连续重试触发锁号。
3. **带版本号的DPAPI加密身份缓存复用**：
   - 一旦某次签发的身份被Apple放行（成功登录或顺利进入2FA弹窗），会通过Windows当前用户DPAPI加密保存在程序旁`.rhinesign-anisette.dpapi`（仅含匿名身份状态、节点与缓存版本号`v: 2`，不含账号密码和会话），后续签名直接复用；旧版无版本号缓存会自动作废重签。
4. **底层`isideload`与大包体验全栈修复**：
   - 为`DeveloperSession`所有开发接口请求及大内存权限（`Increased Memory Limit`）PATCH请求补齐传输瞬断与429/502/503/504自动退避重试，避免大型IPA走到一半遇单次网络抖动白签；
   - 修复`login_inner`触发Anisette resync（hsc 434）后第二步`o=complete`仍沿用旧`cpd`的bug；
   - 修复`RemoteV3AnisetteProvider`在WebSocket意外关闭时`else { continue }`导致的100% CPU死循环，补齐HTTP 10s/18s与WebSocket 15s建连/20s单帧超时；
   - 补齐受信任设备2FA页面的`serviceErrors`报错解析，以及验证码输错/过期重试时的弹窗明确提示；
   - 源IPA内部存在CRC坏块或压缩流损坏时，直接给出明确中文/英文提示，不再只报`IO/InvalidData/none`；
   - 优化大型IPA通过USB传输时的进度事件节流（3.5GB包由3500+次刷屏降至约140次），并为成品保存增加跨卷移动兜底。

## 验证情况

- **真机实测通过**：已在真实iPhone与Apple ID环境下实测通过《非人学园》（3.54GB）与《小红书》（208MB）完整个人签名、App Groups权限配置与DPAPI缓存落盘。
- **自动化回归**：Windows CI全套Rust引擎单元测试（0编译警告）、扩展离线矩阵16项、Python/Qt单元测试、冻结成品引擎自检与中英文UI检查20项全部通过。
