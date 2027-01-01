# RhineSign 3.1.3｜修复 Apple 2027 年 1 月拉黑固定序列号导致的 -20970 报错

2027 年 1 月 1 日上午，Apple 的 GrandSlam 登录网关新增了一条规则，直接拉黑了全网侧载工具（`isideload`、`iloader`、`BariStore` 与旧版 RhineSign 3.1.2）共用的写死假序列号 `C02000000000` 和 `0`，导致有效账号在登录第一步 `GsService2/init` 就直接返回 `Apple 认证返回码：-20970`。

这版彻底去掉所有写死序列号，并顺手把整套认证与 WebSocket 链路又复查修补了一遍。

## 3.1.3 改了什么

1. **按身份动态生成独立 10 位 Apple Silicon 合法序列号（根治 `-20970` 且防再次统一拉黑）**：
   - 彻底移除写死的 `C02000000000`，每个 Anisette 认证身份都会用 Apple Silicon 官方合法字符表（排除 `A/B/E/I/O/U` 与全零/占位符）随机生成独立的 10 位序列号。
   - 序列号统一写入所有 GrandSlam、机器初始化、2FA、开发接口请求头及 `cpd` 里的 `X-Apple-I-SRL-NO`，前后完全一致。
   - DPAPI 加密身份缓存（`.rhinesign-anisette.dpapi`）升到 `v: 3`，把序列号和对应 Anisette 状态绑定保存；旧版 `v2`（用 `C02000000000` 签发）的缓存会自动作废重签，轮换身份时同步换新序列号。
2. **协议头一致性对齐**：
   - 将 `X-Xcode-Version` 对齐为与 `Mac OS X;15.6;24G84` 配套的 `16.4 (16F6)`，消除此前 macOS 15.6 配 Xcode 27.0 的版本号矛盾。
3. **扩充 7 节点 Anisette v3 池与 `-20970` 容错**：
   - 节点池新增 `https://mac-ani.jkcoxson.com` 与 `https://ani3.stikstore.app`（共 7 个实测可用节点）。
   - 全新身份首次撞到 `-20970` 时允许自动切换节点并更换随机序列号重试一次（严格限制只重试 1 次，避免密码真填错时连续尝试锁号）。
   - 给 `-20970` 补齐 VPN TUN 虚拟网卡检测与 Windows 系统时间同步提示。
4. **修复 WebSocket 心跳帧误判断连 Bug**：
   - 修复 `RemoteV3AnisetteProvider` 的 `AppWebSocket::next()` 把服务端发来的 `Ping` / `Pong` 保活帧当成 `Close` 提前中断初始化的隐蔽缺陷。

## 验证情况

- **本机实弹单变量对照测试**：同一账号与同一 Anisette 通道下，`X-Apple-I-SRL-NO: C02000000000` 与 `0` 均直接返回 `ec=-20970`；换用动态 10 位 Apple Silicon 合法序列号与 3.1.3 对齐协议头后，实测直通 `GsService2/init` 返回 `HTTP 200 ec=0` 并拿到 SRP 参数。
- **GitHub Actions Windows 全套构建与自动化回归**：Rust 引擎单元测试（含动态序列号、黑名单拦截、`v3` 缓存校验、`-20970` TUN 提示）、离线扩展矩阵、Python/Qt 单元测试、引擎自检及打包后 UI 自检全部通过。
