# DnsGuard for Android

一个现代、无需 Root、零遥测的本地 DNS 过滤 / 网络分析工具。基于 `VpnService` + 本地 DNS 拦截，兼容 Android 7.0 – 15。

> 本质是一个通用的域名过滤器（类似 AdGuard / Blokada 的内核），用途由你决定。不包含任何针对特定应用的检测绕过、防封规则或动态代码加载。

## 功能特性

- **本地 DNS 拦截**：通过 `VpnService` 只接管 DNS（UDP/53）查询，不接管普通流量
- **域名规则**：hosts / AdGuard 格式，支持精确匹配与 `*.` 通配，可导入/导出
- **内置规则集**：419 条域名规则，可在设置中一键开关
- **查询日志**：实时查看每个 DNS 查询的处置（拦截 / 重定向 / 放行）
- **上游 DNS 可配置**：默认 `1.1.1.1`
- **Material You UI**：动态配色、深色模式、快捷开关（QS Tile）、常驻通知
- **开机自启**（可选）、**无需 Root**、**无遥测**、**无云端**、**无动态代码**

## 工作原理

1. `DnsGuardVpnService` 建立本地 VPN 隧道，仅把公共 DNS 服务器地址加入路由。
2. 进入隧道的 DNS 查询被解析出域名。
3. 命中规则 → 本机直接应答：`0.0.0.0` 返回 **NXDOMAIN**（域名解析直接失败，最干净）；`127.0.0.1` 返回本地黑洞 A 记录；其他 IP 返回自定义 A 记录；未命中 → 转发到上游 DNS。
4. 内置的 419 条规则全部归一化为 `0.0.0.0`，即命中即 NXDOMAIN，不再把请求导向任何公共替身 IP。
5. 全程不解密、不修改普通网络流量，也不需要安装任何 CA 证书。

## 构建

### GitHub Actions（推荐）
推送到 `main` 分支后，`.github/workflows/build.yml` 会自动构建并在 Actions 页面产出 `DnsGuard-release` 制品（APK）。

### 本地
需要 Android SDK Platform 35 + Build Tools 35.0.0 + JDK 17：

```bash
./gradlew assembleRelease
# APK: app/build/outputs/apk/release/app-release.apk
```

## 规则格式

```
# 注释
127.0.0.1  ads.example.com
0.0.0.0    *.tracker.example
1.2.3.4    override.example.com
```

- 每行 `<IP> <域名>`
- `0.0.0.0` → NXDOMAIN（推荐：让域名解析直接失败）
- `127.0.0.1` → 返回本地回环 A 记录
- 其他 IPv4 → 返回该地址的 A 记录
- `*.` 前缀表示通配子域

## 技术栈

Kotlin · Jetpack Compose · Material 3 · VpnService · DataStore · Gradle 8.9 / AGP 8.7.3

## License

MIT
