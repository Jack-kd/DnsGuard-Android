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
3. 命中规则 → 本机直接返回 A 记录（`127.0.0.1` 或其他指定 IP）；未命中 → 转发到上游 DNS。
4. 全程不解密、不修改普通网络流量，也不需要安装任何 CA 证书。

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
- `127.0.0.1` / `0.0.0.0` 表示拦截
- `*.` 前缀表示通配子域

## 技术栈

Kotlin · Jetpack Compose · Material 3 · VpnService · DataStore · Gradle 8.9 / AGP 8.7.3

## License

MIT
