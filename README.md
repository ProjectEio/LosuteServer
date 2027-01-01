# LosuteServer

[Losute](https://github.com/ProjectEio/Losute) 的签名更新清单。

客户端从 [最新版 Release](https://github.com/ProjectEio/LosuteServer/releases/latest/download/update.json) 或镜像获取 `update.json`。清单包含版本、发布时间、镜像地址，以及 Windows 和 Android 安装包的大小与 SHA-256。

Losute 使用 APK 发布密钥对清单签名。客户端内置公钥，验证通过后才使用镜像地址。下载完成后，客户端核对文件大小和哈希，校验失败时不会交付文件。

安装包和更新记录见 [Losute Releases](https://github.com/ProjectEio/Losute/releases)。
