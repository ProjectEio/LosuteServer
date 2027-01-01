# LosuteServer

[Losute](https://github.com/ProjectEio/Losute) 的邀请信令服务。服务器在新成员加入时转送加密的组网信息，已建立的连接独立运行。邀请通道默认开放 10 分钟。持有完整令牌的成员可以在通道关闭后重建。

## 部署

从 [Releases](https://github.com/ProjectEio/LosuteServer/releases/latest) 下载 `LosuteServer-linux-amd64`，为每个节点单独生成密钥。

```sh
umask 077
openssl genpkey -algorithm ED25519 -out node.pem
openssl pkey -in node.pem -pubout -out public.pem
chmod +x LosuteServer-linux-amd64
./LosuteServer-linux-amd64 -key node.pem -http 127.0.0.1:18746 -ttl 10m
```

[反向代理配置](deploy/losute.inc) 将 `/losute/` 转发到本机。客户端优先使用 WebSocket，也可以使用 HTTP POST 与 SSE。服务支持直接配置 `-https-cert` 和 `-https-key`，或通过 `-tcp`、`-udp` 单独启用 TCP、UDP 监听。UDP 使用 KCP。所有通道都通过内层 TLS 验证节点密钥和房间令牌持有证明。

## 发布目录

在 [servers/catalog.json](servers/catalog.json) 维护 GitHub 镜像与节点地址，公钥放入 `servers/<id>/public.pem`。节点私钥只保存在部署主机上。Losute 的发布流程固定目录提交，使用 APK 发布密钥签署目录、版本和安装包摘要。

[LosuteApplication.zip](https://github.com/ProjectEio/LosuteServer/releases/latest/download/LosuteApplication.zip) 只包含签名的 `update.json`。客户端内置初始包，启动时验证远端包并缓存，安装包从 Losute Releases 或已验证的镜像下载。
