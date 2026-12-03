# My IPA sources

## 订阅地址

- [LiveContainer 订阅（source.json）](https://raw.githubusercontent.com/beckyeeky/lc-source/main/source.json)
- [SideStore 独立订阅（sidestore.json）](https://raw.githubusercontent.com/beckyeeky/lc-source/main/sidestore.json)

`sources.json` 是生成脚本的项目配置，**不能作为订阅导入**。`scripts/sidestore-cache.json` 是 IPA 元数据缓存，同样不是订阅源。

## 两份订阅的区别

- 两份订阅共用正式版应用的最新版下载链接和候选版本历史。LiveContainer 同时提供配置了 `bundleIdSuffix` 的测试版与修复版别名。SideStore 要求订阅包名与 IPA 内包名一致，这些别名由 LiveContainer 提供。
- SideStore 使用 IPA 内的真实包名、版本号、构建号和最低系统版本。遇到多个版本号和构建号均相同的 IPA，只保留最新发布的一份。
- SideStore 对每个收录的 IPA 校验大小和 SHA-256，并合并已收录版本的主程序与扩展权限声明。历史 IPA 暂时无法验证时跳过并在下次更新重试。
- 已验证的元数据按下载链接缓存。新链接、文件大小变化或源中提供的 SHA-256 变化会触发重新检查。

## 更新

`Update IPA source` 工作流每 6 小时运行，也支持手动触发。ThreadsPulse 搬运发布新 Release 后也会触发。工作流从同一份 LiveContainer 快照生成 SideStore 订阅，并在共有应用的最新版都通过校验后一起提交两份订阅。

生成命令：

```sh
python3 gen_source.py sources.json source.json
python3 scripts/gen_sidestore.py
python3 -m unittest discover -s tests -v
```

SideStore 字段依据其开源代码的 [StoreApp 解析](https://github.com/SideStore/SideStore/blob/develop/AltStore/Core/Model/StoreApp.swift)、[AppVersion 解析](https://github.com/SideStore/SideStore/blob/develop/AltStore/Core/Model/AppVersion.swift)和[安装校验](https://github.com/SideStore/SideStore/blob/develop/SideStore/Core/Operations/PipelineOperations/VerifyAppOperation.swift)。自动校验不等于真机安装测试，也不保证修改版应用安全；扩展的 App ID 配额、证书能力与系统限制仍需用户确认。
