# RustDeskRev 公共库

本分支供 RustDeskRev 服务端使用，包含连接协议、配置和网络通信代码。代码基于 [hbb_common](https://github.com/rustdesk/hbb_common)。

客户端使用 rev 分支，服务端使用 rev-server-pin 分支。两者基线不同。请在父仓库执行 `git submodule update --init --recursive`，按父仓库记录的 gitlink 检出并运行父仓库测试。

本库不单独发布安装包。保留原始版权声明及第三方许可信息。
