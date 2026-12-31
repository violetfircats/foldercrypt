# FolderCrypt

轻量 Windows 文件夹加密工具:资源管理器右键即可加密/解密整个文件夹。

- **单文件 exe**,无运行时依赖、无需安装驱动、无需管理员权限
- **AES-256-GCM** 认证加密(1 MiB 分块,防篡改/重排/截断)
- **Argon2id**(64 MiB / 3 轮)密钥派生,抗暴力破解
- 加密产物为单个 `.fcvault` 文件,可随意改名、移动、备份
- 解密还原原文件夹名、目录结构与修改时间;目标已存在时拒绝覆盖

## 使用

1. 下载 [Releases](../../releases) 中的 `foldercrypt.exe`,放到一个固定位置(如 `D:\Tools\`)
2. 双击运行一次,按提示执行 `foldercrypt install` 注册右键菜单(写入 HKCU,不需要管理员)
3. 之后在资源管理器中:
   - **右键文件夹 → 使用 FolderCrypt 加密**:设密码 → 生成 `文件夹名.fcvault`,可选删除原文件夹
   - **右键 .fcvault → 使用 FolderCrypt 解密**:输密码 → 还原文件夹,可选删除加密文件

卸载菜单:`foldercrypt uninstall`

命令行同样可用:

```
foldercrypt encrypt <文件夹路径>
foldercrypt decrypt <文件.fcvault>
```

## 安全说明

- 密码不落盘、不保存;**忘记密码无法恢复数据**
- "保留原文件夹"模式只是生成加密副本,明文仍在,注意自行处理
- 删除原文件夹用的是普通删除(非安全擦除),极高安全需求请配合 cipher /w 或整盘加密

## 构建

需要 Rust(MSVC 工具链):

```
cargo test
cargo build --release
```

CI(GitHub Actions)自动测试并产出 `foldercrypt.exe`。

## 容器格式

见 [src/vault.rs](src/vault.rs) 顶部注释:magic `FCV1` + Argon2id 参数与盐 + 加密 manifest + 逐条目分块密文。