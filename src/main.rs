// GUI 子系统:右键调用时不闪黑框。
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod context;
mod ui;
mod vault;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn run_encrypt(dir: &Path) -> Result<String, String> {
    let name = dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "folder".into());
    let dest: PathBuf = dir.with_file_name(format!("{name}.fcvault"));
    if dest.exists() {
        return Err(format!("已存在 {} ,请先解密或删除它。", dest.display()));
    }
    let pw1 = ui::ask_password(&format!("为「{name}」设置密码:")).ok_or("已取消")?;
    if pw1.len() < 4 {
        return Err("密码至少 4 位。".into());
    }
    let pw2 = ui::ask_password("再输入一次确认:").ok_or("已取消")?;
    if pw1 != pw2 {
        return Err("两次输入的密码不一致,未做任何修改。".into());
    }
    let delete = ui::confirm(
        "加密完成后,是否删除原文件夹?\n\n选「是」:只保留加密文件(推荐,真正保密)\n选「否」:保留原文件夹(明文仍在,仅生成加密副本)",
    );
    let n = vault::encrypt_dir(dir, &dest, &pw1, delete).map_err(|e| e.to_string())?;
    Ok(format!(
        "已加密 {n} 个条目到:\n{}\n\n{}",
        dest.display(),
        if delete { "原文件夹已删除。" } else { "原文件夹保留未动。" }
    ))
}

fn run_decrypt(file: &Path) -> Result<String, String> {
    if !vault::is_vault(file) {
        return Err("这不是 FolderCrypt 加密文件(.fcvault)。".into());
    }
    let parent = file.parent().unwrap_or(Path::new("."));
    let pw = ui::ask_password("输入解密密码:").ok_or("已取消")?;
    let out = vault::decrypt_vault(file, parent, &pw).map_err(|e| e.to_string())?;
    let del = ui::confirm(&format!(
        "已解密到:\n{}\n\n是否删除加密文件 {} ?",
        out.display(),
        file.file_name().map(|s| s.to_string_lossy()).unwrap_or_default()
    ));
    if del {
        std::fs::remove_file(file).map_err(|e| e.to_string())?;
    }
    Ok(format!(
        "解密完成:\n{}\n\n{}",
        out.display(),
        if del { "加密文件已删除。" } else { "加密文件保留。" }
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result: Result<String, String> = match args.first().map(|s| s.as_str()) {
        Some("install") => context::install()
            .map(|_| "右键菜单已安装。\n\n现在可以:\n· 右键任意文件夹 → 使用 FolderCrypt 加密\n· 右键 .fcvault 文件 → 使用 FolderCrypt 解密".into())
            .map_err(|e| format!("安装失败: {e}")),
        Some("uninstall") => context::uninstall()
            .map(|_| "右键菜单已卸载。".into())
            .map_err(|e| format!("卸载失败: {e}")),
        Some("encrypt") => match args.get(1) {
            Some(p) => run_encrypt(Path::new(p)),
            None => Err("用法: foldercrypt encrypt <文件夹>".into()),
        },
        Some("decrypt") => match args.get(1) {
            Some(p) => run_decrypt(Path::new(p)),
            None => Err("用法: foldercrypt decrypt <文件.fcvault>".into()),
        },
        // 无界面自动化(测试/脚本用):密码经环境变量 FCPW 传入,不经命令行。
        Some("encrypt-cli") => match (args.get(1), std::env::var("FCPW")) {
            (Some(p), Ok(pw)) => {
                let dir = Path::new(p);
                let name = dir.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                let dest = dir.with_file_name(format!("{name}.fcvault"));
                let delete = args.get(2).map(|s| s == "--delete").unwrap_or(false);
                vault::encrypt_dir(dir, &dest, &pw, delete)
                    .map(|n| format!("OK encrypted {n} entries -> {}", dest.display()))
                    .map_err(|e| e.to_string())
            }
            _ => Err("用法: FCPW=<密码> foldercrypt encrypt-cli <文件夹> [--delete]".into()),
        },
        Some("decrypt-cli") => match (args.get(1), std::env::var("FCPW")) {
            (Some(p), Ok(pw)) => {
                let f = Path::new(p);
                let parent = f.parent().unwrap_or(Path::new("."));
                vault::decrypt_vault(f, parent, &pw)
                    .map(|out| format!("OK decrypted -> {}", out.display()))
                    .map_err(|e| e.to_string())
            }
            _ => Err("用法: FCPW=<密码> foldercrypt decrypt-cli <文件.fcvault>".into()),
        },
        _ => Ok(
            "FolderCrypt - 轻量文件夹加密\n\n首次使用请先注册右键菜单:\n  foldercrypt install\n\n之后在资源管理器中:\n· 右键文件夹 → 使用 FolderCrypt 加密\n· 右键 .fcvault → 使用 FolderCrypt 解密\n\n卸载菜单: foldercrypt uninstall\n\n算法: AES-256-GCM + Argon2id(64MiB)".into(),
        ),
    };
    let cli_mode = args.first().map(|s| s.ends_with("-cli")).unwrap_or(false);
    match result {
        Ok(msg) => {
            if cli_mode {
                println!("{msg}");
            } else {
                ui::info(&msg);
            }
            ExitCode::SUCCESS
        }
        Err(msg) => {
            if cli_mode {
                eprintln!("{msg}");
            } else if msg != "已取消" {
                ui::error(&msg);
            }
            ExitCode::FAILURE
        }
    }
}