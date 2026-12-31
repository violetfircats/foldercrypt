//! 右键菜单注册/卸载(HKCU,无需管理员)。
//!
//! - 文件夹背景/文件夹上: "使用 FolderCrypt 加密" -> exe encrypt "%1"
//! - .fcvault 文件上:      "使用 FolderCrypt 解密" -> exe decrypt "%1"

use std::env;
use std::io;

use winreg::enums::*;
use winreg::RegKey;

const ENC_LABEL: &str = "使用 FolderCrypt 加密";
const DEC_LABEL: &str = "使用 FolderCrypt 解密";

fn exe_path() -> io::Result<String> {
    Ok(env::current_exe()?.to_string_lossy().into_owned())
}

fn write_cmd(base: &RegKey, sub: &str, label: &str, verb: &str, target_arg: &str) -> io::Result<()> {
    let (key, _) = base.create_subkey(sub)?;
    key.set_value("", &label)?;
    key.set_value("Icon", &format!("\"{}\",0", exe_path()?))?;
    let (cmd, _) = key.create_subkey("command")?;
    cmd.set_value("", &format!("\"{}\" {} \"{}\"", exe_path()?, verb, target_arg))?;
    Ok(())
}

pub fn install() -> io::Result<()> {
    let cu = RegKey::predef(HKEY_CURRENT_USER);
    let classes = cu.create_subkey("Software\\Classes")?.0;

    // 文件夹本体
    let dir = classes.create_subkey("Directory\\shell")?.0;
    write_cmd(&dir, "FolderCrypt", ENC_LABEL, "encrypt", "%1")?;
    // 文件夹空白处背景
    let bg = classes.create_subkey("Directory\\Background\\shell")?.0;
    write_cmd(&bg, "FolderCrypt", ENC_LABEL, "encrypt", "%V")?;
    // .fcvault 关联
    let ext = classes.create_subkey(".fcvault")?.0;
    ext.set_value("", &"FolderCrypt.Vault")?;
    let vault = classes.create_subkey("FolderCrypt.Vault\\shell")?.0;
    write_cmd(&vault, "FolderCryptDecrypt", DEC_LABEL, "decrypt", "%1")?;
    let (vdefault, _) = classes.create_subkey("FolderCrypt.Vault")?;
    vdefault.set_value("", &"FolderCrypt 加密集")?;
    Ok(())
}

pub fn uninstall() -> io::Result<()> {
    let cu = RegKey::predef(HKEY_CURRENT_USER);
    let classes = cu.create_subkey("Software\\Classes")?.0;
    for p in [
        "Directory\\shell\\FolderCrypt",
        "Directory\\Background\\shell\\FolderCrypt",
        "FolderCrypt.Vault",
        ".fcvault",
    ] {
        match classes.delete_subkey_all(p) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}