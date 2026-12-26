fn main() {
    // nanorand 的 Windows 熵源依赖 advapi32，测试二进制需要显式链接。
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-lib=advapi32");
    }
}
