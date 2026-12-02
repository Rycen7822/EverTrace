fn main() {
    zvec_rust_build::configure();
    #[cfg(target_os = "linux")]
    println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN/..");
}
