fn main() {
    for path in [
        "src/ffi.cpp",
        "vendor/native/bpp9000.cpp",
        "vendor/native/bpp9000.hpp",
        "vendor/native/avx2.cpp",
        "vendor/native/k12.h",
        "vendor/native/k12_impl.inc",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }

    let mut build = cc::Build::new();
    build
        .cpp(true)
        .std("c++20")
        .opt_level(2)
        .include("vendor/native")
        .file("src/ffi.cpp")
        .file("vendor/native/bpp9000.cpp")
        .file("vendor/native/avx2.cpp")
        .warnings(true)
        .flag_if_supported("-Wno-unused-parameter")
        .flag_if_supported("-Wno-unused-function")
        .flag_if_supported("-Wno-unused-variable");
    build.compile("glyph_pool_scorer_native");
}
