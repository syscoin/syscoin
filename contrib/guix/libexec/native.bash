# The verifier and signer share one nightly Rust build. Fetch only locked sources and official
# components before isolation, then authenticate both again inside Guix.
native_cache="${SOURCES_PATH:-$PWD/depends/sources}/native"
native_build="$(uname -m)-unknown-linux-gnu"
native_date=$(sed -n 's/^channel = "nightly-\([0-9-]*\)"$/\1/p' src/native/rust-toolchain.toml)
native_sums="$PWD/contrib/guix/libexec/rustdist.sha256"
native_cache="$native_cache/$native_date"
# A dependency update can change the vendored Git sources without changing Rust.
native_vendor_sha256=1b65f46c5efee2de4df13bde7975ae83ab14d09278bbc0ec16bd610d0d71b062
native_sources="$native_cache/$native_vendor_sha256"

native_component() {
    local file="$1-nightly-$2.tar.xz" sum
    sum=$(awk -v file="$file" '$2 == file {print $1}' "$native_sums")
    if [[ -z "$sum" ]]; then echo "Missing Rust pin for $file" >&2; return 1; fi
    if [[ "$3" != install && ! -f "$native_cache/$file" ]]; then
        curl -fsSL --retry 3 "https://static.rust-lang.org/dist/$native_date/$file" -o "$native_cache/$file.part"
        mv "$native_cache/$file.part" "$native_cache/$file"
    fi
    (cd "$native_cache" && echo "$sum  $file" | sha256sum -c -)
    if [[ "$3" != fetch ]]; then
        # Extract just the component, without executing the installer.
        tar -xJf "$native_cache/$file" -C "$native_prefix" --strip-components=2 \
            "${file%.tar.xz}/${1/rust-std/rust-std-$2}"
    fi
}

native_inputs() {
    local mode=$1 host target
    shift
    native_component cargo "$native_build" "$mode"
    native_component rustc "$native_build" "$mode"
    native_component rust-std "$native_build" "$mode"
    for host in "$@"; do
        target=$(sh src/native/build.sh --print-target "$host")
        if [[ "$target" != "$native_build" ]]; then native_component rust-std "$target" "$mode"; fi
    done
    (
        cd "$native_sources"
        # Include the source replacement config and the vendored Git dependency.
        test -z "$(find vendor -type l -print -quit)"
        local digest
        digest=$(find config.toml vendor -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum)
        if [[ ${digest%% *} != "$native_vendor_sha256" ]]; then
            echo "Native verifier vendor checksum mismatch in $native_sources (got ${digest%% *})" >&2
            return 1
        fi
    )
}

native_fetch() {
    local manifest="$PWD/src/native/Cargo.toml"
    mkdir -p "$native_sources"
    if [[ ! -f "$native_sources/config.toml" ]]; then
        (
            # The networked build container has no host Rust. Vendor with
            # the same checksum-pinned tools used by the offline build.
            local native_prefix
            native_prefix=$(mktemp -d)
            trap 'rm -rf -- "$native_prefix"' EXIT
            native_component cargo "$native_build" stage
            native_component rustc "$native_build" stage
            native_component rust-std "$native_build" stage
            export PATH="$native_prefix/bin:$PATH"
            cd "$native_sources"
            cargo vendor --locked --versioned-dirs --manifest-path "$manifest" vendor > config.tmp
            # Airbender imports generated modules from a sibling of the Cargo package.
            local checkout sibling
            checkout=$(cargo metadata --locked --offline --format-version 1 --manifest-path "$manifest" |
                python3 -c 'import json, pathlib, sys
p, = (p for p in json.load(sys.stdin)["packages"] if p["name"] == "full_statement_verifier")
print(pathlib.Path(p["manifest_path"]).parents[1])')
            for sibling in verifier/src circuit_defs/setups; do
                mkdir -p "vendor/$sibling"
                cp -R "$checkout/$sibling/generated" "vendor/$sibling/"
            done
            mv config.tmp config.toml
        )
    fi
    native_inputs fetch "$@"
}

native_install() {
    local native_prefix="$PWD/.rust" loader tool
    mkdir -p "$native_prefix"
    native_inputs install "$HOST"
    # Guix has no FHS loader. Use the native libc even when cross compiling.
    loader=$(patchelf --print-interpreter "$(command -v patchelf)")
    # The driver and LLVM ship their own RUNPATH, which masks rustc's
    # inherited RPATH for libgcc_s and zlib on a system without /usr/lib.
    for tool in "$native_prefix/lib"/librustc_driver-*.so "$native_prefix/lib"/libLLVM.so.*; do
        patchelf --remove-rpath "$tool"
    done
    # Host build scripts use the bundled LLD, including for cross builds.
    for tool in "$native_prefix/bin"/{cargo,rustc} "$native_prefix/lib/rustlib/$native_build/bin"/{rust-lld,gcc-ld/ld.lld}; do
        patchelf --set-interpreter "$loader" --force-rpath \
            --set-rpath "$native_prefix/lib:$NATIVE_GCC/lib:$GUIX_ENVIRONMENT/lib" "$tool"
    done
    "$native_prefix/bin/rustc" -vV
    export RUSTFLAGS="--remap-path-prefix=$native_sources/vendor=/vendor"
    export PATH="$native_prefix/bin:$PATH"
    export CARGO_HOME="$native_prefix/cargo" CARGO_NET_OFFLINE=true
    mkdir -p "$CARGO_HOME"
    sed "s|^directory = .*|directory = \"$native_sources/vendor\"|" "$native_sources/config.toml" > "$CARGO_HOME/config.toml"
    # Guix may omit cc. After Darwin clears LIBRARY_PATH, GCC needs -B for
    # glibc startup objects. Build scripts run without Cargo's own RPATH,
    # so give only the host units a runtime path for libgcc_s.
    local native_static
    native_static=$(store_path gcc-toolchain static)
    cat >> "$CARGO_HOME/config.toml" <<EOF

[unstable]
target-applies-to-host = true
host-config = true
[host]
linker = "$NATIVE_GCC/bin/gcc"
rustflags = [
    "-Clink-arg=-B$NATIVE_GCC/lib/",
    "-Lnative=$NATIVE_GCC/lib",
    "-Lnative=$native_static/lib",
    "-Clink-arg=-Wl,-rpath,$NATIVE_GCC/lib:$GUIX_ENVIRONMENT/lib",
]
EOF
}
