{
  description = "Read Apple Passwords on Linux and macOS";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  # Flake sources drop git submodules, so fetch the pinned OpenTUI tree and
  # place it back before Cargo builds the native library.
  inputs.opentui = {
    url = "git+https://github.com/anomalyco/opentui?rev=4ea9c4035286e6d6eb75784ed21c52a9375c7035";
    flake = false;
  };

  outputs = { self, nixpkgs, opentui }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      eachSystem = f:
        nixpkgs.lib.genAttrs systems
          (system: f nixpkgs.legacyPackages.${system});

      version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;

      apw = pkgs:
        let
          darwin = pkgs.stdenv.hostPlatform.isDarwin;
        in
        pkgs.rustPlatform.buildRustPackage {
          pname = "apw";
          inherit version;

          src = pkgs.runCommandLocal "apw-src-${version}" { } ''
            cp -r ${./.} $out
            chmod -R u+w $out
            rm -rf $out/opentui
            cp -r ${opentui} $out/opentui
          '';

          cargoLock.lockFile = ./Cargo.lock;
          # macOS has no D-Bus Secret Service and no OpenTUI build here; the
          # keyfile backend and the command line are all a Mac needs.
          cargoBuildFlags = pkgs.lib.optional darwin "--no-default-features";

          nativeBuildInputs = pkgs.lib.optionals (!darwin) (with pkgs; [ pkg-config zig ]);
          buildInputs = pkgs.lib.optionals (!darwin) (with pkgs; [ dbus ]);
          # The nixpkgs Zig hook claims buildPhase and runs `zig build` at the
          # source root. apw has no root build.zig; its build script drives Zig.
          dontUseZigBuild = true;
          dontUseZigCheck = true;
          dontUseZigInstall = true;
          dontUseZigConfigure = true;
          preBuild = pkgs.lib.optionalString (!darwin) ''
            # Zig needs a writable HOME for its global cache; the build sandbox
            # runs with HOME=/homeless-shelter, which is not writable.
            export HOME=$TMPDIR
            export ZIG_GLOBAL_CACHE_DIR=$TMPDIR/zig-global-cache
          '';

          # The CLI tests need a CA store, which the build sandbox does not have.
          # CI runs them on a normal runner.
          doCheck = false;

          # Nix's fixup strip keeps the symbol table; strip fully for size.
          dontStrip = !darwin;
          postInstall = pkgs.lib.optionalString (!darwin) ''
            strip --strip-unneeded "$out/bin/apw"
          '';

          meta = {
            description = "Read Apple Passwords on Linux and macOS";
            homepage = "https://github.com/win0na/apw";
            license = pkgs.lib.licenses.gpl3Only;
            mainProgram = "apw";
            platforms = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
          };
      };
    in
    {
      packages = eachSystem (pkgs: {
        default = apw pkgs;
        apw = apw pkgs;
      });

      apps = eachSystem (pkgs: {
        default = {
          type = "app";
          program = "${apw pkgs}/bin/apw";
        };
      });

      devShells = eachSystem (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            rustc
            rustfmt
            clippy
          ] ++ pkgs.lib.optionals (!pkgs.stdenv.hostPlatform.isDarwin) [
            pkg-config
            dbus
            zig
          ];
        };
      });
    };
}
