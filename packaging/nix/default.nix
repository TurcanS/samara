# nix-build packaging/nix. Supply a pinned pkgs when deploying on NixOS;
# packaging/nix/module.nix wires the result into a NixOS system.
{ pkgs ? import <nixpkgs> { } }:
let
  inherit (pkgs) lib;
  # Same floor as debian/control and the spec: edition 2024 and let chains.
  minRust = "1.89";
  python = pkgs.python3.withPackages (p: [ p.pygobject3 ]);
  tools = pkgs.buildEnv {
    name = "airdrop-tools";
    paths = with pkgs; [ iproute2 iw kmod systemd ];
    pathsToLink = [ "/bin" "/sbin" ];
  };
  radiotap = pkgs.fetchFromGitHub {
    owner = "radiotap";
    repo = "radiotap-library";
    rev = "94984dd829a605a2d7af55241145c159607f3b30";
    hash = "sha256-UQ77vg0tIai8JGRajZrVzmETTvrIixxkA4YVkWr5HZc=";
  };
  owl = pkgs.stdenv.mkDerivation {
    pname = "airdrop-owl";
    version = "0-unstable-2026-10-12";
    src = pkgs.fetchFromGitHub {
      owner = "seemoo-lab";
      repo = "owl";
      rev = "0ee3263f944ea721c355f826aa90d636d012a512";
      hash = "sha256-gptlniIrYJGuG0hB3Df0MW2PZJNjuisARjUWqwbIAac=";
    };
    patches = [ ../owl-airdrop.patch ];
    nativeBuildInputs = [ pkgs.cmake ];
    buildInputs = with pkgs; [ libpcap libev libnl ];
    cmakeFlags = [ "-DCMAKE_POLICY_VERSION_MINIMUM=3.5" ];
    # The upstream tests require an obsolete copy of GoogleTest.
    postPatch = ''
      cp -r ${radiotap}/. radiotap/
      sed -i '/^add_subdirectory(googletest)/d; /^add_subdirectory(tests)/d' CMakeLists.txt
    '';
    makeFlags = [ "owl" ];
    installPhase = ''
      install -Dm755 daemon/owl "$out/bin/owl"
      install -Dm644 ${radiotap}/COPYING "$out/share/doc/airdrop-linux/COPYING.radiotap"
    '';
    meta.license = lib.licenses.gpl3Only;
  };
in
assert lib.assertMsg (lib.versionAtLeast pkgs.rustc.version minRust)
  "airdrop-linux needs rustc ${minRust} or newer, nixpkgs has ${pkgs.rustc.version}";
pkgs.rustPlatform.buildRustPackage {
  pname = "airdrop-linux";
  version = "0.2.0";
  src = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [
      ../../Cargo.toml ../../Cargo.lock ../../crates ../../tests/test_tray.py ../../pytest.ini
      ../../desktop/airdrop-tray ../../desktop/airdrop_client.py ../../desktop/airdrop_nautilus.py
      ../../desktop/airdrop-tray.desktop ../../desktop/airdrop-send.desktop ../../desktop/org.airdrop.Tray.desktop
      ../../README.md ../../LICENSE ../../docs/DESKTOP.md ../../docs/POLKIT.md
      ../airdrop-receive.service ../org.airdrop.helper.policy
      ../50-airdrop-background.rules.example
    ];
  };
  cargoLock.lockFile = ../../Cargo.lock;
  nativeBuildInputs = with pkgs; [
    pkg-config gobject-introspection wrapGAppsHook3 makeWrapper
  ];
  buildInputs = with pkgs; [ openssl gtk3 libayatana-appindicator ];
  nativeCheckInputs = [ pkgs.python3Packages.pytest ];
  postCheck = ''
    pytest -q tests/test_tray.py
  '';
  dontWrapGApps = true;
  # Rewrite only the unpacked build inputs. pkexec must see exactly the path
  # in the policy. Keep the helper an ELF binary and its tool paths fixed.
  postPatch = ''
    substituteInPlace crates/airdrop/src/link.rs packaging/org.airdrop.helper.policy \
      packaging/50-airdrop-background.rules.example \
      --replace-fail /usr/lib/airdrop/airdrop-helper "$out/lib/airdrop/airdrop-helper"
    substituteInPlace crates/airdrop-link/src/lib.rs \
      --replace-fail /usr/lib/airdrop/owl "$out/lib/airdrop/owl"
    substituteInPlace crates/airdrop-helper/src/sys.rs crates/airdrop-link/src/driver.rs \
      --replace-fail /usr/bin "${tools}/bin" --replace-fail /usr/sbin "${tools}/sbin"
    substituteInPlace packaging/airdrop-receive.service --replace-fail /usr/bin/airdrop "$out/bin/airdrop"
    substituteInPlace desktop/airdrop-tray --replace-fail '/usr/bin/env python3' '${python}/bin/python3'
  '';
  postInstall = ''
    mkdir -p "$out/lib/airdrop"
    mv "$out/bin/airdrop-helper" "$out/lib/airdrop/"
    install -m755 ${owl}/bin/owl "$out/lib/airdrop/owl"
    install -m755 desktop/airdrop-tray "$out/bin/"
    install -m644 desktop/airdrop_client.py "$out/lib/airdrop/"
    install -Dm644 desktop/org.airdrop.Tray.desktop -t "$out/share/applications"
    install -Dm644 desktop/airdrop-tray.desktop -t "$out/etc/xdg/autostart"
    install -Dm644 desktop/airdrop-send.desktop -t "$out/share/kio/servicemenus"
    install -Dm644 desktop/airdrop_nautilus.py -t "$out/share/nautilus-python/extensions"
    install -Dm644 packaging/org.airdrop.helper.policy -t "$out/share/polkit-1/actions"
    install -Dm644 packaging/airdrop-receive.service -t "$out/lib/systemd/user"
    install -Dm644 README.md docs/*.md packaging/50-airdrop-background.rules.example \
      ${owl}/share/doc/airdrop-linux/COPYING.radiotap -t "$out/share/doc/airdrop-linux"
  '';
  # The CLI looks up pkexec on PATH. NixOS ships the setuid copy only as
  # /run/wrappers/bin/pkexec; the suffix also covers user units whose
  # PATH lacks it. Elsewhere the directory does not exist and is skipped.
  preFixup = ''
    wrapProgram "$out/bin/airdrop" --prefix PATH : "${tools}/bin:${tools}/sbin" \
      --suffix PATH : /run/wrappers/bin
    wrapGApp "$out/bin/airdrop-tray" --prefix PATH : "$out/bin"
  '';
  passthru = { inherit owl; };
  meta = {
    description = "AirDrop client for Linux: CLI, pkexec helper, OWL daemon and GTK tray";
    license = lib.licenses.gpl3Plus;
    mainProgram = "airdrop";
    platforms = lib.platforms.linux;
  };
}
