# NixOS module. Import it from configuration.nix and set
#   programs.airdrop.enable = true;
# Nothing here grants passwordless access: pkexec keeps asking unless an
# administrator adds a rule (docs/POLKIT.md, rules example in the package doc).
{ config, lib, pkgs, ... }:
let
  cfg = config.programs.airdrop;
in
{
  options.programs.airdrop = {
    enable = lib.mkEnableOption "AirDrop for Linux (CLI, root helper, OWL and GTK tray)";
    package = lib.mkOption {
      type = lib.types.package;
      default = import ./default.nix { inherit pkgs; };
      defaultText = lib.literalExpression "import ./default.nix { inherit pkgs; }";
      description = "The airdrop-linux package.";
    };
  };

  config = lib.mkIf cfg.enable {
    # Links share/polkit-1/actions (the policy names the helper's store path),
    # etc/xdg/autostart (tray, receiving off) and share/applications.
    environment.systemPackages = [ cfg.package ];
    environment.pathsToLink = [ "/share/nautilus-python" "/share/kio" ];
    # Ships the user unit without enabling it, like the Debian and RPM packages.
    systemd.packages = [ cfg.package ];
    # The polkit module provides the setuid /run/wrappers/bin/pkexec that the
    # CLI wrapper puts on PATH. No setuid bit is set on anything in the package.
    security.polkit.enable = true;
    # The account the helper starts OWL as (packaging/airdrop-owl.sysusers): its own uid and
    # group, no home, no shell. Without it the helper falls back to the shared nobody.
    users.users.airdrop-owl = {
      isSystemUser = true;
      group = "airdrop-owl";
      description = "AirDrop AWDL daemon (OWL)";
    };
    users.groups.airdrop-owl = { };
    hardware.bluetooth.enable = lib.mkDefault true;
  };
}
