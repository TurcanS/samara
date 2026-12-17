# AirDrop on the desktop

## Install and start

Open a trusted local AirDrop for Linux desktop package in your software
installer. The package recipes in this tree are for local builds. They do
not publish packages or add a repository. If your distribution has no package
yet, someone needs to build one first (see the [packaging guide](../packaging/README.md) in the source tree).
You need compatible Wi-Fi, Bluetooth, NetworkManager, a desktop polkit agent
and a notification service with action buttons.

Open **AirDrop** from the applications menu. It also starts at login with
receiving **Off**. A desktop with AppIndicator support shows a tray menu.
If there is no tray icon, open AirDrop again to show the same window.
Closing the window leaves receiving running. Choose **Quit** to end the app.

## Receive

Choose **Listen in background** to keep ordinary Wi-Fi connected until
someone nearby opens AirDrop. Any nearby phone can trigger this, even if
it sends nothing. Choose **Visible now** to stay visible until you switch
back to **Off**. Wi-Fi may pause during visibility or sending. Allow time
for reconnection after stopping.

Check the sender and file names in the notification or the AirDrop window.
**Accept** allows this request. **Decline** refuses it. An unanswered request
normally expires after one minute. **Always** lets anyone using that name
send without asking in future. Names are self-reported. Prefer **Accept**.
The **Open folder** button shows the download directory, normally
`~/Downloads/AirDrop`. Received links are displayed as text.

## Send

Set the other device to **Everyone for 10 Minutes**. Choose **Send files…**
or select local files or folders in Files (Nautilus) or Dolphin and use
**Send with AirDrop…**. Nautilus needs its Python extension loader. Reopen
the file manager after installing it. Choose the device carefully, especially
if names repeat. The other person must accept. The picker shows progress.
Closing it cancels the send. The previous receiving mode resumes after the
CLI releases Wi-Fi.

## Administration and terminal tasks

* The first session can ask for an administrator password. A trusted
  administrator can opt specific local users into passwordless startup.
  Read [POLKIT.md](POLKIT.md) first. This also authorizes other programs
  in those sessions to control the radio through the helper.
* The separate `airdrop-receive.service` is for people who want the CLI's own
  notification listener instead of tray receiving. An administrator should
  first verify session authorization. Enable with
  `systemctl --user enable --now airdrop-receive.service` and disable with
  `systemctl --user disable --now airdrop-receive.service`. Leave it disabled
  when using the tray. The tray cannot stop a separately started listener.
* For direct CLI use, set the tray to **Off** and close any picker first.
  Use `airdrop doctor` for hardware or permission problems and
  `airdrop recover` for a crashed radio session. The CLI still handles
  sending URLs, changing the Wi-Fi adapter (`airdrop config set wifi_iface
  wlp2s0`, using your own interface), and editing remembered senders
  (`airdrop config known list` and `airdrop config known rm "Name"`). Restart receiving after changing settings.
* These packages do not replace kernel modules. A supported stock driver
  needs no manual module loading. Some adapters still need separate driver
  work for reliable or fast transfers, especially MediaTek MT7921. Consult
  the project's driver notes before buying hardware or changing drivers.

## Packaging notes

The Arch `airdrop-linux` package includes the GTK tray, launcher, login
autostart entry, CLI and user service. Pacman preserves local changes to
`/etc/xdg/autostart/airdrop-tray.desktop` on upgrades. For **Send with
AirDrop…**, install `nautilus-python` for Nautilus or use Dolphin (KF6, or KF5 5.85 and later: both read `share/kio/servicemenus`; KF5 needs the `X-KDE-ServiceTypes` line the file carries).
