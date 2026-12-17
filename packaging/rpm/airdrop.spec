Name:           airdrop-linux
Version:        0.2.0
Release:        1%{?dist}
Summary:        AirDrop CLI and desktop client for Linux
License:        GPL-3.0-or-later AND GPL-3.0-only AND ISC
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo rust >= 1.89 python3-pytest
BuildRequires:  gcc gcc-c++ make patch cmake pkgconf-pkg-config openssl-devel
BuildRequires:  libpcap-devel libev-devel libnl3-devel
Requires:       polkit /usr/bin/pkexec bluez NetworkManager iproute iw kmod systemd
Requires(post): systemd
Requires:       python3 python3-gobject gtk3 libayatana-appindicator-gtk3
Suggests:       nautilus-python

%description
Send and receive files with nearby Apple devices through AWDL. Includes the
radio helper, patched OWL, a desktop picker and an optional user service.

%prep
%autosetup -n %{name}-%{version}

%build
%make_build -f packaging/Makefile build

%install
%make_install -f packaging/Makefile

%check
%make_build -f packaging/Makefile check

%post
# OWL's account (RPM 4.19+ also creates it from the sysusers.d file listed below).
systemd-sysusers %{_prefix}/lib/sysusers.d/airdrop-owl.conf || :

%files
%license LICENSE
%{_bindir}/airdrop
%{_bindir}/airdrop-tray
%{_prefix}/lib/airdrop/
%{_prefix}/lib/systemd/user/airdrop-receive.service
%{_prefix}/lib/sysusers.d/airdrop-owl.conf
%{_datadir}/polkit-1/actions/org.airdrop.helper.policy
%{_datadir}/applications/org.airdrop.Tray.desktop
%{_datadir}/kio/servicemenus/airdrop-send.desktop
%{_datadir}/nautilus-python/extensions/airdrop_nautilus.py
%config(noreplace) %{_sysconfdir}/xdg/autostart/airdrop-tray.desktop
%{_docdir}/samara/
