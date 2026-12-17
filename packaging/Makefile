# Run in the unpacked source archive, from its root.
.PHONY: build check install
build:
	cargo build --release --frozen
	rm -rf target/owl-src target/owl-build
	cp -r vendor/owl target/owl-src
	patch -d target/owl-src -p1 --batch --fuzz=0 < packaging/owl-airdrop.patch
	# The daemon uses radiotap. Skip OWL's unrelated GoogleTest targets.
	sed -i '/^add_subdirectory(googletest)/d; /^add_subdirectory(tests)/d' target/owl-src/CMakeLists.txt
	cmake -S target/owl-src -B target/owl-build -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5
	cmake --build target/owl-build --target owl

check:
	cargo test --workspace --release --frozen
	python3 -m pytest -q tests/test_tray.py

prefix = $(DESTDIR)/usr
doc = $(prefix)/share/doc/samara
install:
	test -n "$(DESTDIR)"
	install -Dm755 target/release/airdrop $(prefix)/bin/airdrop
	install -Dm755 target/release/airdrop-helper $(prefix)/lib/airdrop/airdrop-helper
	install -Dm755 target/owl-build/daemon/owl $(prefix)/lib/airdrop/owl
	install -Dm755 desktop/airdrop-tray $(prefix)/bin/airdrop-tray
	sed -i '1s|^#!/usr/bin/env python3|#!/usr/bin/python3|' $(prefix)/bin/airdrop-tray
	install -Dm644 desktop/airdrop_client.py -t $(prefix)/lib/airdrop
	install -Dm644 desktop/org.airdrop.Tray.desktop -t $(prefix)/share/applications
	install -Dm644 desktop/airdrop-tray.desktop -t $(DESTDIR)/etc/xdg/autostart
	install -Dm644 desktop/airdrop-send.desktop -t $(prefix)/share/kio/servicemenus
	install -Dm644 desktop/airdrop_nautilus.py -t $(prefix)/share/nautilus-python/extensions
	install -Dm644 packaging/org.airdrop.helper.policy -t $(prefix)/share/polkit-1/actions
	install -Dm644 packaging/airdrop-receive.service -t $(prefix)/lib/systemd/user
	install -Dm644 packaging/airdrop-owl.sysusers $(prefix)/lib/sysusers.d/airdrop-owl.conf
	install -Dm644 README.md docs/DESKTOP.md docs/POLKIT.md packaging/50-airdrop-background.rules.example -t $(doc)
	install -Dm644 vendor/owl/radiotap/COPYING $(doc)/COPYING.radiotap
