# Authorizing AirDrop

## Recommended default

Install the action and **leave passwordless access off**. The CLI and tray run as
the logged-in user. They ask pkexec to start the root-owned helper. The active
desktop can authenticate through its polkit agent and polkit may briefly cache
administrator authentication. Idle listening itself needs no helper. A nearby
phone opening its share sheet can trigger a new request before any file is offered.

The optional rule is shipped under the package documentation directory with an
`.example` suffix. Packages do not enable it, create a group, enroll users or
enable the receiver. There is no grant for generic pkexec or for all sessions.
The action keeps the existing administrator-authentication defaults.

## Scope of the exception

* Install the matching action **first**. In `org.airdrop.helper.policy`,
  pkexec selects `org.airdrop.helper` only for the installed helper path with
  `org.freedesktop.policykit.exec.argv1` set to `up`. Confirm both annotations
  in the deployed file. Remove old copies and remove the rule before downgrading.
  The older path-only policy would also cover recovery, probing and the diagnostic
  `plan` command, which can read caller-selected paths.
* The rule checks that exact action, executable and target user (root), plus
  `subject.active && subject.local && subject.isInGroup("airdrop")`. Otherwise
  it gives no decision. Recovery and other invocations go through the normal
  pkexec authorization path. Never parse `command_line` to make a decision.
  See the [pkexec manual](https://polkit.pages.freedesktop.org/polkit/pkexec.1.html)
  and [polkit subject properties](https://polkit.pages.freedesktop.org/polkit/polkit.8.html).
* This delegates **every valid helper up invocation**. Polkit cannot tell an
  approved tray click from another program in the same authorized session.
  An unprivileged user can create user units with arbitrary names. The group
  narrows which accounts can delegate this power. Dropping the group check
  would give it to every active local user, including guests.

## What can go wrong

A compromised app in an eligible session can invoke the helper directly, select
an interface and supported channel, repeatedly interrupt connectivity, hold the
session lock, start Bluetooth advertising, change supported driver settings and
bring up monitor interfaces and the AWDL link. OWL processes nearby traffic as
root. Bugs in the helper, OWL, kernel drivers or privileged tools can have system
impact. The helper validates arguments, checks the installed OWL, uses fixed
tool paths, takes a lock and attempts restoration on EOF. Keep all executables
and their parent directories under administrator control. These checks do not
prevent denial of service or guarantee recovery after a crash.

Authorization is evaluated at startup. A screen lock need not deactivate a
session and losing session activity does not revoke an existing helper. Nearby
devices can provoke Wi-Fi pauses. Transfer consent is separate. Another local
program could run its own client with automatic acceptance. Sender names can be
impersonated, so use **Always** only if willing to receive from anyone using
that name. Avoid passwordless delegation on shared or untrusted desktops.

## Administrator opt-in and removal

For a conventional /usr installation, verify the action above, review the rule
and check that the group name is unused or already dedicated to AirDrop.
As administrator, create the group if needed, substitute the intended account
for `alice`, then copy the reviewed example from the package documentation.

```sh
groupadd --system airdrop
usermod -aG airdrop alice
install -o root -g root -m 0644 -D /usr/share/doc/samara/50-airdrop-background.rules.example /etc/polkit-1/rules.d/50-airdrop-background.rules
```

Log out fully and back in. To revoke the exception, remove that installed
`.rules` file, remove the account from the dedicated group, stop outstanding
sessions and log out. On NixOS use the matching store paths from the package
and manage configuration declaratively. Never point the policy at a user build.

## User service limits

The optional user unit runs the CLI's own notification prompter. It limits
tasks, core dumps and restart bursts, strips helper overrides, sets a private
creation mask and allows time for normal teardown. pkexec needs setuid on the
host. `NoNewPrivileges=yes` blocks that, as can filters implying it.
`ProtectSystem` uses filesystem namespacing which can imply `PrivateUsers`
in a user manager. Root in a private user namespace cannot administer the host
radio. The unit sets `NoNewPrivileges=no` and omits those filters and namespaces. See
[systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html).

A per-user manager or desktop launcher may lack a session that logind associates
with the active seat. In that case the exception does not apply. Without a usable
agent the request can fail. Use the tray from the graphical session, or a CLI
from a local terminal. Keep the session checks intact. Test with a dedicated
account before deployment, including a remote login, a switched-away session
and a non-member. None should receive this passwordless grant.
