# AirDrop for Linux

A Linux client that sends and receives AirDrop with iPhones over AWDL, on a single Wi-Fi radio that it
shares with the user's normal Wi-Fi.

## Sessions and the radio

**Session**:
One stretch of time during which AirDrop holds the radio: it starts when the **Helper** brings AWDL up and
ends when it gives the radio back.
_Avoid_: connection, run

**Borrow mode**:
A **Session** in which the user's Wi-Fi is paused, AWDL has the radio to itself on one channel, and Wi-Fi
reconnects at the end.
_Avoid_: exclusive mode (a retired mode that took Wi-Fi down)

**Shared mode**:
A **Session** in which Wi-Fi stays connected and AWDL runs on the Wi-Fi's own channel.

**Home channel**:
The channel a **Borrow mode** **Session** runs on unless told otherwise (149), where an iPhone on 5 GHz
keeps its AirDrop data path.
_Avoid_: default channel, social channel (149 is one of three)

**Helper**:
The privileged half of the client that changes the radio and NetworkManager for a **Session** and undoes
every change at its end.
_Avoid_: daemon, backend

**Link**:
The client's view of a **Session**: the **Helper** it started, and the AWDL interface it can talk on.

## The Wi-Fi driver

**Driver profile**:
What one Wi-Fi driver, as loaded, needs for AirDrop: which rates it can send at, whether peers need a
**Station entry**, and whether it can do **Aggregated sending**.
_Avoid_: driver family (one part of the profile), card quirks

**Station entry**:
An iPhone registered as a client of the hidden access point that holds the radio in **Borrow mode**, so
the chip has an address entry for it.
_Avoid_: association, client entry

**Aggregated sending**:
Sending to an iPhone in A-MPDUs under a Block Ack session the iPhone agreed to, with the firmware choosing
the rate; needs a **Station entry** and our driver build.
_Avoid_: tx-agg, fast send

**Plan**:
What a **Session** would do on this machine with given settings (its **Driver profile**, **Station
entries**, the OWL command line), worked out without changing anything.
_Avoid_: dry run (that is `listen --dry-run`, a different thing)

## Moving between channels

**Channel hint**:
The **Helper**'s statement that a nearby iPhone would be better met on another channel than the one the
**Session** runs on.
_Avoid_: prefer (the message's wire name), channel suggestion

**Channel move**:
Ending a **Session** and starting a new one on the channel a **Channel hint** named, once nobody is being
served.
_Avoid_: channel following (OWL following a peer's sequence within one channel is a different thing)
