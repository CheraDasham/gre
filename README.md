# Legendary GRE Tunnel Manager

A menu-driven GRE tunnel manager for **Iran ⇄ Foreign** servers that **preserves the real client IP** end to end, lets one foreign server terminate tunnels from several Iran servers at once, chains servers into relays (Iran → relay → foreign), and can carry the tunnel as plain GRE, inside UDP, or disguised as TCP for routes that throttle everything else.

Most GRE tunnel scripts masquerade all traffic on the Iran side, so the foreign server only ever sees a single tunnel address. Anything that depends on the client IP — IP limiting, per-user connection counts, abuse tracking, geo logic — becomes useless. This script solves that.

```
client 1.2.3.4  ──►  IRAN-1  ══ GRE ══╗
                                      ╠══►  FOREIGN
client 5.6.7.8  ──►  IRAN-2  ══ GRE ══╝     sees 1.2.3.4 and 5.6.7.8,
                     (DNAT only)            not the tunnel IPs
```

---

## Why this exists

| Common script behaviour | What it breaks | What this does instead |
|---|---|---|
| `iptables -t nat -A POSTROUTING -j MASQUERADE` | Rewrites every client's source IP. The foreign server sees only the tunnel IP. | No SNAT at all. Iran does DNAT only; the foreign side returns replies through a policy route. |
| `iptables -t nat -A PREROUTING -j DNAT ...` (no port match) | Redirects *every* inbound packet to the peer — including your SSH session. | Only the ports you explicitly add are forwarded. |
| `iptables -A INPUT -p icmp -j DROP` | Kills ping through the tunnel, making diagnosis impossible. | Not applied. |
| Manual `ip tunnel` + `iptables-persistent` + sysctl, applied separately | Some parts survive a reboot, others don't. Half-configured tunnel. | One state file per tunnel, one systemd unit. Tunnels, sysctls, routing and port-forwards are restored together. |
| One hardcoded fwmark and routing table | A second tunnel on the same server overwrites the first one's return route, so its clients' replies go out the wrong tunnel. | Each tunnel gets its own interface, subnet, mark and routing table, allocated automatically. |

---

## Features

- **Real client IP preservation** — CONNMARK + fwmark policy routing on the foreign side, no SNAT on the Iran side.
- **Several tunnels per server** — up to 8. One foreign server can terminate tunnels from many Iran servers simultaneously; each gets its own interface, `/30`, firewall mark and routing table, so return traffic can never leave through the wrong tunnel. A server can even be the Iran side of one tunnel and the foreign side of another.
- **Survives reboot** — a single `oneshot` systemd unit re-applies every tunnel from `/etc/legendary-gre/tunnels/`. No `iptables-persistent` dependency.
- **Idempotent** — every rule is added with a `-C` check first. Run it as many times as you like; nothing duplicates.
- **Exact, complete removal** — every rule carries a `LEGENDARY_GRE_` comment tag naming its tunnel, so one tunnel can be removed without disturbing another, and a full teardown removes what this script created and nothing else. Your Docker, WireGuard and SSH rules are untouched.
- **Built-in diagnostics** — detects the three classic landmines above on an already-configured server and tells you how to remove them.
- **Port forward manager** — add, list and remove forwards; saved to disk and restored on boot.
- **Per-IP binding** — on a server with several public addresses, a forward can be published on exactly one of them, leaving the others free.
- **Relay chains** — a server can be the foreign end of one tunnel and the Iran end of the next. Traffic is passed on hop by hop and the last server still sees the real client IP.
- **MTU checked against the link** — a value bigger than the tunnel can carry over the server's link is refused instead of silently causing fragmentation.
- **Three transports** — plain GRE, GRE inside UDP (kernel FOU), or GRE inside UDP disguised as TCP by [mimic](https://github.com/hack3ric/mimic) (eBPF, also in the kernel). All three are the same GRE device underneath, so real-IP preservation, relays and port forwards work identically; only what the packets look like on the wire changes.
- **MTU scan and iperf3 speed test** over the tunnel.

---

## Requirements

- Two Linux servers (Debian/Ubuntu oriented), `root` access on both.
- `iproute2`, `iptables`, `systemd` — present on any standard install.
- The `ip_gre` kernel module (loaded automatically).
- **GRE (IP protocol 47) must be open between the two servers** — for the default transport. GRE over UDP needs the tunnel's UDP port instead, GRE over fake TCP its TCP and UDP port.
- GRE over fake TCP additionally needs Debian 12/13 or Ubuntu 24.04 on x86_64 with kernel 6.1+. The script installs mimic itself; its small kernel module is built for the running kernel, so that kernel's headers must be installable (on an old kernel the script tells you exactly what to upgrade).

The GRE point is the single most common reason a tunnel comes up but passes no traffic. GRE is not TCP or UDP — it is its own IP protocol. If your provider has a cloud firewall or security group, you must allow protocol `47`, not a port. In an OpenStack/Horizon-style panel this is the **"Different protocol"** rule type, with protocol number `47`, on **both** servers.

---

## Install

On **both** servers:

```bash
wget https://raw.githubusercontent.com/CheraDasham/gre/main/legendary-gre.sh
sed -i 's/\r$//' legendary-gre.sh      # only needed if the file was touched on Windows
chmod +x legendary-gre.sh
sudo ./legendary-gre.sh
```

> The script is interactive and refuses to run from a pipe. Use `bash <(curl -sSL ...)`, not `curl ... | bash`.

---

## Usage

### 1. Create a tunnel

Run option **`1) Add / reconfigure a tunnel`** on each server.

| Prompt | Iran server | Foreign server |
|---|---|---|
| Server role | `1` | `2` |
| Iran public IP | *same value on both* | *same value on both* |
| Foreign public IP | *same value on both* | *same value on both* |
| Tunnel subnet | Enter (default) | Enter (default) |
| Transport | `1` GRE (default) | **same choice** |
| Tunnel port (UDP/fake-TCP only) | Enter (default) | Enter (default) |
| MTU | Enter (`1476` for GRE on a 1500-byte link) | **same value** |

Both servers get the **same** pair of public IPs — only the *role* differs. The script warns you if the address you picked for this server isn't actually configured on any of its interfaces, which catches the most common typo.

**The tunnel subnet is derived from those two IPs**, so both servers compute the same `/30` on their own and you just press Enter on both. The summary at the end prints it — the two servers must show the same line:

```
Subnet      : 10.94.82.192/30   (the other server must show the same)
```

The foreign side takes the first address of the `/30` and the Iran side the second. The script refuses a subnet that overlaps another tunnel, an interface address or a route already on the server; if that ever happens, pick any free `/30` and type the **same** value on the other server.

The interface name, firewall mark and routing table never leave the server, so those are simply taken from the next free local slot:

| Slot | Interface | Mark | Table |
|---|---|---|---|
| 0 | `legend0` | `0x1` | 100 |
| 1 | `legend1` | `0x2` | 101 |
| 2 | `legend2` | `0x3` | 102 |

The two ends of a tunnel are free to sit in different slots.

### 2. Choosing a transport

| | Transport | On the wire | Overhead | MTU on a 1500 link |
|---|---|---|---|---|
| `1` | GRE | IP protocol 47 | 24 bytes | 1476 |
| `2` | GRE over UDP | UDP port P | 32 bytes | 1468 |
| `3` | GRE over fake TCP | TCP port P | 44 bytes | 1456 |

Start with GRE: it is the lightest. Switch when a speed test through the tunnel (option `5` → `4`) is far below a plain TCP test between the same two servers' public IPs, with heavy retransmits — that means something on the route throttles GRE. If UDP is throttled as well, use fake TCP.

A real case: between two servers where plain TCP measured ~390 Mbit/s, GRE managed 12–18 Mbit/s with ~15 % retransmits and GRE over UDP 8–10 Mbit/s. GRE over fake TCP reached 361 Mbit/s up and 264 Mbit/s down.

The port is derived from the two IPs like the subnet, so pressing Enter on both servers gives the same value. It is kept below 32768 and reserved against use as an outgoing port. The script refuses a port another tunnel or a local service already holds.

Fake TCP is handled automatically: mimic is installed and configured as `mimic@<interface>`, and checksum offload is turned off on the tunnel interface. mimic rearranges each packet before the network card fills in an offloaded checksum, which would otherwise make ping work while every TCP packet through the tunnel is dropped. The script only edits its own marked block in `/etc/mimic/<interface>.conf`; anything else in there is kept.

### 3. Several tunnels on one server

Run option `1` once per tunnel, on each server involved. Two common shapes:

**Several Iran servers into one foreign server.** The foreign server runs option `1` once for each Iran server; each Iran server runs it once. Every tunnel on the foreign server keeps its own routing table, so a reply to an IRAN-2 client can never go back out the IRAN-1 tunnel.

**A relay chain.** A server can be the foreign end of one tunnel and the Iran end of the next. Clients still connect to the Iran server, and the server at the end of the chain still sees their real IP:

```
client ──► IRAN ══ legend0 ══► RELAY ══ legend1 ══► FOREIGN
           443 → RELAY:3344    3344 → FOREIGN:3344   (xray on 3344)
```

1. **IRAN ↔ RELAY** — a normal tunnel: role `1` on IRAN, role `2` on RELAY. On IRAN, forward the public port to RELAY (here `443` → `3344`).
2. **RELAY ↔ FOREIGN** — a second tunnel: role `1` on RELAY, role `2` on FOREIGN. On RELAY, add a port forward on this tunnel for the same port (`3344` → `3344`), published on **all** addresses.

That is all. A forward published on all addresses also answers on the relay's incoming tunnels, so whatever IRAN sends to `3344` goes straight on to FOREIGN. Option `2) Show status` lists what a relay passes on, and `3) Diagnose` checks every hop. Longer chains are the same two steps repeated per hop.

- A forward bound to one specific address is **not** relayed — only one published on all addresses is.
- On a relay, a port that is passed on cannot also be served locally for traffic arriving through the incoming tunnel. Use a different port for a local service; Diagnose warns if something local listens on a relayed port.

In both shapes the servers usually end up in different slots — a server with two tunnels puts the second in slot 1, while a foreign server that already has two puts the next one in slot 2. That is fine: only the subnet has to agree, and it comes from the IP pair, not the slot.

### 4. Verify

From the Iran server:

```bash
ping -c4 <peer tunnel IP>      # the "peer:" address from the summary
```

Then run option **`3) Diagnose`** on both sides. It checks each tunnel's interface, endpoints, `ip_forward`, `rp_filter`, mark and routing table, and flags any leftover legacy rules.

### 5. Forward ports

On the **Iran** server, option **`4) Port forward manager`** → **`1) Add port forward`**.

If the server has more than one tunnel, it asks which tunnel to forward into first. Then give it the public port on this server, the destination port on the foreign server, and the protocol (TCP / UDP / both).

**Choosing which address answers.** If the Iran server has more than one public IP, the script asks which one this forward should be published on:

```
This server has more than one public address.
  0) all of them
  1) 164.37.106.218
  2) 164.37.106.219
Publish this forward on [0-2, default 0]:
```

Pick `1` and only `164.37.106.218` gets a DNAT rule — `164.37.106.219` keeps that port free for whatever else is listening there. Pick `0` (the default, and what happens automatically on a single-IP server) and the forward is published on every address of the default-route interface. Docker bridges, other tunnels and private ranges are excluded either way.

Because the same port can now be published on two different addresses, forwards are listed with a number and removed by that number rather than by port:

```
#    Tunnel     Proto    Public port    Target port    Bound to
1    legend0    tcp      8080           8080           164.37.106.218
2    legend0    tcp      443            443            all public IPs
```

Forwards are stored in `/etc/legendary-gre/portforwards.db` and re-applied on every boot.

> Forwarding port `22` sends your own SSH to the other server. The script asks for confirmation before doing that.

---

## How real IP preservation works

**Iran side** — DNAT only. The packet keeps its original source address as it enters the tunnel:

```
PREROUTING  -d <public ip> -p tcp --dport 443  -j DNAT --to 10.10.10.1:443
```

There is deliberately **no** `SNAT` or `MASQUERADE`. That is the whole point.

**Foreign side** — the packet now arrives carrying a public source address that does not belong to the tunnel subnet. Left alone, the reply would leave via the default route straight at the client and be dropped as unsolicited. So:

1. `CONNMARK --set-mark <mark>` on every new connection arriving on a tunnel interface — a different mark per tunnel.
2. `CONNMARK --restore-mark` in `PREROUTING` and `OUTPUT`, for **reply packets only** (`--ctdir REPLY`), so the reply carries the same mark. One shared pair of rules serves every tunnel, because the mark itself says which table to use.
3. `ip rule add fwmark <mark> lookup <table>` per tunnel, each table holding a default route back through its own tunnel.

With two tunnels that is mark `0x1` → table 100 and mark `0x2` → table 101, so a reply to an IRAN-2 client cannot be sent out the IRAN-1 tunnel.

Replies only, because those tables hold nothing but a default route back into their tunnel. On a relay the forward direction of a connection has to be routed on to the next hop; if it got the mark back too, the relay would send the client's own packets straight back where they came from.

`rp_filter` is set to `2` (loose) rather than `0` — strict mode would drop the real client addresses arriving on the tunnel, while `0` disables the check entirely. Loose keeps anti-spoofing protection without breaking the tunnel.

All the mark rules are masked, and the mask is only as wide as the number of tunnels needs (`0x1` for one, `0x3` for two or three, `0x7` for four to seven). That keeps the high bits — where WireGuard and friends keep their own marks — completely untouched, and the mask narrows again when a tunnel is removed.

---

## Menu reference

```
1) Add / reconfigure a tunnel      add a new tunnel, or change an existing one
2) Show status                     every tunnel, service state, rule count, return routing
3) Diagnose                        per-tunnel health checks + known-bad legacy rules
4) Port forward manager            add / list / delete / remove all
5) MTU / speed tools               set MTU, auto MTU scan, iperf3 server, speed test
6) Remove one tunnel               removes just that tunnel; the others keep working
7) Remove everything               full teardown
0) Exit
```

Actions that work on a single tunnel (port forwards, MTU tools, removing one) ask which tunnel when there is more than one, and pick it silently when there is only one.

---

## Files it creates

| Path | Purpose |
|---|---|
| `/etc/legendary-gre/tunnels/legend<N>.conf` | One file per tunnel |
| `/etc/legendary-gre/portforwards.db` | Persistent port forwards, one tunnel per row |
| `/etc/legendary-gre/fou.ports` | FOU receivers this script opened (UDP / fake-TCP transports) |
| `/etc/mimic/<interface>.conf` | Fake-TCP only: the script's marked block of mimic filters; other lines are left alone |
| `/usr/local/sbin/legendary-gre-up.sh` | Applies everything; idempotent |
| `/usr/local/sbin/legendary-gre-down.sh` | Teardown |
| `/etc/systemd/system/legendary-gre.service` | Re-applies on boot |

---

## Uninstall

Option **`6) Remove one tunnel`** removes a single tunnel, its rules, its policy route and its port forwards, leaving the others running. When the last tunnel goes, the systemd unit is removed too.

Option **`7) Remove everything`** removes every tunnel, all tagged rules, the policy routes and the systemd unit.

`ip_forward` and `rp_filter` are deliberately left as they are — other services on the box may depend on them.

---

## Troubleshooting

**`add tunnel "gre0" failed: File exists`, then `Cannot find device`.**
Another GRE tunnel already uses the same pair of endpoints. The kernel identifies a GRE tunnel by its `(local, remote)` addresses, **not** by its interface name, so only one tunnel can exist per endpoint pair — and the error confusingly names the kernel's `gre0` fallback device instead of the interface you asked for. List what exists and remove the conflicting one:

```bash
ip -d tunnel show | grep -i gre
ip tunnel del <name>
```

`gre0` itself (`remote any local any`) is the harmless fallback device — leave it alone. If the old tunnel was created by another script with its own systemd unit, disable that unit too, or it will come back on the next boot. Option `1) Create / Reconfigure tunnel` detects this conflict up front and offers to clear it.

**Tunnel is up but nothing passes.**
GRE (protocol 47) is blocked somewhere. Confirm with `tcpdump` on both ends simultaneously:

```bash
sudo tcpdump -ni any proto gre
```

If packets leave the Iran server but never arrive at the foreign one, it is a firewall between them — almost always a cloud security group.

**Ping fails but the tunnel works.**
Check for a leftover `iptables -A INPUT -p icmp -j DROP`. Test with TCP instead:

```bash
nc -zv 10.10.10.1 22
```

**Foreign server still sees the tunnel IP.**
A `MASQUERADE` rule survived on the Iran side. Option `3) Diagnose` detects it and prints the exact removal command.

**A second tunnel refuses to come up on the same server.**
Check that the two tunnels do not share a pair of endpoints — the kernel allows only one GRE tunnel per `(local, remote)` pair. Two tunnels from *different* Iran servers to the same foreign server are fine, because the remote address differs.

**Clients of one Iran server work, clients of the other do not.**
Run option `3) Diagnose` on the foreign server. Each foreign-side tunnel must show its own fwmark rule and its own routing table with a default route. If two tunnels report the same table, they were not created through option `1` and are sharing a return path.

**Relay: the chain stops at the relay (connection refused or timeout).**
Before v1.4 a relay did not pass on traffic arriving through a tunnel — it is addressed to the relay's tunnel IP, and forwards only matched its public IPs. Upgrade the relay; the first run re-applies everything. The relay's forward must be published on all addresses, and option `2` must list it under "Relay (chain hop)".

**MTU above 1476.**
GRE adds 24 bytes, so over a normal 1500-byte link the tunnel can carry at most `1476`. Earlier versions accepted bigger values; v1.4 refuses them, caps an existing one at boot with a warning, and Diagnose marks it `[FAIL]`. Reconfigure the tunnel (option `1`) and press Enter at the MTU prompt, on both servers.

**The tunnel works but is very slow, with thousands of retransmits.**
Compare with plain TCP between the same two public IPs (`iperf3 -s` on one, `iperf3 -c <its public IP> -P 4` on the other). If plain TCP is many times faster, the route throttles GRE: reconfigure both servers with transport `2`, or `3` if UDP is throttled too.

**Fake TCP: ping goes through, TCP does not.**
Checksum offload is still on for the tunnel interface. The script turns it off on every start; Diagnose shows `checksum offload is on` if something switched it back. `systemctl restart legendary-gre` fixes it.

**Fake TCP: "Headers for the running kernel are not available any more".**
The running kernel is older than the one in the package mirror, so mimic's module cannot be built for it. Install the current kernel with its headers (the script prints the exact command), reboot, and run option `1` again.

**A port is forwarded on an address it should not be.**
The forward was added with `0) all of them`. Remove that entry by its number and re-add it, picking the single address you want.

**Service shows `active (exited)`.**
That is correct for a `oneshot` unit — it means the work completed successfully.

**`set: pipefail: invalid option name`**
The file has Windows line endings. Fix with `sed -i 's/\r$//' legendary-gre.sh`.

---

## راهنمای فارسی (خلاصه)

این اسکریپت یه تانل GRE بین سرور ایران و خارج می‌سازه که **IP واقعی کاربر رو حفظ می‌کنه**. توی اکثر اسکریپت‌های مشابه، رول `MASQUERADE` سمت ایران باعث می‌شه سرور خارج فقط IP تانل رو ببینه و ip_limit از کار بیفته. این‌جا هیچ SNAT ای اعمال نمی‌شه.

**نصب** (روی هر دو سرور):

```bash
chmod +x legendary-gre.sh
sudo ./legendary-gre.sh
```

**مراحل:**

1. گزینه‌ی `1` رو بزن. سمت ایران نقش `1`، سمت خارج نقش `2`. IPهای عمومی روی **هر دو سرور یکسان** وارد می‌شن، فقط نقش فرق می‌کنه.
2. موقع ساخت، سوال «Tunnel subnet» رو روی هر دو سرور با Enter رد کن. این رنج از روی دو تا IP ساخته می‌شه، پس هر دو سرور خودشون عدد یکسانی درمیارن. آخر کار خط `Subnet` روی هر دو سرور باید **دقیقاً یکی** باشه.
3. با `ping -c4` به آدرس `peer` که توی خلاصه‌ی آخر نشون داده می‌شه تست کن.
4. گزینه‌ی `3` (Diagnose) رو روی هر دو بزن — خودش رول‌های قدیمی مشکل‌ساز رو پیدا می‌کنه و دستور حذفشون رو می‌ده.
5. برای فوروارد پورت، گزینه‌ی `4` **فقط روی سرور ایران**.
6. سوال MTU رو روی هر دو سرور با Enter رد کن تا عدد یکسانی داشته باشن (روی لینک ۱۵۰۰ بایتی `1476`). بیشتر از این قابل حمل نیست و اسکریپت قبولش نمی‌کنه.

**نوع انتقال (Transport):** اگه تست سرعت از توی تانل (گزینه‌ی `5` و بعد `4`) خیلی کمتر از TCP معمولی بین IP عمومی همون دو سرور بود و retransmit خیلی بالا داشت، یعنی روی مسیر GRE محدود شده. اون‌وقت روی هر دو سرور گزینه‌ی `1` رو بزن و نوع انتقال رو `2` (GRE داخل UDP) یا اگه UDP هم محدوده `3` (GRE با ظاهر TCP) انتخاب کن. پورت هم مثل رنج از روی دو تا IP ساخته می‌شه، پس روی هر دو سرور Enter بزن. برای نوع `3` اسکریپت خودش mimic رو نصب می‌کنه و checksum offload رو خاموش می‌کنه. فایروال هم باید TCP و UDP همون پورت رو باز بذاره.

**زنجیره (ایران ← رله ← خارج):** یه سرور می‌تونه هم‌زمان سمت خارجِ یه تانل و سمت ایرانِ تانل بعدی باشه. روی سرور ایران پورت رو به رله فوروارد کن (مثلاً `443` به `3344`)، روی رله هم روی تانل خروجی همون پورت رو (`3344` به `3344`) روی «همه‌ی IPها» فوروارد کن. همین. ترافیکی که از تانل ورودی می‌رسه خودکار به هاپ بعد می‌ره و سرور آخر IP واقعی کاربر رو می‌بینه. گزینه‌ی `2` روی رله بخش «Relay (chain hop)» رو نشون می‌ده.

**اگه سرور ایران چند تا IP عمومی داره،** موقع اضافه کردن فوروارد ازت می‌پرسه روی کدوم IP اعمال بشه. مثلاً `1` رو بزنی فقط روی `164.37.106.218` رول ساخته می‌شه و `164.37.106.219` دست‌نخورده می‌مونه. `0` یعنی روی همه‌ی IPها. چون یه پورت می‌تونه روی دو تا IP جدا باشه، حذف فورواردها با **شماره‌ی ردیف** انجام می‌شه نه با شماره‌ی پورت.

**نکته‌ی مهم:** پروتکل GRE شماره‌ی `47` باید روی فایروال/Security Group **هر دو سرور** باز باشه. این پورت نیست، پروتکل IP جداست — توی پنل‌های ابری معمولاً گزینه‌ی «Different protocol» با شماره‌ی `47`. رایج‌ترین دلیل اینکه تانل بالا میاد ولی ترافیک رد نمی‌شه همینه.

**اگه خطای `add tunnel "gre0" failed: File exists` گرفتی:** یه تانل GRE دیگه با همون جفت IP از قبل وجود داره. کرنل تانل GRE رو با جفت (local, remote) می‌شناسه نه با اسم اینترفیس، پس فقط یکی می‌تونه وجود داشته باشه. با `ip -d tunnel show | grep -i gre` پیداش کن و `ip tunnel del <name>` بزن. خودِ `gre0` دستگاه fallback کرنله و بی‌ضرره، کاری باهاش نداشته باش.

همه‌چیز بعد ریبوت خودکار برمی‌گرده؛ نیازی به `iptables-persistent` نیست.

---

## Changelog

**v1.5.0**
- Transport choice per tunnel: GRE, GRE over UDP (FOU), or GRE over fake TCP (FOU + mimic). It is still one kernel GRE device, so real-IP preservation, relays and port forwards behave the same on all three. The port is derived from the IP pair like the subnet.
- Fake TCP is set up completely: mimic is installed (Debian 12/13, Ubuntu 24.04) and run as `mimic@<interface>` with only the script's own block in its config, checksum offload is turned off on the tunnel (otherwise TCP through it fails while ping works), and the port is reserved against use as an outgoing port.
- MTU limits, the MTU tools and Diagnose follow the transport's overhead. Diagnose checks the encapsulation, the FOU receiver, mimic's filter and service, and the checksum setting. Status and the menu show each tunnel's transport.
- Re-running only recreates a tunnel when its endpoints or encapsulation actually changed. Upgrading from v1.4 leaves existing GRE tunnels untouched.
- Diagnose no longer reports working tunnels as broken because of a pipe closing early (`cmd | grep -q` under pipefail).
- A transport change resets the MTU prompt to the new transport's maximum instead of offering the old value.


**v1.4.0**
- Relay chains (Iran → relay → foreign) now work. A relay never passed on traffic arriving through a tunnel: it is addressed to the relay's tunnel IP, and port forwards only matched its public IPs, so it was delivered to the relay itself and refused. Forwards published on all addresses now also answer on every incoming tunnel.
- The return-path mark is restored on reply packets only (`--ctdir REPLY`). Restoring it on every packet sent a relayed connection's own packets back into the tunnel they arrived through. The pre-1.4 rules are replaced on the first run.
- MTU is checked against the link: above link MTU − 24 is refused at the prompt and in the MTU tool, an existing one is capped at boot with a warning, and Diagnose flags it. Reconfiguring keeps a tunnel's current MTU when it is valid.
- A marking rule left with an old mask after the tunnel count changed is now removed.
- Status and the port-forward list show what a relay passes on; Diagnose checks each relayed port, and warns when a local service listens on one.
- Warnings from the automatic re-apply after an upgrade are shown instead of discarded.


**v1.3.1**
- Reconfiguring a tunnel to a new subnet left the old state live next to the new one: the DNAT to the old peer address stayed first in the chain and kept winning, and the old address stayed on the interface. Reconfigure now rebuilds the link when its addressing, endpoints or role change, and otherwise only clears the port-forward rules it rebuilds anyway.
- Menu prompts use readline, so arrow keys edit the line instead of typing `^[[D`.
- When a tunnel's peer does not answer and its subnet is not the one its IP pair derives, Diagnose prints the exact subnet to enter on both servers.

**v1.3.0**
- **The tunnel subnet is now derived from the pair of public IPs** instead of the local slot number. In v1.2 each server picked the `/30` from its own slot count, so the two ends of a tunnel only agreed when both happened to be in the same slot. A server with two tunnels (for example a relay, or a foreign server that already had tunnels) put the next one in a different slot from the other end, and the two sides came up on different subnets. The README's claim that Iran servers always land in slot 0 was wrong in exactly that case.
- Reconfiguring an existing tunnel without changing its IPs keeps the subnet it already has, so working v1.2 pairs on `10.10.x.x` are never renumbered by accident.
- A chosen subnet is checked against the server's other tunnels, interface addresses and routes before it is used.
- The summary prints the subnet so both servers can be compared at a glance, and Diagnose names a subnet mismatch as a cause when the peer does not answer.

**v1.2.1**
- Adding a *second* tunnel failed with `idx: unbound variable`. Listing the existing tunnels calls `load_tunnel`, which repopulated `TUN_NAME`, so the "new or existing?" decision always saw a tunnel and skipped the slot allocation. The choice is tracked in its own variable now.
- `ip rule` entries are matched and deleted by the mark spec actually stored, not a rebuilt one. The mask changes as tunnels come and go, and `ip rule del` only matches when mark *and* mask are given exactly — so a stale narrow-mask rule could survive and, with three or more tunnels, send one tunnel's replies down another's table.
- Fixed a `pipefail` abort in the rule cleanup that left the tunnel's config file behind when removing a single tunnel.

**v1.2.0**
- Multiple tunnels per server, up to 8. One foreign server can now terminate tunnels from several Iran servers at once. Each tunnel gets its own interface, `/30`, firewall mark and routing table, allocated from its slot, so return traffic can never leave through the wrong tunnel.
- State moved from a single `/etc/legendary-gre/state` to one file per tunnel under `/etc/legendary-gre/tunnels/`. Existing v1.1.x installs are migrated automatically on first run, port forwards included.
- Rule tags now name their tunnel, so `6) Remove one tunnel` removes exactly one without disturbing the others.
- The shared mark mask is sized to the tunnel count and narrows again when a tunnel is removed, instead of leaving a wider stale rule behind that would clobber other tools' marks.
- A server can be the Iran side of one tunnel and the foreign side of another.

**v1.1.3**
- `Remove everything` left the deleted tunnel's values in the menu header and in the variables other actions gate on. `load_state` now clears them when the state file is gone.
- Every prompt now strips carriage returns and surrounding whitespace before matching. A terminal or paste that sends CRLF made a valid `1` or `y` fall through to the invalid branch, which looked like the menu ignoring a correct answer.
- An invalid entry now prints what was actually received, and end-of-input exits cleanly instead of looping.

**v1.1.2**
- Generated helper scripts in `/usr/local/sbin` are now version-stamped and refreshed automatically when `legendary-gre.sh` is newer. Upgrading the script used to leave the old helpers in place, so new features ran against old logic — a four-field port-forward record fed to a three-field parser produced `iptables: Garbage after port value`.

**v1.1.1**
- Fixed `public_ips: command not found` when adding a port forward. The helper existed only inside the generated up-script, so the menu never showed the address picker and every forward silently landed on all addresses.
- Warn instead of silently defaulting to "all" when the address list cannot be read.

**v1.1**
- Port forwards can be bound to a single public IP on a multi-IP server; `0) all of them` keeps the previous behaviour.
- Forwards are listed with an index and removed by index, since a port is no longer unique on its own.
- Tunnel creation is now verified. Previously, if `ip tunnel add` failed the script still reported "ready" and everything after it failed with `Cannot find device`.
- Conflicting GRE tunnels on the same endpoint pair are detected before setup and can be removed from the prompt.
- Bounded the `ip rule` cleanup loop so teardown cannot spin forever on a box where something else uses fwmark.
- Existing three-field `portforwards.db` entries are read unchanged — no migration needed.

**v1.0**
- Initial release.

---

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).

Copyright (C) 2026 Legendary
