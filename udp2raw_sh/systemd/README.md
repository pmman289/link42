# udp2raw systemd template units

These standalone units use the same launcher and rule format as the Link42 UDP2RAW menu.

- `udp2raw-server@NAME.service` reads `NAME` from `/etc/udp2raw/server`
- `udp2raw-client@NAME.service` reads `NAME` from `/etc/udp2raw/client`

## Install

Install a verified UDP2RAW binary at `/usr/local/bin/udp2raw`. Run the following commands as root from the repository's `udp2raw_sh` directory.

```sh
install -Dm755 systemd/udp2raw-systemd /usr/local/libexec/udp2raw-systemd
install -Dm644 systemd/udp2raw-server@.service /etc/systemd/system/udp2raw-server@.service
install -Dm644 systemd/udp2raw-client@.service /etc/systemd/system/udp2raw-client@.service
systemctl daemon-reload
```

## Configure

Keep rule files private and preserve existing rules on upgrade. Run these commands as root.

```sh
umask 077
install -d -m 0700 /etc/udp2raw
touch /etc/udp2raw/server /etc/udp2raw/client
chmod 0600 /etc/udp2raw/server /etc/udp2raw/client
```

Replace both placeholder keys with the same new secret. Replace `SERVER_IP` with the server address. Edit the files directly to keep secrets out of shell history.

Example `/etc/udp2raw/server`

```conf
homelab -s -l0.0.0.0:23002 -r127.0.0.1:12312 -k 'REPLACE_WITH_SHARED_KEY' --raw-mode faketcp --cipher-mode xor --log-level 3 -a
```

Example `/etc/udp2raw/client`

```conf
homelab -c -l127.0.0.1:12312 -rSERVER_IP:23002 -k 'REPLACE_WITH_SHARED_KEY' --raw-mode faketcp --cipher-mode xor --log-level 3 -a
```

The separator after the instance name can also be `=`.

```conf
homelab = -s -l0.0.0.0:23002 -r127.0.0.1:12312 -k 'REPLACE_WITH_SHARED_KEY' --raw-mode faketcp --cipher-mode xor --log-level 3 -a
```

## Use

The launcher accepts single quotes, double quotes and backslash escapes. It treats variables and shell commands as literal text. Replace any dynamic expressions in old files before restarting. Use `--check` to validate quoting and log levels without starting the binary.

```sh
/usr/local/libexec/udp2raw-systemd --check server homelab
systemctl enable --now udp2raw-server@homelab
systemctl show udp2raw-server@homelab -p ActiveState -p SubState -p Result
```

For a client, run the corresponding commands on the client machine.

```sh
/usr/local/libexec/udp2raw-systemd --check client homelab
systemctl enable --now udp2raw-client@homelab
systemctl show udp2raw-client@homelab -p ActiveState -p SubState -p Result
```

Restart existing instances after replacing their launcher. The launcher defaults to warning level 3 and caps levels 4 through 6 at 3 without editing the rules. Older journals may contain passwords. Restrict access to logs and process arguments, and rotate exposed keys. The UDP2RAW process still receives the key through `-k`.
