# SecurityCheckScript
Script for the Linux images in CyberPatriot. Made for Debian 12/13, also works on Ubuntu and Mint.

BE CAREFUL not to run this on something that you DIDN'T INTEND to mess with. It deletes users,
removes packages and edits system config (it asks first).

## Usage

```
sudo bash start.sh                          # menu
sudo bash start.sh --audit                  # only report, change nothing
sudo bash start.sh --readme auto --score    # read the README and watch the score
```

Run it with sudo from your own account (the "(you)" one in the README) so it never deletes you
or changes your password. Do the forensics questions first, deleting stuff can wipe the answers.

| Option | |
|---|---|
| `-a`, `--audit` | Only report, change nothing |
| `-y`, `--yes` | Say yes to the low-risk stuff. Deleting users/files/packages still asks |
| `-r FILE`, `--readme FILE` | File with the README user list pasted in. `auto` downloads the README from the desktop shortcut |
| `-s LIST`, `--services LIST` | Critical services, e.g. `ssh,apache2` (`none` if there aren't any) |
| `-g SPEC`, `--groups SPEC` | Groups from the README, e.g. `"pirates:jsparrow,wturner crew:gibbs"` |
| `-m LIST`, `--modules LIST` | Only run these modules, e.g. `users,ssh` |
| `--score` | Check the scoring report after each module |
| `--restore [RUN]` | Undo the file changes of an earlier run |
| `-l`, `--list` | List the modules |

Anything you don't pass on the command line gets asked when it's needed.

## Modules

| Module | What it does |
|---|---|
| `users` | Unauthorized users, admins in sudo, sudoers rules, NOPASSWD, groups from the README, weak/empty passwords, UID 0 accounts, password aging, guest/autologin, locks root |
| `passwords` | login.defs aging, pwquality, faillock lockout, password history, nullok, PAM backdoors |
| `ssh` | Root login, empty passwords, forwarding, MaxAuthTries etc. Checks `sshd_config.d` too, tests the config before restarting |
| `services` | Removes services that aren't critical. Hardens the critical ones: vsftpd, Apache + PHP, nginx, Samba, MySQL/MariaDB, PostgreSQL, Postfix/Dovecot, BIND. Every edit is tested with the service's own config check |
| `firewall` | UFW on, deny incoming, only opens critical service ports |
| `software` | Lists everything installed (newest first) instead of using a blacklist, since every image is different. Also snap/flatpak, `/opt`, `/usr/local` and programs in home dirs |
| `files` | Media files anywhere on disk (also renamed ones), archives, password lists, web shells |
| `malware` | Listeners no package installed (like a renamed netcat), cron/systemd/autostart backdoors, reverse shells, bad aliases, `ld.so.preload`, SUID files, modified binaries. ClamAV/rkhunter if you want |
| `system` | sysctl, file permissions, world-writable files, ctrl-alt-del, core dumps, screen lock, auditd, AppArmor |
| `browsers` | Firefox and Chromium policies (pop-ups, safe browsing, HTTPS-only) |
| `updates` | Security repo, holds, update settings, unattended-upgrades, full upgrade |

`all` runs them in that order.

## README and score

`--readme auto` opens the README link from the desktop shortcut (it changes every image), so you
don't have to paste the user list. It also shows the README sentences about services and groups
before asking about those. Needs internet on the image.

`--score` reads `/opt/CyberPatriot/ScoringReport.html` after every module that changed something
and shows what you gained, what you lost and any new penalties, plus what was changed right
before them.

## Undo

Edited files are backed up to `/root/cyberpatriot-script/backups/<run>/` and the output is logged
to `/root/cyberpatriot-script/logs/`.

```
sudo bash start.sh --restore                   # pick a run
sudo bash start.sh --restore 20261130-231720
```

This puts back edited and deleted files and permissions. It can't bring back deleted users,
removed packages, passwords, stopped services or UFW rules.

The scoring client (`/opt/CyberPatriot`) is never touched.

## Scored on past Linux images

- Min password length, min password age
- SSH root login off, no empty passwords
- Chromium blocks pop-ups
- Chromium, OpenSSH, sudo, systemd updated, security updates on, automatic update checks
- UFW on
- Removed Ettercap, Freeciv, Nmap, ophcrack, MP3 files
- FTP / Apache2 disabled or removed
- Guest disabled, unauthorized users removed, non-admins out of sudo, bad passwords changed,
  new admin created and has to change password at next login

## Settings

Password policy, SSH settings, PHP, sysctl, file permissions and the services table are all at
the top of `start.sh`.

## Do by hand

- Forensics questions
- Whatever else the README asks for
- Updating stuff installed outside apt

NO AI SLOP CODE!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
I do NOT want to fix your sloppy ai code. Do not try and PR with it pls thx.
